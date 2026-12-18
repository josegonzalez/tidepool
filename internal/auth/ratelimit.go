package auth

import (
	"strings"
	"sync"
	"time"

	"github.com/josegonzalez/tidepool/internal/config"
)

// Sign-in rate limits, Logpond's (PRD §7.26.1): after 5 failures for one
// username from one client, that pair waits 1 minute, doubling with each
// further 5 failures up to 15 minutes; a client with 30 failures in 15
// minutes, across usernames, waits 15 minutes.
const (
	limitWindow      = 15 * time.Minute
	pairMaxFailures  = 5
	pairFirstBlock   = time.Minute
	pairMaxBlock     = 15 * time.Minute
	ipMaxFailures    = 30
	ipBlock          = 15 * time.Minute
	limiterMapCap    = 10000
	limiterPruneTick = time.Minute
	invalidUsername  = "<invalid>"
)

type limitEntry struct {
	windowStart  time.Time
	failures     int
	strikes      int
	blockedUntil time.Time
	lastSeen     time.Time
}

// limitMap is one bounded map of limiter entries.
type limitMap struct {
	m   map[string]*limitEntry
	cap int
	// evictBlocked makes a map full of blocked entries drop the one
	// closest to unblocking for a new key, rather than refuse the new
	// key (fail closed).
	evictBlocked bool
}

func (lm *limitMap) get(key string, now time.Time) (*limitEntry, bool) {
	if e, ok := lm.m[key]; ok {
		return e, true
	}
	if len(lm.m) >= lm.cap && !lm.evictOne(now) {
		if !lm.evictBlocked {
			// Every entry is blocked: refuse the new key (fail closed).
			return nil, false
		}
		lm.evictSoonest()
	}
	e := &limitEntry{lastSeen: now}
	lm.m[key] = e
	return e, true
}

// evictOne drops the least recently seen unblocked entry.
func (lm *limitMap) evictOne(now time.Time) bool {
	var oldestKey string
	var oldest time.Time
	for k, e := range lm.m {
		if now.Before(e.blockedUntil) {
			continue
		}
		if oldestKey == "" || e.lastSeen.Before(oldest) {
			oldestKey, oldest = k, e.lastSeen
		}
	}
	if oldestKey == "" {
		return false
	}
	delete(lm.m, oldestKey)
	return true
}

// evictSoonest drops the entry whose block ends first.
func (lm *limitMap) evictSoonest() {
	var soonestKey string
	var soonest time.Time
	for k, e := range lm.m {
		if soonestKey == "" || e.blockedUntil.Before(soonest) {
			soonestKey, soonest = k, e.blockedUntil
		}
	}
	delete(lm.m, soonestKey)
}

func (lm *limitMap) prune(now time.Time) {
	for k, e := range lm.m {
		if now.After(e.blockedUntil) && now.Sub(e.windowStart) > limitWindow {
			delete(lm.m, k)
		}
	}
}

// full reports whether key is new and couldn't be stored now.
func (lm *limitMap) full(key string, now time.Time) bool {
	if _, ok := lm.m[key]; ok || len(lm.m) < lm.cap {
		return false
	}
	for _, e := range lm.m {
		if !now.Before(e.blockedUntil) {
			return false
		}
	}
	return true
}

// Limiter kinds: sign-in, the current-password check of a password
// change, and invite acceptance (per client).
const (
	limitSignIn  = "signin"
	limitCurrent = "current"
	limitInvite  = "invite"
)

// limiter counts failed attempts per client and username, and per client.
// Keys are the client key (an IPv6 address by its /64) and the lowercased
// username.
type limiter struct {
	mu        sync.Mutex
	pair      limitMap
	ip        limitMap
	current   limitMap
	lastPrune time.Time
}

func newLimiter(capacity int) *limiter {
	return &limiter{
		pair:    limitMap{m: map[string]*limitEntry{}, cap: capacity},
		ip:      limitMap{m: map[string]*limitEntry{}, cap: capacity},
		current: limitMap{m: map[string]*limitEntry{}, cap: capacity},
	}
}

// limitUsername is the username part of a limiter key: the lowercased
// name when it is a valid username, else one fixed bucket.
func limitUsername(name string) string {
	if !config.ValidUsername(name) {
		return invalidUsername
	}
	return strings.ToLower(name)
}

func (l *limiter) pairMap(kind string) *limitMap {
	if kind == limitCurrent {
		return &l.current
	}
	return &l.pair
}

func (l *limiter) maybePrune(now time.Time) {
	if now.Sub(l.lastPrune) < limiterPruneTick {
		return
	}
	l.lastPrune = now
	l.pair.prune(now)
	l.ip.prune(now)
	l.current.prune(now)
}

// blocked returns how long the attempt is refused for, or 0. ipRule
// applies the per-client rule to sign-ins.
func (l *limiter) blocked(kind, client, user string, ipRule bool, now time.Time) time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.maybePrune(now)
	var wait time.Duration
	if e, ok := l.pairMap(kind).m[client+"\x00"+user]; ok && now.Before(e.blockedUntil) {
		wait = e.blockedUntil.Sub(now)
	}
	if ipRule && kind == limitSignIn {
		if e, ok := l.ip.m[client]; ok && now.Before(e.blockedUntil) {
			wait = max(wait, e.blockedUntil.Sub(now))
		}
	}
	return wait
}

func bump(e *limitEntry, now time.Time) {
	if now.Sub(e.windowStart) > limitWindow {
		e.windowStart, e.failures = now, 0
	}
	e.failures++
	e.lastSeen = now
}

// fail records a failed attempt. It returns false when a map is full of
// blocked entries and the attempt couldn't be counted; the caller then
// refuses the attempt (fail closed).
func (l *limiter) fail(kind, client, user string, ipRule bool, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	ok := true
	if e, stored := l.pairMap(kind).get(client+"\x00"+user, now); !stored {
		ok = false
	} else {
		bump(e, now)
		if e.failures >= pairMaxFailures {
			block := min(pairFirstBlock<<min(e.strikes, 8), pairMaxBlock)
			e.blockedUntil = now.Add(block)
			e.strikes++
			e.failures = 0
			e.windowStart = now
		}
	}
	if ipRule && kind == limitSignIn {
		if e, stored := l.ip.get(client, now); !stored {
			ok = false
		} else {
			bump(e, now)
			if e.failures >= ipMaxFailures {
				e.blockedUntil = now.Add(ipBlock)
				e.failures = 0
				e.windowStart = now
			}
		}
	}
	return ok
}

// full reports whether the attempt's keys are new and couldn't be stored
// now, so the attempt is refused before any work.
func (l *limiter) full(kind, client, user string, ipRule bool, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.pairMap(kind).full(client+"\x00"+user, now) {
		return true
	}
	return ipRule && kind == limitSignIn && l.ip.full(client, now)
}

// success clears the pair.
func (l *limiter) success(kind, client, user string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.pairMap(kind).m, client+"\x00"+user)
}
