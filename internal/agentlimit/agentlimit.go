// Package agentlimit keeps a token bucket per agent, by the identity its
// certificate names rather than the certificate's serial, so a renewal's
// new certificate doesn't start an agent's budget over (PRD §7.4.4,
// §7.6.2). The tunnel hub limits opens, control messages and audits with
// it, and the enrollment API limits renewals.
package agentlimit

import (
	"math"
	"sync"
	"time"

	"github.com/josegonzalez/tidepool/internal/pki"
)

const (
	// MaxAgents is the agents a limit holds by default.
	MaxAgents = 10000
	// PruneTick is how often the agents whose budget has refilled are
	// dropped.
	PruneTick = time.Minute
)

// bucket is a token bucket: burst tokens, one more each every.
type bucket struct {
	burst  float64
	every  time.Duration
	tokens float64
	last   time.Time
}

// refill brings the tokens up to now.
func (b *bucket) refill(now time.Time) {
	if b.last.IsZero() {
		b.tokens = b.burst
	} else if now.After(b.last) {
		b.tokens = min(b.burst, b.tokens+float64(now.Sub(b.last))/float64(b.every))
	}
	if now.After(b.last) {
		b.last = now
	}
}

// take takes a token, or reports false when none is left.
func (b *bucket) take(now time.Time) bool {
	b.refill(now)
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// wait is how long until a token is there, rounded up to a second, as a
// Retry-After says it.
func (b *bucket) wait(now time.Time) time.Duration {
	b.refill(now)
	if b.tokens >= 1 {
		return 0
	}
	d := time.Duration((1 - b.tokens) * float64(b.every))
	return time.Duration(math.Ceil(d.Seconds())) * time.Second
}

// level is how many tokens the bucket holds at now. A held bucket has
// had a token taken, so last is set.
func (b *bucket) level(now time.Time) float64 {
	return min(b.burst, b.tokens+float64(now.Sub(b.last))/float64(b.every))
}

// Limits holds a bucket per agent: burst tokens, one more each every.
// An agent's bucket is dropped once it has refilled, when it is the same
// as a new one, and at most max are held: past it, the one closest to
// refilled makes room.
type Limits struct {
	burst float64
	every time.Duration
	max   int

	mu        sync.Mutex
	m         map[pki.Identity]*bucket
	lastPrune time.Time
}

// New returns a limit of burst tokens per agent, one more each every,
// holding at most maxAgents agents.
func New(burst int, every time.Duration, maxAgents int) *Limits {
	return &Limits{burst: float64(burst), every: every, max: maxAgents, m: map[pki.Identity]*bucket{}}
}

// Take takes one of agent's tokens. It reports whether it got one, and
// how long until the next is there, rounded up to a second, when it
// didn't.
func (l *Limits) Take(agent pki.Identity, now time.Time) (ok bool, wait time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	b := l.get(agent, now)
	if !b.take(now) {
		return false, b.wait(now)
	}
	return true, 0
}

// get returns agent's bucket, making it. l.mu is held.
func (l *Limits) get(agent pki.Identity, now time.Time) *bucket {
	if now.Sub(l.lastPrune) >= PruneTick {
		l.lastPrune = now
		l.prune(now)
	}
	if b, ok := l.m[agent]; ok {
		return b
	}
	if len(l.m) >= l.max {
		l.prune(now)
	}
	if len(l.m) >= l.max {
		l.evictFullest(now)
	}
	b := &bucket{burst: l.burst, every: l.every}
	l.m[agent] = b
	return b
}

// prune drops the buckets that have refilled: they are the same as new
// ones.
func (l *Limits) prune(now time.Time) {
	for k, b := range l.m {
		if b.level(now) >= l.burst {
			delete(l.m, k)
		}
	}
}

// evictFullest drops the bucket closest to refilled.
func (l *Limits) evictFullest(now time.Time) {
	var key pki.Identity
	best := -1.0
	for k, b := range l.m {
		if lv := b.level(now); lv > best {
			key, best = k, lv
		}
	}
	delete(l.m, key)
}

// Len returns how many agents are held.
func (l *Limits) Len() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.m)
}
