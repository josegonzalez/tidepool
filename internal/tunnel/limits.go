package tunnel

import (
	"math"
	"sync"
	"time"

	"github.com/josegonzalez/tidepool/internal/pki"
)

// The hub's limits per agent, by the identity its certificate names
// rather than the certificate's serial, so a renewal's new certificate
// doesn't start them over (PRD §7.6.2).
const (
	// openBurst and openEvery bound the tunnels an agent opens: a burst
	// of 5, then one more each 10 seconds. The agent's backoff, even
	// when each tunnel closes at once, stays within it (§7.6.2).
	openBurst = 5
	openEvery = 10 * time.Second
	// auditBurst and auditEvery bound the audits an agent's tunnels
	// write (agent_tunnel.replace, agent_tunnel.address_change and
	// agent.upgrade_failed): a burst of 10, then one more each 6
	// minutes.
	auditBurst = 10
	auditEvery = 6 * time.Minute
	// maxLimited bounds each limit's agents.
	maxLimited = 10000
	// limitPruneTick is how often the agents whose budget has refilled
	// are dropped.
	limitPruneTick = time.Minute
	// skippedFor is how long an agent's refilled budget is kept for its
	// count of refusals, which the next audit recorded carries.
	skippedFor = 24 * time.Hour
)

// bucket is a token bucket: burst tokens, one more each every.
type bucket struct {
	burst  float64
	every  time.Duration
	tokens float64
	last   time.Time
	// skipped counts what was refused since the last token taken, for
	// the audits' suppressed count.
	skipped int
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
		b.skipped++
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

// agentLimits holds a bucket per agent. An agent's bucket is dropped once
// it has refilled, when it is the same as a new one, and at most max are
// held: past it, the one closest to refilled makes room.
type agentLimits struct {
	burst float64
	every time.Duration
	max   int

	mu        sync.Mutex
	m         map[pki.Identity]*bucket
	lastPrune time.Time
}

func newAgentLimits(burst int, every time.Duration, maxAgents int) *agentLimits {
	return &agentLimits{burst: float64(burst), every: every, max: maxAgents, m: map[pki.Identity]*bucket{}}
}

// take takes one of agent's tokens. It reports whether it got one, how
// long until the next is there when it didn't, and how many were refused
// since the last one taken when it did.
func (l *agentLimits) take(agent pki.Identity, now time.Time) (ok bool, wait time.Duration, skipped int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	b := l.get(agent, now)
	if !b.take(now) {
		return false, b.wait(now), 0
	}
	skipped, b.skipped = b.skipped, 0
	return true, 0, skipped
}

// get returns agent's bucket, making it. l.mu is held.
func (l *agentLimits) get(agent pki.Identity, now time.Time) *bucket {
	if now.Sub(l.lastPrune) >= limitPruneTick {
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
// ones, but for a count of refusals, which is kept for skippedFor after
// the last refusal.
func (l *agentLimits) prune(now time.Time) {
	for k, b := range l.m {
		if b.level(now) >= l.burst && (b.skipped == 0 || now.Sub(b.last) >= skippedFor) {
			delete(l.m, k)
		}
	}
}

// evictFullest drops the bucket closest to refilled.
func (l *agentLimits) evictFullest(now time.Time) {
	var key pki.Identity
	best := -1.0
	for k, b := range l.m {
		if lv := b.level(now); lv > best {
			key, best = k, lv
		}
	}
	delete(l.m, key)
}

// len returns how many agents are held.
func (l *agentLimits) len() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.m)
}
