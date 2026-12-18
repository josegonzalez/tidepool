package auth

import (
	"sync"
	"time"
)

// GatewayLimiter limits the SSH gateway's failed attempts (PRD §7.11.1)
// by sign-in's rules, with a key's fingerprint in the place of a
// username:
//
//   - A key that fails to authenticate 5 times from one address waits
//     1 minute, doubling with each further 5 up to 15 minutes.
//   - An address with 30 failures in 15 minutes, counting connections
//     that ended without authenticating after a key failed (once each,
//     however many keys they tried) and connections that ran out of time
//     without offering a key, waits 15 minutes.
//   - A network (an IPv6 /48) with 100 such timeouts in 15 minutes
//     waits 15 minutes, so a client can't rotate through the addresses
//     of its network. IPv4 networks aren't counted: an empty network
//     isn't.
//
// A client that leaves after the key exchange without asking to
// authenticate, such as one whose user said no at the host key prompt,
// isn't counted, and a successful login clears nothing. Like
// ClientLimiter, it doesn't fail closed: when a map holds 10000 blocked
// entries, a new one takes the place of the one closest to unblocking.
type GatewayLimiter struct {
	mu        sync.Mutex
	keys      limitMap
	addrs     limitMap
	nets      limitMap
	lastPrune time.Time
}

// netMaxStalls is how many timeouts a network has in limitWindow before
// it is held back for ipBlock.
const netMaxStalls = 100

// NewGatewayLimiter returns an empty GatewayLimiter.
func NewGatewayLimiter() *GatewayLimiter { return newGatewayLimiter(limiterMapCap) }

func newGatewayLimiter(capacity int) *GatewayLimiter {
	m := func() limitMap { return limitMap{m: map[string]*limitEntry{}, cap: capacity, evictBlocked: true} }
	return &GatewayLimiter{keys: m(), addrs: m(), nets: m()}
}

func (g *GatewayLimiter) maybePrune(now time.Time) {
	if now.Sub(g.lastPrune) < limiterPruneTick {
		return
	}
	g.lastPrune = now
	g.keys.prune(now)
	g.addrs.prune(now)
	g.nets.prune(now)
}

// waitFor is how long e is blocked for, or 0.
func waitFor(lm *limitMap, key string, now time.Time) time.Duration {
	if e, ok := lm.m[key]; ok && now.Before(e.blockedUntil) {
		return e.blockedUntil.Sub(now)
	}
	return 0
}

// AddrWait returns how long a connection from the address (ClientKey)
// in the network must wait, or 0; an empty network isn't checked.
func (g *GatewayLimiter) AddrWait(addr, network string, now time.Time) time.Duration {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.maybePrune(now)
	return max(waitFor(&g.addrs, addr, now), waitFor(&g.nets, network, now))
}

// KeyWait returns how long the key with the fingerprint must wait before
// it is tried again from the address, or 0.
func (g *GatewayLimiter) KeyWait(addr, fingerprint string, now time.Time) time.Duration {
	g.mu.Lock()
	defer g.mu.Unlock()
	return waitFor(&g.keys, addr+"\x00"+fingerprint, now)
}

// ceiling counts a failure of e against a limit of n in limitWindow.
func ceiling(e *limitEntry, n int, now time.Time) {
	bump(e, now)
	if e.failures >= n {
		e.blockedUntil = now.Add(ipBlock)
		e.failures = 0
		e.windowStart = now
	}
}

// FailKey counts a key that failed to authenticate from the address.
func (g *GatewayLimiter) FailKey(addr, fingerprint string, now time.Time) {
	g.mu.Lock()
	defer g.mu.Unlock()
	e, _ := g.keys.get(addr+"\x00"+fingerprint, now)
	bump(e, now)
	if e.failures >= pairMaxFailures {
		e.blockedUntil = now.Add(min(pairFirstBlock<<min(e.strikes, 8), pairMaxBlock))
		e.strikes++
		e.failures = 0
		e.windowStart = now
	}
}

// FailConn counts a connection from the address that ended without
// authenticating after a key failed.
func (g *GatewayLimiter) FailConn(addr string, now time.Time) {
	g.mu.Lock()
	defer g.mu.Unlock()
	a, _ := g.addrs.get(addr, now)
	ceiling(a, ipMaxFailures, now)
}

// Stall counts a connection from the address in the network that ran
// out of time without offering a key; an empty network isn't counted.
func (g *GatewayLimiter) Stall(addr, network string, now time.Time) {
	g.mu.Lock()
	defer g.mu.Unlock()
	a, _ := g.addrs.get(addr, now)
	ceiling(a, ipMaxFailures, now)
	if network != "" {
		n, _ := g.nets.get(network, now)
		ceiling(n, netMaxStalls, now)
	}
}
