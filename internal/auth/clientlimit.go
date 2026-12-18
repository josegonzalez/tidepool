package auth

import (
	"net/netip"
	"time"
)

// ClientLimiter limits failed attempts per client by the rule invite
// acceptance uses: after 5 failures a client waits 1 minute, doubling
// with each further 5 up to 15 minutes. Other services use it for
// tokens presented outside a session, such as agents' join tokens.
//
// Unlike sign-in and invite acceptance, it doesn't fail closed: when it
// holds its 10000 clients and all are blocked, a new client takes the
// place of the one closest to unblocking. Its tokens are 256-bit random
// values no number of guesses finds, so the limit only bounds the load
// refused tokens make, while failing closed would turn away every
// agent.
type ClientLimiter struct {
	l *limiter
}

// clientLimitKey is the limiter's "username": the limit is per client.
const clientLimitKey = "<client>"

// NewClientLimiter returns an empty ClientLimiter.
func NewClientLimiter() *ClientLimiter { return newClientLimiter(limiterMapCap) }

func newClientLimiter(capacity int) *ClientLimiter {
	l := newLimiter(capacity)
	l.pair.evictBlocked = true
	return &ClientLimiter{l: l}
}

// ClientKey is the limiter key of a client address: the address, or an
// IPv6 address's /64.
func ClientKey(ip string) string {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return ip
	}
	if a = a.Unmap(); !a.Is6() {
		return a.String()
	}
	p, _ := a.Prefix(64)
	return p.String()
}

// Wait returns how long the client must wait before another attempt, or
// 0.
func (c *ClientLimiter) Wait(client string, now time.Time) time.Duration {
	return c.l.blocked(limitInvite, client, clientLimitKey, false, now)
}

// Fail counts a failed attempt.
func (c *ClientLimiter) Fail(client string, now time.Time) {
	c.l.fail(limitInvite, client, clientLimitKey, false, now)
}

// Success clears the client's failures.
func (c *ClientLimiter) Success(client string) { c.l.success(limitInvite, client, clientLimitKey) }
