package server

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"time"
)

// AgentLimits bounds the agent listener's connections. A connection is
// unverified until the agent gate has accepted its client certificate
// on an agent route (PromoteAgentConn): joins, revoked certificates and
// anyone without a certificate stay unverified, in a small budget of
// their own, so they can't take the slots agents need for their tunnels.
// A zero field takes DefaultAgentLimits' value.
type AgentLimits struct {
	// Max is how many connections the listener holds at once.
	Max int
	// Unverified is how many of them may be unverified. When it is
	// reached, the oldest unverified connection is closed for the new
	// one.
	Unverified int
	// PerClient is how many unverified connections one client address
	// (an IPv6 address by its /64) may hold; more are closed at once.
	PerClient int
	// PerClientVerified is how many verified connections one client
	// address may hold, for many agents behind one NAT.
	PerClientVerified int
	// PerAgent is how many verified connections one agent may hold: its
	// tunnel, and a few more while it renews.
	PerAgent int
}

// DefaultAgentLimits are the agent listener's limits: each agent keeps
// one connection for its tunnel (§7.6.2), so Max bounds the agents of
// one control server.
var DefaultAgentLimits = AgentLimits{Max: 4096, Unverified: 256, PerClient: 8, PerClientVerified: 1024, PerAgent: 4}

// withDefaults fills the zero fields from DefaultAgentLimits.
func (l AgentLimits) withDefaults() AgentLimits {
	d := DefaultAgentLimits
	for _, f := range []struct{ v, def *int }{
		{&l.Max, &d.Max}, {&l.Unverified, &d.Unverified}, {&l.PerClient, &d.PerClient},
		{&l.PerClientVerified, &d.PerClientVerified}, {&l.PerAgent, &d.PerAgent},
	} {
		if *f.v <= 0 {
			*f.v = *f.def
		}
	}
	return l
}

const (
	// agentHandshakeTimeout bounds the agent listener's TLS handshake
	// and request headers, shorter than the main listener's, so idle
	// connections leave the unverified budget sooner.
	agentHandshakeTimeout = 5 * time.Second
	// agentReadTimeout bounds how long an agent request takes to send
	// its headers and body, so slow bodies don't hold connections. The
	// tunnel hijacks its connection and clears the read deadline this
	// sets (ClearReadDeadline) before it reads from it.
	agentReadTimeout = 30 * time.Second
)

// agentListener applies AgentLimits. Accept never waits for a slot: a
// connection over a limit is closed at once, so closing the listener
// always ends Accept.
type agentListener struct {
	net.Listener
	limits AgentLimits

	mu                sync.Mutex
	total             int
	seq               uint64
	unverified        map[*agentConn]uint64
	perClient         map[string]int
	perClientVerified map[string]int
	perAgent          map[string]int
}

func newAgentListener(ln net.Listener, l AgentLimits) *agentListener {
	return &agentListener{Listener: ln, limits: l.withDefaults(), unverified: map[*agentConn]uint64{},
		perClient: map[string]int{}, perClientVerified: map[string]int{}, perAgent: map[string]int{}}
}

func (l *agentListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		ac := &agentConn{Conn: c, l: l, key: connClientKey(c.RemoteAddr())}
		ok, evicted := l.admit(ac)
		if evicted != nil {
			_ = evicted.Conn.Close()
		}
		if ok {
			return ac, nil
		}
		_ = c.Close()
	}
}

// admit counts a new unverified connection, or reports that a limit is
// reached. When the unverified budget is full it makes room by taking
// out the oldest unverified connection, which the caller closes.
func (l *agentListener) admit(c *agentConn) (ok bool, evicted *agentConn) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.total >= l.limits.Max || l.perClient[c.key] >= l.limits.PerClient {
		return false, nil
	}
	if len(l.unverified) >= l.limits.Unverified {
		evicted = l.oldestUnverified()
		evicted.releaseLocked()
	}
	l.total++
	l.seq++
	l.unverified[c] = l.seq
	l.perClient[c.key]++
	return true, evicted
}

// oldestUnverified returns the unverified connection accepted first.
// l.mu is held, and there is at least one.
func (l *agentListener) oldestUnverified() *agentConn {
	var oldest *agentConn
	var first uint64
	for c, n := range l.unverified {
		if oldest == nil || n < first {
			oldest, first = c, n
		}
	}
	return oldest
}

func decrement(m map[string]int, key string) {
	if m[key]--; m[key] <= 0 {
		delete(m, key)
	}
}

// counts returns the connections held, and those unverified.
func (l *agentListener) counts() (total, unverified int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.total, len(l.unverified)
}

// connClientKey is a connection's client address, an IPv6 address by
// its /64.
func connClientKey(a net.Addr) string {
	ap, err := netip.ParseAddrPort(a.String())
	if err != nil {
		return a.String()
	}
	ip := ap.Addr().Unmap()
	if !ip.Is6() {
		return ip.String()
	}
	p, _ := ip.Prefix(64)
	return p.String()
}

// agentConn is a connection the agentListener counts.
type agentConn struct {
	net.Conn
	l     *agentListener
	key   string
	agent string // set once verified
	// verified and released are guarded by l.mu.
	verified bool
	released bool
}

// promote moves the connection into the verified pool for agent, unless
// the address or the agent holds its share of verified connections.
func (c *agentConn) promote(agent string) bool {
	l := c.l
	l.mu.Lock()
	defer l.mu.Unlock()
	switch {
	case c.released:
		return false
	case c.verified:
		return c.agent == agent
	case l.perClientVerified[c.key] >= l.limits.PerClientVerified, l.perAgent[agent] >= l.limits.PerAgent:
		return false
	}
	delete(l.unverified, c)
	decrement(l.perClient, c.key)
	c.verified, c.agent = true, agent
	l.perClientVerified[c.key]++
	l.perAgent[agent]++
	return true
}

// releaseLocked gives the connection's slots back, once. l.mu is held.
func (c *agentConn) releaseLocked() {
	if c.released {
		return
	}
	l := c.l
	c.released = true
	l.total--
	if c.verified {
		decrement(l.perClientVerified, c.key)
		decrement(l.perAgent, c.agent)
		return
	}
	delete(l.unverified, c)
	decrement(l.perClient, c.key)
}

func (c *agentConn) Close() error {
	err := c.Conn.Close()
	c.l.mu.Lock()
	c.releaseLocked()
	c.l.mu.Unlock()
	return err
}

type agentConnKey struct{}

// agentConnContext is the agent server's ConnContext: it puts the
// counted connection in its requests' contexts, for PromoteAgentConn.
func agentConnContext(ctx context.Context, c net.Conn) context.Context {
	if tc, ok := c.(*tls.Conn); ok {
		if ac, ok := tc.NetConn().(*agentConn); ok {
			return context.WithValue(ctx, agentConnKey{}, ac)
		}
	}
	return ctx
}

// PromoteAgentConn moves the request's connection into the agent
// listener's verified pool, for the agent gate to call once it has
// accepted the agent's certificate on an agent route. It reports false
// when the agent, or its address, already holds its share of verified
// connections; the gate then refuses the request. Outside the agent
// listener it does nothing and reports true.
func PromoteAgentConn(ctx context.Context, agent string) bool {
	ac, ok := ctx.Value(agentConnKey{}).(*agentConn)
	if !ok {
		return true
	}
	return ac.promote(agent)
}

// agentVerified reports whether a request came with a client
// certificate the handshake verified.
func agentVerified(r *http.Request) bool {
	return r.TLS != nil && len(r.TLS.VerifiedChains) > 0
}

// closeRefused closes the connection after any request without a
// verified client certificate, such as a join, and after every refused
// request, so neither holds a connection between requests.
func closeRefused(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !agentVerified(r) {
			w.Header().Set("Connection", "close")
			next.ServeHTTP(w, r)
			return
		}
		next.ServeHTTP(&closeOnError{ResponseWriter: w}, r)
	})
}

// closeOnError adds Connection: close to a response with an error
// status.
type closeOnError struct {
	http.ResponseWriter
	wrote bool
}

func (w *closeOnError) WriteHeader(code int) {
	if !w.wrote && code >= http.StatusBadRequest {
		w.Header().Set("Connection", "close")
	}
	w.wrote = true
	w.ResponseWriter.WriteHeader(code)
}

func (w *closeOnError) Write(b []byte) (int, error) {
	w.wrote = true
	return w.ResponseWriter.Write(b)
}

// Unwrap lets http.ResponseController reach the connection, as the
// tunnel's hijack will.
func (w *closeOnError) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// ClearReadDeadline lifts the read deadline the agent listener sets on
// each request's connection (agentReadTimeout), for a stream that
// outlives its request, such as the tunnel (§7.6.2). Call it before the
// connection is hijacked: the deadline stays on the connection after.
func ClearReadDeadline(w http.ResponseWriter) error {
	return http.NewResponseController(w).SetReadDeadline(time.Time{})
}
