package server

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
)

// selfSigned returns a TLS certificate for 127.0.0.1, usable by a server
// and a client, and a pool that trusts it.
func selfSigned(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, k.Public(), k)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(c)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}, pool
}

func TestServeAgentListener(t *testing.T) {
	t.Parallel()
	h := newHarness(t, func(o *Options) {
		o.MountAgent = func(r chi.Router) {
			r.Post("/agent/join", func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "joined") })
		}
		o.AgentMiddleware = []func(http.Handler) http.Handler{func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("X-Agent-Gate", "1")
				next.ServeHTTP(w, r)
			})
		}}
	})
	cert, pool := selfSigned(t)
	ls := Listeners{HTTP: listen(t), Agent: listen(t), AgentTLS: &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13}}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- h.srv.Serve(ctx, ls, time.Second) }()

	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS13}}}
	base := "https://" + ls.Agent.Addr().String()
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, base+"/agent/join", nil)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "joined" || resp.Header.Get("X-Agent-Gate") != "1" {
		t.Errorf("POST /agent/join = %d %q %v", resp.StatusCode, body, resp.Header)
	}
	// A request without a client certificate closes its connection.
	if !resp.Close {
		t.Error("an unverified request kept its connection")
	}
	// The agent listener serves nothing else, not even /healthz.
	resp, err = client.Do(newRequest(t, base+"/healthz"))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("GET /healthz on the agent listener = %d", resp.StatusCode)
	}
	// Plain HTTP isn't served there.
	if resp, err := http.DefaultClient.Do(newRequest(t, "http://"+ls.Agent.Addr().String()+"/agent/join")); err == nil {
		_ = resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			t.Error("plain HTTP reached the agent routes")
		}
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("Serve = %v", err)
	}
}

// dialClosed reports whether the server closed a new connection to addr
// at once.
func dialClosed(t *testing.T, addr string) bool {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, err = c.Read(make([]byte, 1))
	var ne net.Error
	return err != nil && (!errors.As(err, &ne) || !ne.Timeout())
}

// TestServeAgentAtCap holds the agent listener's one connection, sees a
// second closed at once, and checks Serve still returns within its
// shutdown timeout.
func TestServeAgentAtCap(t *testing.T) {
	t.Parallel()
	h := newHarness(t, nil)
	cert, _ := selfSigned(t)
	ls := Listeners{HTTP: listen(t), Agent: listen(t), AgentTLS: &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13},
		AgentLimits: AgentLimits{Max: 1, Unverified: 1, PerClient: 1}}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- h.srv.Serve(ctx, ls, 8*time.Second) }()

	held, err := net.Dial("tcp", ls.Agent.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = held.Close() }()
	if !dialClosed(t, ls.Agent.Addr().String()) {
		t.Fatal("a connection over the cap wasn't closed")
	}
	cancel()
	// Shutdown waits for the held connection until the deadline.
	if err := h.clock.BlockUntil(t.Context(), 1); err != nil {
		t.Fatal(err)
	}
	h.clock.Advance(8 * time.Second)
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Serve = %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Serve didn't return at the cap")
	}
}

// acceptor accepts from an agentListener in the background.
type acceptor struct {
	l        *agentListener
	addr     string
	accepted chan *agentConn
}

func newAcceptor(t *testing.T, limits AgentLimits) *acceptor {
	t.Helper()
	inner := listen(t)
	a := &acceptor{l: newAgentListener(inner, limits), addr: inner.Addr().String(), accepted: make(chan *agentConn, 16)}
	go func() {
		for {
			c, err := a.l.Accept()
			if err != nil {
				close(a.accepted)
				return
			}
			a.accepted <- c.(*agentConn)
		}
	}()
	return a
}

// dial connects and returns the connection the listener accepted.
func (a *acceptor) dial(t *testing.T) (client net.Conn, server *agentConn) {
	t.Helper()
	c, err := net.Dial("tcp", a.addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c, <-a.accepted
}

func TestAgentListenerLimits(t *testing.T) {
	t.Parallel()
	a := newAcceptor(t, AgentLimits{Max: 3, Unverified: 2, PerClient: 1, PerClientVerified: 2, PerAgent: 1})
	_, first := a.dial(t)
	// One unverified connection per client: the next is closed.
	if !dialClosed(t, a.addr) {
		t.Error("a second unverified connection from one client was kept")
	}
	if !first.promote("vm:a") {
		t.Fatal("promote refused")
	}
	// Again, as on a kept-alive connection's next request.
	if !first.promote("vm:a") {
		t.Fatal("promote refused a verified connection's agent")
	}
	if first.promote("vm:b") {
		t.Error("a verified connection was promoted for another agent")
	}
	_, second := a.dial(t)
	// One verified connection per agent.
	if second.promote("vm:a") {
		t.Error("a second connection of one agent was promoted")
	}
	if !second.promote("vm:b") {
		t.Fatal("promote refused for another agent")
	}
	_, third := a.dial(t)
	// Two verified connections per client address.
	if third.promote("vm:c") {
		t.Error("a third verified connection from one client was promoted")
	}
	if total, unverified := a.l.counts(); total != 3 || unverified != 1 {
		t.Errorf("counts = %d, %d", total, unverified)
	}
	// At Max, a new connection is closed.
	if !dialClosed(t, a.addr) {
		t.Error("a connection over Max was kept")
	}
	_ = first.Close()
	_ = first.Close() // gives back nothing more
	_ = second.Close()
	_ = third.Close()
	if third.promote("vm:c") {
		t.Error("a closed connection was promoted")
	}
	a.l.mu.Lock()
	maps := len(a.l.perClient) + len(a.l.perClientVerified) + len(a.l.perAgent)
	a.l.mu.Unlock()
	if total, unverified := a.l.counts(); total != 0 || unverified != 0 || maps != 0 {
		t.Errorf("counts after close = %d, %d, %d map entries", total, unverified, maps)
	}
	// Closing the listener ends Accept.
	_ = a.l.Close()
	if _, ok := <-a.accepted; ok {
		t.Error("Accept went on after Close")
	}
}

// TestAgentListenerEvictsOldest closes the oldest unverified connection
// when the unverified budget is full, and keeps verified ones.
func TestAgentListenerEvictsOldest(t *testing.T) {
	t.Parallel()
	a := newAcceptor(t, AgentLimits{Max: 10, Unverified: 2, PerClient: 10})
	_, verified := a.dial(t)
	if !verified.promote("vm:a") {
		t.Fatal("promote refused")
	}
	oldest, _ := a.dial(t)
	a.dial(t)
	a.dial(t)
	_ = oldest.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := oldest.Read(make([]byte, 1)); err == nil {
		t.Error("the oldest unverified connection is still open")
	} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Error("the oldest unverified connection wasn't closed")
	}
	if total, unverified := a.l.counts(); total != 3 || unverified != 2 {
		t.Errorf("counts = %d, %d", total, unverified)
	}
}

func TestAgentLimitsDefaults(t *testing.T) {
	t.Parallel()
	if got := (AgentLimits{}).withDefaults(); got != DefaultAgentLimits {
		t.Errorf("zero limits = %+v", got)
	}
	if got := (AgentLimits{Max: 1}).withDefaults(); got.Max != 1 || got.PerAgent != DefaultAgentLimits.PerAgent {
		t.Errorf("partial limits = %+v", got)
	}
}

type fakeAddr string

func (a fakeAddr) Network() string { return "fake" }
func (a fakeAddr) String() string  { return string(a) }

func TestConnClientKey(t *testing.T) {
	t.Parallel()
	for addr, want := range map[string]string{
		"192.0.2.1:443":                  "192.0.2.1",
		"[::ffff:192.0.2.1]:443":         "192.0.2.1",
		"[2001:db8:1:2:3:4:5:6]:443":     "2001:db8:1:2::/64",
		"not an address":                 "not an address",
		"[2001:db8:1:2::9%eth0]:443":     "2001:db8:1:2::/64",
		"[2001:db8:1:2:ffff::1]:65535":   "2001:db8:1:2::/64",
		"198.51.100.7:1":                 "198.51.100.7",
		"[::1]:8443":                     "::/64",
		"[2001:db8:ffff:ffff::1]:8443":   "2001:db8:ffff:ffff::/64",
		"[2001:db8:ffff:fffe::1]:8443":   "2001:db8:ffff:fffe::/64",
		"[2001:db8:0:0:1:2:3:4]:8443":    "2001:db8::/64",
		"[2001:db8:0:1:1:2:3:4]:8443":    "2001:db8:0:1::/64",
		"[fe80::1]:8443":                 "fe80::/64",
		"[2001:db8:aaaa:bbbb:c::d]:8443": "2001:db8:aaaa:bbbb::/64",
	} {
		if got := connClientKey(fakeAddr(addr)); got != want {
			t.Errorf("connClientKey(%q) = %q, want %q", addr, got, want)
		}
	}
}

// TestAgentConnContext puts the counted connection under a TLS
// connection in its requests' contexts, and nothing for another.
func TestAgentConnContext(t *testing.T) {
	t.Parallel()
	a := newAcceptor(t, AgentLimits{})
	_, ac := a.dial(t)
	ctx := agentConnContext(t.Context(), tls.Server(ac, &tls.Config{MinVersion: tls.VersionTLS13}))
	if !PromoteAgentConn(ctx, "vm:a") {
		t.Fatal("PromoteAgentConn refused")
	}
	if _, unverified := a.l.counts(); unverified != 0 {
		t.Errorf("unverified = %d after promotion", unverified)
	}
	// A connection that isn't TLS, or isn't counted, adds nothing, and
	// promoting without one does nothing.
	if ctx := agentConnContext(t.Context(), ac); !PromoteAgentConn(ctx, "vm:a") {
		t.Error("PromoteAgentConn outside the listener refused")
	}
	c1, c2 := net.Pipe()
	defer func() { _ = c1.Close(); _ = c2.Close() }()
	if ctx := agentConnContext(t.Context(), tls.Server(c1, &tls.Config{MinVersion: tls.VersionTLS13})); ctx.Value(agentConnKey{}) != nil {
		t.Error("an uncounted connection was put in the context")
	}
}

func TestCloseRefused(t *testing.T) {
	t.Parallel()
	verified := &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{}}}
	for _, tc := range []struct {
		name   string
		tls    *tls.ConnectionState
		status int
		write  bool
		close  bool
	}{
		{"unverified ok", nil, http.StatusOK, false, true},
		{"unverified with no chain", &tls.ConnectionState{}, http.StatusOK, false, true},
		{"verified ok", verified, http.StatusOK, false, false},
		{"verified implicit ok", verified, 0, true, false},
		{"verified refused", verified, http.StatusConflict, false, true},
		{"verified failed", verified, http.StatusInternalServerError, false, true},
	} {
		h := closeRefused(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			if tc.write {
				_, _ = io.WriteString(w, "ok")
				w.WriteHeader(http.StatusTeapot) // ignored after a write
				return
			}
			w.WriteHeader(tc.status)
			if u, ok := w.(interface{ Unwrap() http.ResponseWriter }); ok && u.Unwrap() == nil {
				t.Error("Unwrap returned nil")
			}
		}))
		r := httptest.NewRequest(http.MethodPost, "/agent/renew", nil)
		r.TLS = tc.tls
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if got := w.Header().Get("Connection") == "close"; got != tc.close {
			t.Errorf("%s: Connection: close = %v, want %v", tc.name, got, tc.close)
		}
	}
}
