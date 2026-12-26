package previews_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/josegonzalez/tidepool/internal/pki"
	"github.com/josegonzalez/tidepool/internal/previews"
	"github.com/josegonzalez/tidepool/internal/tunnel"
)

// agentTunnel opens a real agent tunnel for the server with the id: the
// tunnel's handler on a TLS listener, and an agent's client that serves
// its streams with h. Each way takes away longer. It returns the hub the tunnel is in.
func agentTunnel(t *testing.T, id string, away time.Duration, h tunnel.StreamHandler) *tunnel.Hub {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	issue := func(serial int64, tmpl *x509.Certificate, parent *x509.Certificate) (tls.Certificate, *x509.Certificate) {
		key := caKey
		if parent != nil {
			key, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		} else {
			parent = tmpl
		}
		tmpl.SerialNumber, tmpl.NotBefore, tmpl.NotAfter = big.NewInt(serial), time.Now().Add(-time.Hour), time.Now().Add(time.Hour)
		der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, key.Public(), caKey)
		if err != nil {
			t.Fatal(err)
		}
		leaf, _ := x509.ParseCertificate(der)
		return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, leaf
	}
	_, ca := issue(1, &x509.Certificate{Subject: pkix.Name{CommonName: "test CA"}, IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign}, nil)
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	serverCert, _ := issue(2, &x509.Certificate{Subject: pkix.Name{CommonName: "server"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}, ca)
	agentCert, _ := issue(3, &x509.Certificate{Subject: pkix.Name{CommonName: id},
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}, ca)

	log := slog.New(slog.DiscardHandler)
	hub := tunnel.NewTunnelHub(tunnel.RegistryOptions{Logger: log})
	opened := make(chan struct{}, 1)
	ts := httptest.NewUnstartedServer(tunnel.Handler(tunnel.HandlerOptions{Hub: hub, Logger: log,
		Agent: func(r *http.Request) (pki.Identity, string, bool) {
			c := r.TLS.VerifiedChains[0][0]
			return pki.Identity{Kind: pki.KindVM, ID: c.Subject.CommonName}, c.SerialNumber.String(), true
		},
		Check:  func(context.Context, *x509.Certificate) error { return nil },
		Opened: func(context.Context, pki.Identity, tunnel.Hello) { opened <- struct{}{} },
	}))
	ts.TLS = &tls.Config{Certificates: []tls.Certificate{serverCert}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool,
		MinVersion: tls.VersionTLS13}
	ts.StartTLS()
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		c, err := (&net.Dialer{}).DialContext(ctx, network, addr)
		if err != nil || away == 0 {
			return c, err
		}
		here, there := net.Pipe()
		go carry(there, c, away)
		go carry(c, there, away)
		return here, nil
	}
	agent, err := tunnel.Dial(t.Context(), tunnel.DialOptions{URL: ts.URL, Logger: log, DialContext: dial, Hello: tunnel.Hello{Version: "1.0.0"},
		TLS: &tls.Config{RootCAs: pool, Certificates: []tls.Certificate{agentCert}, MinVersion: tls.VersionTLS13}})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	go agent.Serve(ctx, h)
	t.Cleanup(func() {
		cancel()
		_ = agent.Close()
		hub.Close()
		ts.Close()
	})
	select {
	case <-opened:
	case <-time.After(10 * time.Second):
		t.Fatal("the tunnel didn't open")
	}
	return hub
}

// carry copies from to to, each piece away after it came, as a network
// does, and closes to after the last.
func carry(to, from net.Conn, away time.Duration) {
	type piece struct {
		b   []byte
		due time.Time
	}
	pieces := make(chan piece, 4096)
	go func() {
		defer close(pieces)
		for {
			b := make([]byte, 32<<10)
			n, err := from.Read(b)
			if n > 0 {
				pieces <- piece{b[:n], time.Now().Add(away)}
			}
			if err != nil {
				return
			}
		}
	}()
	defer func() { _ = to.Close() }()
	for p := range pieces {
		<-time.After(time.Until(p.due))
		if _, err := to.Write(p.b); err != nil {
			_ = from.Close()
		}
	}
}

// olderAgent is an agent of a version without container streams: each
// connection of a preview takes a second stream.
type olderAgent struct{}

func (olderAgent) ServeStream(ctx context.Context, h tunnel.Header, s *tunnel.Stream) {
	if h.Type == tunnel.TypeContainer {
		s.RefuseNoContainer()
		return
	}
	tunnel.LoopbackDialer{}.ServeStream(ctx, h, s)
}

// TestPageLoadThroughTunnel: a page that asks for many things at once, over
// a tunnel some way off, gets them all, also with more requests at a time
// than the server's previews have places.
func TestPageLoadThroughTunnel(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		at, all int
		agent   tunnel.StreamHandler
	}{
		"24 at a time":                 {24, 192, tunnel.LoopbackDialer{}},
		"60 at a time":                 {60, 180, tunnel.LoopbackDialer{}},
		"24 at a time, an older agent": {24, 192, olderAgent{}},
		"60 at a time, an older agent": {60, 180, olderAgent{}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			// Its clock stands still: a request with no stream to come would
			// wait for good.
			e := newEnv(t)
			v := e.running("brave-otter")
			p := e.add(v, previews.AddRequest{Port: e.appPort, Access: previews.AccessPublic})
			hub := agentTunnel(t, v.ID, 10*time.Millisecond, tc.agent)
			e.mu.Lock()
			e.hub = hub
			e.mu.Unlock()
			var failed, left atomic.Int32
			left.Store(int32(tc.all))
			var wg sync.WaitGroup
			for range tc.at {
				wg.Go(func() {
					for left.Add(-1) >= 0 {
						if resp, body := e.do(http.MethodGet, host(p), "/x"); resp.StatusCode != http.StatusOK || body != "app:/x" {
							failed.Add(1)
						}
					}
				})
			}
			wg.Wait()
			if n := failed.Load(); n != 0 {
				t.Errorf("%d of %d requests failed", n, tc.all)
			}
		})
	}
}

// TestThroughTunnel serves previews through a real agent tunnel: the
// proxy's requests are streams of the tunnel that the agent's side
// connects to the app on its loopback.
func TestThroughTunnel(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	v := e.running("brave-otter")
	p := e.add(v, previews.AddRequest{Port: e.appPort, Access: previews.AccessPublic})
	// A port nothing listens on, and that nothing else can take: this
	// machine's end of a connection to the app.
	conn, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(e.appPort)))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	closed := e.add(v, previews.AddRequest{Port: conn.LocalAddr().(*net.TCPAddr).Port, Access: previews.AccessPublic})
	hub := agentTunnel(t, v.ID, 0, tunnel.LoopbackDialer{})
	e.mu.Lock()
	e.hub = hub
	e.mu.Unlock()

	more := make(chan struct{})
	e.serve(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/events":
			_, _ = io.WriteString(w, "data: one\n\n")
			_ = http.NewResponseController(w).Flush()
			<-more
			_, _ = io.WriteString(w, "data: two\n\n")
		case "/echo":
			_, _ = io.Copy(w, r.Body)
		case "/ws":
			c, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
			if err != nil {
				return
			}
			defer func() { _ = c.CloseNow() }()
			if typ, msg, err := c.Read(r.Context()); err == nil {
				_ = c.Write(r.Context(), typ, msg)
			}
			_ = c.Close(websocket.StatusNormalClosure, "")
		default:
			_, _ = io.WriteString(w, "app:"+r.URL.Path)
		}
	})
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()

	if resp, body := e.do(http.MethodGet, host(p), "/hello"); resp.StatusCode != http.StatusOK || body != "app:/hello" {
		t.Fatalf("GET = %d %q", resp.StatusCode, body)
	}
	if resp, body := e.do(http.MethodGet, host(closed), "/"); resp.StatusCode != http.StatusBadGateway || !strings.Contains(body, "Nothing answered") {
		t.Errorf("a port nothing listens on = %d %q", resp.StatusCode, body)
	}

	// An event stream's lines come as the app sends them.
	events := bufio.NewReader(e.open(ctx, http.MethodGet, host(p), "/events", nil).Body)
	if line, err := events.ReadString('\n'); err != nil || line != "data: one\n" {
		t.Fatalf("the stream's first line = %q, %v", line, err)
	}
	close(more)
	if rest, err := io.ReadAll(events); err != nil || string(rest) != "\ndata: two\n\n" {
		t.Errorf("the rest of the stream = %q, %v", rest, err)
	}

	// A large body goes up and comes back whole.
	big := make([]byte, 16<<20)
	_, _ = rand.Read(big)
	resp := e.open(ctx, http.MethodPost, host(p), "/echo", bytes.NewReader(big))
	back := sha256.New()
	if n, err := io.Copy(back, resp.Body); err != nil || n != int64(len(big)) || !bytes.Equal(back.Sum(nil), sum(big)) {
		t.Errorf("the echoed body: %d bytes, %v", n, err)
	}

	// Each WebSocket gives its place back when it closes: more of them
	// than a server has places open one after another.
	for i := range previews.MaxConns + 4 {
		c, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(e.site.URL, "http")+"/ws", &websocket.DialOptions{Host: host(p), HTTPClient: e.site.Client()})
		if err != nil {
			t.Fatalf("WebSocket %d: %v", i, err)
		}
		if err := c.Write(ctx, websocket.MessageText, []byte("hi")); err != nil {
			t.Fatal(err)
		}
		if _, msg, err := c.Read(ctx); err != nil || string(msg) != "hi" {
			t.Fatalf("WebSocket %d read %q, %v", i, msg, err)
		}
		_ = c.Close(websocket.StatusNormalClosure, "")
	}
	if resp, body := e.do(http.MethodGet, host(p), "/after"); resp.StatusCode != http.StatusOK || body != "app:/after" {
		t.Errorf("after the WebSockets = %d %q", resp.StatusCode, body)
	}
}

// An app that answers while the request's body still arrives gets all of
// it, and its answer comes at once.
func TestAnswerBeforeTheBodyEnds(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	p := e.add(e.running("brave-otter"), previews.AddRequest{Port: e.appPort, Access: previews.AccessPublic})
	e.serve(func(w http.ResponseWriter, r *http.Request) {
		if err := http.NewResponseController(w).EnableFullDuplex(); err != nil {
			t.Error(err)
		}
		if _, err := io.CopyN(w, r.Body, 5); err != nil {
			t.Error(err)
		}
		_ = http.NewResponseController(w).Flush()
		if _, err := io.Copy(w, r.Body); err != nil {
			t.Errorf("the app reading the rest: %v", err)
		}
	})
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	body, send := io.Pipe()
	// The client waits for its body to end, even once it gave up.
	defer context.AfterFunc(ctx, func() { _ = send.CloseWithError(ctx.Err()) })()
	go func() { _, _ = io.WriteString(send, "first") }()
	resp := e.open(ctx, http.MethodPost, host(p), "/", body)
	go func() {
		_, _ = io.WriteString(send, " and the rest")
		_ = send.Close()
	}()
	if got, err := io.ReadAll(resp.Body); err != nil || string(got) != "first and the rest" {
		t.Errorf("the answer = %q, %v", got, err)
	}
}

func sum(b []byte) []byte {
	h := sha256.Sum256(b)
	return h[:]
}
