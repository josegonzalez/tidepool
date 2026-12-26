package tunnel

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/hashicorp/yamux"

	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/logtest"
	"github.com/josegonzalez/tidepool/internal/pki"
	"github.com/josegonzalez/tidepool/internal/store"
	"github.com/josegonzalez/tidepool/internal/store/storetest"
)

// testCA signs a server certificate for 127.0.0.1 and agents' client
// certificates.
type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pool *x509.CertPool
}

func newCA(t *testing.T) *testCA {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, k.Public(), k)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(c)
	return &testCA{cert: c, key: k, pool: pool}
}

func (ca *testCA) issue(t *testing.T, serial int64, cn string, server bool) tls.Certificate {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	if server {
		tmpl.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	} else {
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, k.Public(), ca.key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(der)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k, Leaf: leaf}
}

type tenv struct {
	ca       *testCA
	hub      *Hub
	url      string
	logs     *logtest.Buffer
	mu       sync.Mutex
	refuse   error
	messages chan string
	// opened gets the id of each agent whose tunnel opened.
	opened chan string
	// ips are the client addresses the next tunnels come from, in turn.
	ips    []string
	issued string
	issErr error
	st     *store.Store
	rec    *audit.Recorder
}

// newTEnv serves Handler over real TLS that asks for a client
// certificate, as the agent listener does.
func newTEnv(t *testing.T) *tenv {
	t.Helper()
	return newTEnvWith(t, RegistryOptions{})
}

// newTEnvWith is newTEnv with the hub's options, its logger aside.
func newTEnvWith(t *testing.T, ro RegistryOptions) *tenv {
	t.Helper()
	return newTEnvHello(t, ro, testHelloTimeout)
}

// testHelloTimeout is the hello timeout of the tests that don't test
// it. The timer runs on the real clock from the WebSocket's accept, so
// a short one closes tunnels whose hello a loaded machine is slow to
// read, before they open.
const testHelloTimeout = time.Minute

// newTEnvHello is newTEnvWith with the handler's hello timeout.
func newTEnvHello(t *testing.T, ro RegistryOptions, helloTimeout time.Duration) *tenv {
	t.Helper()
	e := &tenv{ca: newCA(t), logs: &logtest.Buffer{}, messages: make(chan string, 16), opened: make(chan string, 16),
		st: storetest.New(t)}
	log := slog.New(slog.NewJSONHandler(e.logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	e.rec = audit.New(audit.Options{Store: e.st, Logger: log})
	ro.Logger = log
	e.hub = NewTunnelHub(ro)
	h := Handler(HandlerOptions{
		Hub: e.hub,
		Agent: func(r *http.Request) (pki.Identity, string, bool) {
			if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 {
				return pki.Identity{}, "", false
			}
			c := r.TLS.VerifiedChains[0][0]
			return pki.Identity{Kind: pki.KindVM, ID: c.Subject.CommonName}, c.SerialNumber.String(), true
		},
		Check: func(context.Context, *x509.Certificate) error {
			e.mu.Lock()
			defer e.mu.Unlock()
			return e.refuse
		},
		Messages: map[string]MessageType{
			"note": {Handle: func(_ context.Context, agent pki.Identity, body json.RawMessage) error {
				e.messages <- agent.ID + " " + string(body)
				return nil
			}},
			"fail": {Handle: func(context.Context, pki.Identity, json.RawMessage) error {
				return errors.New("handler failed " + strings.Repeat("x", 500))
			}},
			"small": {MaxBody: 8, Handle: func(context.Context, pki.Identity, json.RawMessage) error { return nil }},
			"refuse": {Handle: func(context.Context, pki.Identity, json.RawMessage) error {
				return fmt.Errorf("bad body: %w", ErrProtocol)
			}},
			"nil": {},
		},
		IssuedFrom: func(context.Context, string) (string, error) {
			e.mu.Lock()
			defer e.mu.Unlock()
			return e.issued, e.issErr
		},
		Recorder:     e.rec,
		HelloTimeout: helloTimeout,
		Version:      "2.0.0",
		Opened: func(ctx context.Context, agent pki.Identity, _ Hello) {
			// The open's context names its tunnel, as its messages' do.
			if tun := From(ctx); tun == nil || tun.Agent != agent {
				t.Errorf("the open's tunnel = %v", tun)
			}
			select {
			case e.opened <- agent.ID:
			default:
			}
		},
		Logger: log,
	})
	// As the audit middleware does, the request carries its client
	// address, here the next one the test set.
	withIP := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		e.mu.Lock()
		ip := ""
		if len(e.ips) > 0 {
			ip, e.ips = e.ips[0], e.ips[1:]
		}
		e.mu.Unlock()
		w.Header().Set("Tidepool-Version", "2.0.0")
		h.ServeHTTP(w, r.WithContext(audit.WithRequest(r.Context(), audit.Request{ClientIP: ip})))
	})
	ts := httptest.NewUnstartedServer(withIP)
	ts.TLS = &tls.Config{Certificates: []tls.Certificate{e.ca.issue(t, 2, "server", true)}, ClientAuth: tls.VerifyClientCertIfGiven,
		ClientCAs: e.ca.pool, MinVersion: tls.VersionTLS13}
	ts.StartTLS()
	t.Cleanup(func() {
		e.hub.Close()
		ts.Close()
	})
	e.url = ts.URL
	return e
}

func (e *tenv) dial(t *testing.T, id string, serial int64) *Client {
	t.Helper()
	c, err := e.tryDial(t, id, serial)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func (e *tenv) tryDial(t *testing.T, id string, serial int64) (*Client, error) {
	t.Helper()
	cfg := &tls.Config{RootCAs: e.ca.pool, MinVersion: tls.VersionTLS13}
	if id != "" {
		cfg.Certificates = []tls.Certificate{e.ca.issue(t, serial, id, false)}
	}
	return Dial(t.Context(), DialOptions{URL: e.url, TLS: cfg, Hello: Hello{Version: "1.2.3"}})
}

// waitOpened waits for the next tunnel to open and returns its agent's
// id, failing the test instead of hanging when none does.
func (e *tenv) waitOpened(t *testing.T) string {
	t.Helper()
	select {
	case id := <-e.opened:
		return id
	case <-time.After(10 * time.Second):
		t.Fatalf("no tunnel opened; logs:\n%s", e.logs.String())
		return ""
	}
}

// waitTunnel waits for the hub to hold the agent's tunnel.
func (e *tenv) waitTunnel(t *testing.T, id string) *Tunnel {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if tn, ok := e.hub.Get(pki.Identity{Kind: pki.KindVM, ID: id}); ok {
			return tn
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("no tunnel for %s; logs:\n%s", id, e.logs.String())
	return nil
}

// echoServer listens on the loopback and echoes each line.
func echoServer(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = c.Close() }()
				_, _ = io.Copy(c, c)
			}()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

func TestTunnelDialsThroughTheAgent(t *testing.T) {
	t.Parallel()
	e := newTEnv(t)
	c := e.dial(t, "vm1", 10)
	go c.Serve(t.Context(), LoopbackDialer{})
	tn := e.waitTunnel(t, "vm1")
	if tn.Serial != "10" {
		t.Errorf("serial = %q", tn.Serial)
	}
	if id := e.waitOpened(t); id != "vm1" {
		t.Errorf("opened %q", id)
	}
	port := echoServer(t)
	conn, err := DialAgent(t.Context(), e.hub, tn.Agent, "u1", port, false)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(conn, "hello\n")
	if line, _ := bufio.NewReader(conn).ReadString('\n'); line != "hello\n" {
		t.Errorf("echo = %q", line)
	}
	_ = conn.Close()
	// A preview's dial reaches a server without a devcontainer on its
	// own loopback, and a forward is told there is none.
	conn, err = DialAgentPreview(t.Context(), e.hub, tn.Agent, port, false)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(conn, "inside\n")
	if line, _ := bufio.NewReader(conn).ReadString('\n'); line != "inside\n" {
		t.Errorf("preview echo = %q", line)
	}
	_ = conn.Close()
	if _, err := DialAgentForward(t.Context(), e.hub, tn.Agent, "localhost", port); !errors.Is(err, ErrNoContainer) {
		t.Errorf("DialAgentForward = %v", err)
	}

	// Refused streams: a bad port, and nothing listening.
	if _, err := tn.Dial(t.Context(), 0); !errors.Is(err, ErrRefused) {
		t.Errorf("Dial(0) = %v", err)
	}
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	closed := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	if _, err := tn.Dial(t.Context(), closed); !errors.Is(err, ErrRefused) {
		t.Errorf("Dial(closed port) = %v", err)
	}
	// A canceled context ends the dial.
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := tn.Dial(ctx, port); err == nil {
		t.Error("Dial with a canceled context succeeded")
	}
}

func TestTunnelControlMessages(t *testing.T) {
	t.Parallel()
	e := newTEnv(t)
	c := e.dial(t, "vm1", 10)
	e.waitTunnel(t, "vm1")
	for _, typ := range []string{"fail", "note"} {
		if err := c.Send(typ, json.RawMessage(`{"n":1}`)); err != nil {
			t.Fatal(err)
		}
	}
	select {
	case m := <-e.messages:
		if m != `vm1 {"n":1}` {
			t.Errorf("message = %q", m)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no message")
	}
	if err := c.Send("note", json.RawMessage(`"`+strings.Repeat("x", MaxMessage)+`"`)); !errors.Is(err, errTooLarge) {
		t.Errorf("Send(too large) = %v", err)
	}
	// A message of an unknown type ends the tunnel. Its own Send may
	// report the end: once the frame is written, yamux waits for the
	// write's result and the session's shutdown together, and when the
	// server's close arrives first it may return ErrSessionShutdown, or
	// ErrStreamClosed once the session's connection has closed too, as
	// the control stream reports a write the close ended (muxStream). The
	// server logs the unknown type before it closes, so the log check
	// below shows the message arrived either way.
	if err := c.Send(strings.Repeat("u", 1000), nil); err != nil &&
		!errors.Is(err, yamux.ErrSessionShutdown) && !errors.Is(err, yamux.ErrStreamClosed) {
		t.Fatal(err)
	}
	waitDone(t, c.Done(), "a tunnel with an unknown message")
	logs := e.logs.String()
	for _, w := range []string{`"version":"1.2.3"`, "unknown type", "handler failed"} {
		if !strings.Contains(logs, w) {
			t.Errorf("logs have no %q", w)
		}
	}
	// Agent-supplied strings are cut short in the log.
	if strings.Contains(logs, strings.Repeat("u", maxLogged+1)) || strings.Contains(logs, strings.Repeat("x", maxLogged+1)) {
		t.Error("a long agent-supplied string was logged whole")
	}
}

func waitDone(t *testing.T, done <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatalf("%s stayed open", what)
	}
}

// rawDial opens a tunnel's WebSocket and session without the client's
// control stream, to break the protocol.
func (e *tenv) rawDial(t *testing.T, id string, serial int64) *yamux.Session {
	t.Helper()
	cfg := &tls.Config{RootCAs: e.ca.pool, MinVersion: tls.VersionTLS13,
		Certificates: []tls.Certificate{e.ca.issue(t, serial, id, false)}}
	ws, _, err := websocket.Dial(t.Context(), "wss"+strings.TrimPrefix(e.url, "https")+"/agent/tunnel", //nolint:bodyclose
		&websocket.DialOptions{HTTPClient: &http.Client{Transport: &http.Transport{TLSClientConfig: cfg}}})
	if err != nil {
		t.Fatal(err)
	}
	sess, err := yamux.Client(websocket.NetConn(context.Background(), ws, websocket.MessageBinary), muxConfig(slog.Default()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sess.Close() })
	return sess
}

// control opens the raw session's control stream and says hello.
func control(t *testing.T, sess *yamux.Session) net.Conn {
	t.Helper()
	st, err := sess.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	if err := writeFrame(st, Header{Type: TypeControl}, MaxHeader); err != nil {
		t.Fatal(err)
	}
	if err := writeFrame(st, Message{Type: MessageHello}, MaxMessage); err != nil {
		t.Fatal(err)
	}
	return st
}

// TestAgentProtocolViolationsCloseTheTunnel breaks the protocol on the
// agent's side in each way it can: each ends the whole tunnel, so
// nothing the agent sent stays buffered in the session.
func TestAgentProtocolViolationsCloseTheTunnel(t *testing.T) {
	t.Parallel()
	for name, violate := range map[string]func(t *testing.T, e *tenv, sess *yamux.Session){
		"second stream": func(t *testing.T, e *tenv, sess *yamux.Session) {
			control(t, sess)
			tn := e.waitTunnel(t, "vm1")
			// The agent floods streams with data, as the reviewer's
			// proof of concept did.
			for range 400 {
				st, err := sess.OpenStream()
				if err != nil {
					break
				}
				_, _ = st.Write(make([]byte, 64<<10))
			}
			waitDone(t, tn.Done(), "the tunnel")
			// The session stopped taking streams when it closed: what the
			// agent sent is bounded by the streams accepted before then.
			if n := tn.sess.NumStreams(); n > MaxAgentStreams+acceptBacklog+1 {
				t.Errorf("%d streams in the closed session", n)
			}
		},
		"bad header": func(t *testing.T, _ *tenv, sess *yamux.Session) {
			st, _ := sess.OpenStream()
			_ = writeFrame(st, Header{Type: TypeDial, Port: 22}, MaxHeader)
		},
		"header too large": func(t *testing.T, _ *tenv, sess *yamux.Session) {
			st, _ := sess.OpenStream()
			_, _ = st.Write([]byte{0xff, 0xff})
		},
		"no hello": func(t *testing.T, _ *tenv, sess *yamux.Session) {
			st, _ := sess.OpenStream()
			_ = writeFrame(st, Header{Type: TypeControl}, MaxHeader)
			_ = writeFrame(st, Message{Type: "note"}, MaxMessage)
		},
		"second hello": func(t *testing.T, _ *tenv, sess *yamux.Session) {
			st := control(t, sess)
			_ = writeFrame(st, Message{Type: MessageHello}, MaxMessage)
		},
		"bad message": func(t *testing.T, _ *tenv, sess *yamux.Session) {
			st := control(t, sess)
			_, _ = st.Write([]byte{0, 1, '{'})
		},
		"message too large for its type": func(t *testing.T, _ *tenv, sess *yamux.Session) {
			st := control(t, sess)
			_ = writeFrame(st, Message{Type: "small", Body: json.RawMessage(`"0123456789"`)}, MaxMessage)
		},
		"message its handler refuses": func(t *testing.T, _ *tenv, sess *yamux.Session) {
			st := control(t, sess)
			_ = writeFrame(st, Message{Type: "refuse"}, MaxMessage)
		},
		"type without a handler": func(t *testing.T, _ *tenv, sess *yamux.Session) {
			st := control(t, sess)
			_ = writeFrame(st, Message{Type: "nil"}, MaxMessage)
		},
		"message flood": func(t *testing.T, _ *tenv, sess *yamux.Session) {
			st := control(t, sess)
			for range messageBurst {
				if err := writeFrame(st, Message{Type: "small", Body: json.RawMessage(`1`)}, MaxMessage); err != nil {
					return
				}
			}
		},
		"control stream closed": func(t *testing.T, _ *tenv, sess *yamux.Session) {
			_ = control(t, sess).Close()
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newTEnv(t)
			sess := e.rawDial(t, "vm1", 10)
			violate(t, e, sess)
			waitDone(t, sess.CloseChan(), "the agent's session")
			eventually(t, func() bool { return e.hub.Len() == 0 })
		})
	}
}

func eventually(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("timed out")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// garbageHandler answers a dial stream with a reply that isn't JSON.
type garbageHandler struct{ refuse string }

func (h garbageHandler) ServeStream(_ context.Context, _ Header, s *Stream) {
	if h.refuse != "" {
		s.Refuse(h.refuse)
		return
	}
	s.answered = true
	_, _ = s.Write([]byte{0, 1, '{'})
}

func TestDialProtocolViolationClosesTheTunnel(t *testing.T) {
	t.Parallel()
	e := newTEnv(t)
	c := e.dial(t, "vm1", 10)
	go c.Serve(t.Context(), garbageHandler{})
	tn := e.waitTunnel(t, "vm1")
	if _, err := tn.Dial(t.Context(), 22); !errors.Is(err, errBadFrame) {
		t.Errorf("Dial = %v", err)
	}
	waitDone(t, tn.Done(), "a tunnel whose agent sent a bad reply")
}

func TestDialClipsTheAgentsReason(t *testing.T) {
	t.Parallel()
	e := newTEnv(t)
	c := e.dial(t, "vm1", 10)
	go c.Serve(t.Context(), garbageHandler{refuse: strings.Repeat("r", 1000)})
	tn := e.waitTunnel(t, "vm1")
	_, err := tn.Dial(t.Context(), 22)
	if !errors.Is(err, ErrRefused) || len(err.Error()) > 200 {
		t.Errorf("Dial = %v", err)
	}
}

// TestTunnelAddressesAudited opens a tunnel from the certificate's
// address, then one from another address that replaces it.
func TestTunnelAddressesAudited(t *testing.T) {
	t.Parallel()
	e := newTEnv(t)
	e.mu.Lock()
	e.ips = []string{"192.0.2.1", "198.51.100.2"}
	e.issued = "192.0.2.1"
	e.mu.Unlock()
	e.dial(t, "vm1", 10)
	e.waitTunnel(t, "vm1")
	e.dial(t, "vm1", 10)
	eventually(t, func() bool {
		tn, ok := e.hub.Get(pki.Identity{Kind: pki.KindVM, ID: "vm1"})
		return ok && tn.Addr == "198.51.100.2"
	})
	eventually(t, func() bool { return len(e.audited(t)) == 2 })
	got := strings.Join(e.audited(t), "\n")
	for _, w := range []string{`agent_tunnel.replace {"agent":"vm:vm1","client_ip":"198.51.100.2","previous_ip":"192.0.2.1","replaces":"10"}`,
		`agent_tunnel.address_change {"agent":"vm:vm1","client_ip":"198.51.100.2","issued_ip":"192.0.2.1"}`} {
		if !strings.Contains(got, w) {
			t.Errorf("audit has no %s:\n%s", w, got)
		}
	}
	// The address of the certificate can't be read: logged.
	e.mu.Lock()
	e.ips = []string{"203.0.113.9"}
	e.issErr = errors.New("database gone")
	e.mu.Unlock()
	e.dial(t, "vm1", 11)
	eventually(t, func() bool { return strings.Contains(e.logs.String(), "database gone") })
}

func (e *tenv) audited(t *testing.T) []string {
	t.Helper()
	e.rec.Flush()
	rows, err := e.st.ReadDB().QueryContext(t.Context(), `SELECT action || ' ' || coalesce(details, '') FROM audit_events ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var s string
		_ = rows.Scan(&s)
		out = append(out, s)
	}
	return out
}

func TestTunnelClosedOnRevokeAndReplace(t *testing.T) {
	t.Parallel()
	e := newTEnv(t)
	c := e.dial(t, "vm1", 10)
	e.waitTunnel(t, "vm1")
	// A second tunnel of the agent replaces the first.
	c2 := e.dial(t, "vm1", 11)
	select {
	case <-c.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("the first tunnel stayed open")
	}
	eventually(t, func() bool { return e.waitTunnel(t, "vm1").Serial == "11" })
	e.hub.Revoked([]string{"11"})
	select {
	case <-c2.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("a revoked tunnel stayed open")
	}
}

func TestTunnelRefused(t *testing.T) {
	t.Parallel()
	e := newTEnv(t)
	// No certificate.
	_, err := e.tryDial(t, "", 0)
	var se *StatusError
	if !errors.As(err, &se) || se.Status != http.StatusUnauthorized || se.Code != "certificate_required" {
		t.Errorf("Dial without a certificate = %v", err)
	}
	if !strings.Contains(err.Error(), "401") {
		t.Errorf("error = %q", err)
	}
	// Revoked as the tunnel opened.
	e.mu.Lock()
	e.refuse = errors.New("revoked")
	e.mu.Unlock()
	c, err := e.tryDial(t, "vm1", 12)
	if err == nil {
		select {
		case <-c.Done():
		case <-time.After(5 * time.Second):
			t.Fatal("a refused tunnel stayed open")
		}
	}
	deadline := time.Now().Add(5 * time.Second)
	for e.hub.Len() != 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if e.hub.Len() != 0 {
		t.Error("a refused tunnel is held")
	}
	// Nothing listens: the connection fails before any answer.
	_, err = Dial(t.Context(), DialOptions{URL: "https://127.0.0.1:1", TLS: &tls.Config{MinVersion: tls.VersionTLS13}})
	if err == nil {
		t.Error("Dial to a closed port succeeded")
	}
}

func TestTunnelLimitsServerStreams(t *testing.T) {
	t.Parallel()
	e := newTEnv(t)
	c := e.dial(t, "vm1", 10)
	ended := make(chan struct{}, MaxStreams)
	go c.Serve(t.Context(), blockingHandler{ended})
	tn := e.waitTunnel(t, "vm1")
	var conns []net.Conn
	for range MaxStreams {
		conn, err := tn.Dial(t.Context(), 22)
		if err != nil {
			t.Fatal(err)
		}
		conns = append(conns, conn)
	}
	if _, err := tn.Dial(t.Context(), 22); !errors.Is(err, ErrTooManyStreams) {
		t.Errorf("Dial over the limit = %v", err)
	}
	_ = conns[0].Close()
	_ = conns[0].Close()
	// The agent lets its side go once it sees the stream end, and the
	// slot comes back once its end reaches the server.
	waitDone(t, ended, "the agent's side of the closed stream")
	waitSlot(t, tn)
	// The agent gave its own slot back as it saw the stream end, before
	// its end was sent (#165).
	conn, err := tn.Dial(t.Context(), 22)
	if err != nil {
		t.Fatalf("Dial after a close = %v", err)
	}
	// The streams end, on both sides, before the tunnel does: yamux's
	// readers spin on a closing session until it reaches their stream,
	// which on one CPU under the race detector takes seconds.
	for _, c := range append(conns[1:], conn) {
		_ = c.Close()
	}
	// Each slot found free is held, so the next wait is for another.
	for range MaxStreams {
		waitSlot(t, tn)
		tn.slots <- struct{}{}
	}
}

// TestDialAfterTheAgentsCloseIsServed fills the tunnel with streams
// whose handlers close their side first and keep running after, as a
// handler may before it returns. Each time one closes, the control
// server reads its end and closes too, and a dial at the limit as soon
// as the slot is back is served, never refused by the agent (#165).
func TestDialAfterTheAgentsCloseIsServed(t *testing.T) {
	t.Parallel()
	e := newTEnv(t)
	c := e.dial(t, "vm1", 10)
	ready := make(chan closer, MaxStreams)
	go c.Serve(t.Context(), closingHandler{ready})
	tn := e.waitTunnel(t, "vm1")
	conns := map[int]net.Conn{}
	closers := map[int]chan struct{}{}
	dial := func(port int) error {
		conn, err := tn.Dial(t.Context(), port)
		if err != nil {
			return err
		}
		conns[port] = conn
		cl := <-ready
		closers[cl.port] = cl.close
		return nil
	}
	for port := 1; port <= MaxStreams; port++ {
		if err := dial(port); err != nil {
			t.Fatal(err)
		}
	}
	for port := 1; port <= 16; port++ {
		close(closers[port])
		conn := conns[port]
		_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
		if _, err := io.Copy(io.Discard, conn); err != nil {
			t.Fatalf("reading the agent's end of stream %d: %v", port, err)
		}
		_ = conn.Close()
		waitSlot(t, tn)
		if err := dial(MaxStreams + port); err != nil {
			t.Fatalf("dial at the limit after the agent closed stream %d = %v", port, err)
		}
	}
}

// TestClientCapsLiveHandlers has a control server half-close each
// stream once the agent accepts it and open the next, to a local
// service that ignores the end: each stream's open slot comes back,
// but its handler runs on, and the agent handles at most MaxHandlers at
// once, refusing the rest as it refuses past MaxStreams.
func TestClientCapsLiveHandlers(t *testing.T) {
	t.Parallel()
	agentSide, serverSide := net.Pipe()
	log := slog.New(slog.NewJSONHandler(io.Discard, nil))
	mux := newMuxOver(agentSide)
	asess, _ := yamux.Client(mux, muxConfig(log))
	ssess, _ := yamux.Server(serverSide, muxConfig(log))
	c := &Client{sess: asess, mux: mux, cancel: func() {}, log: log}
	t.Cleanup(func() { _ = c.Close(); _ = ssess.Close() })
	var mu sync.Mutex
	live, peak := 0, 0
	ended := make(chan struct{})
	served := make(chan struct{})
	go func() {
		c.Serve(t.Context(), eofIgnoringHandler{ended: ended, live: func(d int) {
			mu.Lock()
			defer mu.Unlock()
			live += d
			peak = max(peak, live)
		}})
		close(served)
	}()
	accepted, refused := 0, 0
	for range MaxHandlers + MaxStreams {
		st, err := ssess.OpenStream()
		if err != nil {
			t.Fatal(err)
		}
		var reply Reply
		if err := writeFrame(st, Header{Type: TypeDial, Port: 22}, MaxHeader); err != nil {
			t.Fatal(err)
		}
		if err := readFrame(st, &reply, MaxHeader); err != nil {
			t.Fatal(err)
		}
		_ = st.Close()
		if !reply.OK {
			if !strings.Contains(reply.Error, "as many streams") {
				t.Fatalf("reply = %+v", reply)
			}
			refused++
			continue
		}
		accepted++
		// The handler has read the end, so its open slot is back.
		waitDone(t, ended, "the handler reading the stream's end")
	}
	mu.Lock()
	gotLive, gotPeak := live, peak
	mu.Unlock()
	if accepted != MaxHandlers || refused != MaxStreams || gotLive != MaxHandlers || gotPeak != MaxHandlers {
		t.Errorf("accepted %d, refused %d, live %d, at most %d; want %d handlers", accepted, refused, gotLive, gotPeak, MaxHandlers)
	}
	_ = ssess.Close()
	waitDone(t, served, "Serve")
}

// eofIgnoringHandler accepts every stream and reads it to its end, then
// holds on until the tunnel ends, as a local service that ignores the
// end would, counting itself in live.
type eofIgnoringHandler struct {
	ended chan<- struct{}
	live  func(int)
}

func (h eofIgnoringHandler) ServeStream(ctx context.Context, _ Header, s *Stream) {
	h.live(1)
	defer h.live(-1)
	_ = s.Accept()
	_, _ = io.Copy(io.Discard, s)
	h.ended <- struct{}{}
	<-ctx.Done()
}

// closer is a closingHandler's stream, by the port its header named,
// and the channel that closes it.
type closer struct {
	port  int
	close chan struct{}
}

// closingHandler accepts every stream, hands its closer to ready, and
// once told closes its side, then holds on until the tunnel ends.
type closingHandler struct{ ready chan<- closer }

func (h closingHandler) ServeStream(ctx context.Context, hdr Header, s *Stream) {
	_ = s.Accept()
	cl := closer{port: hdr.Port, close: make(chan struct{})}
	h.ready <- cl
	select {
	case <-cl.close:
	case <-ctx.Done():
	}
	_ = s.Close()
	<-ctx.Done()
}

// waitSlot waits for one of tn's stream slots to be free.
func waitSlot(t *testing.T, tn *Tunnel) {
	t.Helper()
	select {
	case tn.slots <- struct{}{}:
		tn.slots.give()
	case <-time.After(10 * time.Second):
		t.Fatal("no stream slot came back")
	}
}

// blockingHandler accepts every stream and holds it until the control
// server closes it, then sends on ended, when it is set.
type blockingHandler struct{ ended chan<- struct{} }

func (h blockingHandler) ServeStream(_ context.Context, _ Header, s *Stream) {
	_ = s.Accept()
	_, _ = io.Copy(io.Discard, s)
	if h.ended != nil {
		h.ended <- struct{}{}
	}
}

// silentHandler never answers.
type silentHandler struct{}

func (silentHandler) ServeStream(context.Context, Header, *Stream) {}

// hangingHandler doesn't answer until the tunnel ends.
type hangingHandler struct{}

func (hangingHandler) ServeStream(ctx context.Context, _ Header, _ *Stream) { <-ctx.Done() }

// TestDialEndsWithItsContext dials an agent that doesn't answer: Dial
// returns when its context ends, not after yamux's own timeouts.
func TestDialEndsWithItsContext(t *testing.T) {
	t.Parallel()
	e := newTEnv(t)
	c := e.dial(t, "vm1", 10)
	go c.Serve(t.Context(), hangingHandler{})
	tn := e.waitTunnel(t, "vm1")
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := DialAgent(ctx, e.hub, tn.Agent, "u1", 22, false); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("Dial = %v", err)
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Errorf("Dial took %v after its context ended", d)
	}
	if _, err := DialAgent(ctx, e.hub, pki.Identity{Kind: pki.KindVM, ID: "nobody"}, "u1", 22, false); !errors.Is(err, ErrNoTunnel) {
		t.Errorf("DialAgent(no tunnel) = %v", err)
	}
}

// TestSlotConnHalfClose closes a dial stream for writing: its slot is
// held until it is closed.
func TestSlotConnHalfClose(t *testing.T) {
	t.Parallel()
	a, b := net.Pipe()
	defer func() { _ = b.Close() }()
	s := make(slots, 1)
	s.take()
	c := newSlotConn(a, s.give)
	_ = c.CloseWrite()
	if s.take() {
		t.Fatal("CloseWrite gave the slot back")
	}
	_ = c.Close()
	_ = c.Close()
	// Once the stream is gone, here at once, the slot comes back.
	eventually(t, s.take)
}

// TestSlotConnCloseDuringRead closes a dial stream while another
// goroutine is reading it, as the gateway closes a session whose SSH
// transport is still reading: a yamux stream read by two goroutines at
// once can deadlock (#148), so the read ends before the drain starts,
// and the slot still waits for the drain.
func TestSlotConnCloseDuringRead(t *testing.T) {
	t.Parallel()
	a, b := net.Pipe()
	defer func() { _ = b.Close() }()
	s := make(slots, 1)
	s.take()
	rc := &readCountConn{Conn: a, entered: make(chan struct{}, 4), overlap: make(chan struct{}, 1)}
	c := newSlotConn(rc, s.give)
	read := make(chan error, 1)
	go func() {
		_, err := c.Read(make([]byte, 1))
		read <- err
	}()
	<-rc.entered
	_ = c.Close()
	select {
	case err := <-read:
		if !errors.Is(err, net.ErrClosed) {
			t.Errorf("Read during Close = %v", err)
		}
	case <-rc.overlap:
		t.Fatal("the drain read the stream while another Read was in progress")
	}
	// The drain is the stream's only reader now.
	<-rc.entered
	select {
	case <-rc.overlap:
		t.Fatal("two reads at once")
	default:
	}
	if s.take() {
		t.Fatal("the slot came back before the stream drained")
	}
	if _, err := c.Read(make([]byte, 1)); !errors.Is(err, net.ErrClosed) {
		t.Errorf("Read after Close = %v", err)
	}
	// What the other side still sends is drained, and once it closes,
	// the slot comes back.
	if _, err := b.Write([]byte("late")); err != nil {
		t.Fatal(err)
	}
	_ = b.Close()
	eventually(t, s.take)
}

// readCountConn reports each Read as it starts and any Read that starts
// while another is in progress. Its Close is a half-close, as a yamux
// stream's.
type readCountConn struct {
	net.Conn
	reading atomic.Int32
	entered chan struct{}
	overlap chan struct{}
}

func (*readCountConn) Close() error { return nil }

func (c *readCountConn) Read(b []byte) (int, error) {
	if c.reading.Add(1) > 1 {
		select {
		case c.overlap <- struct{}{}:
		default:
		}
	}
	defer c.reading.Add(-1)
	c.entered <- struct{}{}
	return c.Conn.Read(b)
}

// TestDialAgentCloseDuringRead closes a stream through a real tunnel
// while it is being read: the read ends with net.ErrClosed and the slot
// comes back once the agent's side has closed.
func TestDialAgentCloseDuringRead(t *testing.T) {
	t.Parallel()
	e := newTEnv(t)
	c := e.dial(t, "vm1", 10)
	go c.Serve(t.Context(), LoopbackDialer{})
	tn := e.waitTunnel(t, "vm1")
	conn, err := DialAgent(t.Context(), e.hub, tn.Agent, "u1", echoServer(t), false)
	if err != nil {
		t.Fatal(err)
	}
	echoed := make(chan string, 1)
	read := make(chan error, 1)
	go func() {
		buf := make([]byte, len("hello\n"))
		_, err := io.ReadFull(conn, buf)
		echoed <- string(buf)
		if err == nil {
			// Read again: nothing more comes until Close.
			_, err = io.Copy(io.Discard, conn)
		}
		read <- err
	}()
	if _, err := io.WriteString(conn, "hello\n"); err != nil {
		t.Fatal(err)
	}
	// Once the echo has been read, the reader is reading again.
	if got := <-echoed; got != "hello\n" {
		t.Fatalf("echo = %q", got)
	}
	_ = conn.Close()
	if err := <-read; !errors.Is(err, net.ErrClosed) {
		t.Errorf("Read during Close = %v", err)
	}
	eventually(t, func() bool { return len(tn.slots) == 0 })
}

// TestProxyClosesBothOnError fails one direction: Proxy closes both
// ends at once, though the other peer holds its connection open.
func TestProxyClosesBothOnError(t *testing.T) {
	t.Parallel()
	a1, a2 := net.Pipe()
	b1, b2 := net.Pipe()
	defer func() { _ = b2.Close() }()
	done := make(chan struct{})
	go func() { Proxy(a2, b1); close(done) }()
	_ = a1.SetDeadline(time.Now())
	// a1's peer, a2, now fails a write; force a read error on a2.
	_ = a2.SetReadDeadline(time.Now())
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Proxy waited on a held connection after an error")
	}
}

func TestClientRefusesUnservedAndExtraStreams(t *testing.T) {
	t.Parallel()
	e := newTEnv(t)
	c := e.dial(t, "vm1", 10)
	go c.Serve(t.Context(), silentHandler{})
	tn := e.waitTunnel(t, "vm1")
	if _, err := tn.Dial(t.Context(), 22); !errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), "not served") {
		t.Errorf("Dial to a silent handler = %v", err)
	}
	// A stream type the loopback dialer doesn't serve.
	r, w := net.Pipe()
	defer func() { _ = r.Close() }()
	go LoopbackDialer{}.ServeStream(t.Context(), Header{Type: "relay"}, &Stream{Conn: w})
	var reply Reply
	if err := readFrame(r, &reply, MaxHeader); err != nil || reply.OK || !strings.Contains(reply.Error, "relay") {
		t.Errorf("relay reply = %+v, %v", reply, err)
	}
}

func TestClientStreamHeaderErrors(t *testing.T) {
	t.Parallel()
	e := newTEnv(t)
	// The client logs the refused header; the server's log never has it.
	clientLogs := &logtest.Buffer{}
	c, err := Dial(t.Context(), DialOptions{URL: e.url, Hello: Hello{Version: "1.2.3"},
		Logger: slog.New(slog.NewJSONHandler(clientLogs, nil)),
		TLS: &tls.Config{RootCAs: e.ca.pool, MinVersion: tls.VersionTLS13,
			Certificates: []tls.Certificate{e.ca.issue(t, 10, "vm1", false)}}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	go c.Serve(t.Context(), LoopbackDialer{})
	tn := e.waitTunnel(t, "vm1")
	// A header too large is refused before it is read.
	st, err := tn.sess.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	_, _ = st.Write([]byte{0xff, 0xff})
	if _, err := st.Read(make([]byte, 1)); err == nil {
		t.Error("a stream with a header too large stayed open")
	}
	deadline := time.Now().Add(5 * time.Second)
	for !strings.Contains(clientLogs.String(), "reading a stream's header") {
		if time.Now().After(deadline) {
			t.Fatalf("the client didn't log the refused header:\n%s", clientLogs.String())
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestFrames(t *testing.T) {
	t.Parallel()
	var b strings.Builder
	if err := writeFrame(&b, strings.Repeat("x", 100), 10); !errors.Is(err, errTooLarge) {
		t.Errorf("writeFrame(too large) = %v", err)
	}
	if err := writeFrame(&b, func() {}, 10); err == nil {
		t.Error("writeFrame(func) succeeded")
	}
	var h Header
	if err := readFrame(strings.NewReader("\x00\x03abc"), &h, 10); err == nil {
		t.Error("readFrame(bad JSON) succeeded")
	}
	if err := readFrame(strings.NewReader("\x00\x05ab"), &h, 10); err == nil {
		t.Error("readFrame(short) succeeded")
	}
	l := muxLogger{slog.New(slog.NewJSONHandler(io.Discard, nil))}
	l.Print("a")
	l.Printf("%s", "b")
	l.Println("c")
}

func TestProxy(t *testing.T) {
	t.Parallel()
	a1, a2 := net.Pipe()
	b1, b2 := net.Pipe()
	done := make(chan struct{})
	go func() { Proxy(a2, b1); close(done) }()
	go func() { _, _ = io.WriteString(a1, "x"); _ = a1.Close() }()
	buf := make([]byte, 1)
	if _, err := io.ReadFull(b2, buf); err != nil || buf[0] != 'x' {
		t.Errorf("read %q, %v", buf, err)
	}
	_ = b2.Close()
	<-done
}

// TestServeEndsWithTheTunnel closes the tunnel from the server's side:
// Serve returns, though its context goes on.
func TestServeEndsWithTheTunnel(t *testing.T) {
	t.Parallel()
	e := newTEnv(t)
	c := e.dial(t, "vm1", 10)
	served := make(chan struct{})
	go func() { c.Serve(context.Background(), hangingHandler{}); close(served) }()
	tn := e.waitTunnel(t, "vm1")
	go func() { _, _ = tn.Dial(t.Context(), 22) }()
	_ = tn.Close()
	waitDone(t, served, "Serve")
}

// TestClientRefusesExtraStreams opens more streams than the agent
// serves at once: it refuses the extra one.
func TestClientRefusesExtraStreams(t *testing.T) {
	t.Parallel()
	e := newTEnv(t)
	c := e.dial(t, "vm1", 10)
	go c.Serve(t.Context(), blockingHandler{})
	tn := e.waitTunnel(t, "vm1")
	for range MaxStreams {
		if _, err := tn.Dial(t.Context(), 22); err != nil {
			t.Fatal(err)
		}
	}
	// Past the tunnel's own bound, as a control server that doesn't
	// keep it would.
	st, err := tn.sess.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	var reply Reply
	if err := readFrame(st, &reply, MaxHeader); err != nil || reply.OK || !strings.Contains(reply.Error, "as many streams") {
		t.Errorf("reply = %+v, %v", reply, err)
	}
}

// TestStreamConnGivesItsSlotBack checks when the agent's side of a
// stream gives its slot back: not at a deadline, but at the control
// server's end, at a write that fails, and at its own close, before the
// close is sent, and only once.
func TestStreamConnGivesItsSlotBack(t *testing.T) {
	t.Parallel()
	newConn := func() (*streamConn, net.Conn, slots) {
		open := make(slots, 1)
		open.take()
		a, b := net.Pipe()
		t.Cleanup(func() { _ = a.Close(); _ = b.Close() })
		return &streamConn{Conn: a, release: sync.OnceFunc(open.give)}, b, open
	}
	held := func(open slots) bool { return len(open) == 1 }

	c, peer, open := newConn()
	_ = c.SetReadDeadline(time.Now())
	if _, err := c.Read(make([]byte, 1)); err == nil || !held(open) {
		t.Errorf("a read past its deadline = %v, slot held %v", err, held(open))
	}
	_ = c.SetReadDeadline(time.Time{})
	_ = peer.Close()
	if _, err := c.Read(make([]byte, 1)); !errors.Is(err, io.EOF) || held(open) {
		t.Errorf("a read at the peer's end = %v, slot held %v", err, held(open))
	}

	c, peer, open = newConn()
	_ = peer.Close()
	if _, err := c.Write([]byte("x")); err == nil || held(open) {
		t.Errorf("a write after the peer's end = %v, slot held %v", err, held(open))
	}

	// The slot is back before the close reaches the peer.
	c, peer, open = newConn()
	heldAtClose := make(chan bool, 1)
	go func() {
		_, _ = io.Copy(io.Discard, peer)
		heldAtClose <- held(open)
	}()
	if _, err := c.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	_ = c.Close()
	_ = c.Close()
	if <-heldAtClose {
		t.Error("the close arrived before the slot was back")
	}
	if len(open) != 0 {
		t.Errorf("slots taken after two closes = %d", len(open))
	}
}

func TestHandlerDefaults(t *testing.T) {
	t.Parallel()
	h := Handler(HandlerOptions{Agent: func(*http.Request) (pki.Identity, string, bool) { return pki.Identity{}, "", false }})
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/agent/tunnel", nil))
	if w.Code != http.StatusUnauthorized {
		t.Errorf("status = %d", w.Code)
	}
	if err := NoRedirects(nil, nil); !errors.Is(err, http.ErrUseLastResponse) {
		t.Errorf("NoRedirects = %v", err)
	}
	// Without IssuedFrom, only a replacement is audited.
	st := storetest.New(t)
	o := HandlerOptions{Recorder: audit.New(audit.Options{Store: st})}
	tn := &Tunnel{Agent: pki.Identity{Kind: pki.KindVM, ID: "vm1"}, Serial: "1", Addr: "192.0.2.1"}
	o.auditAddress(t.Context(), tn, nil, false, slog.Default())
}

// TestTunnelHelloReportsUpgrades has an agent of another version say
// hello with a failed upgrade: the control server names its version,
// logs the agent's, and audits the failure, its strings cut.
func TestTunnelHelloReportsUpgrades(t *testing.T) {
	t.Parallel()
	e := newTEnv(t)
	cfg := &tls.Config{RootCAs: e.ca.pool, MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{e.ca.issue(t, 10, "vm1", false)}}
	c, err := Dial(t.Context(), DialOptions{URL: e.url, TLS: cfg, Hello: Hello{Version: "1.2.3", Arch: "amd64",
		UpgradeTarget: "2.0.0", UpgradeError: "bad signature " + strings.Repeat("x", 300)}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	if c.ServerVersion() != "2.0.0" {
		t.Errorf("ServerVersion = %q", c.ServerVersion())
	}
	e.waitTunnel(t, "vm1")
	eventually(t, func() bool { return len(e.audited(t)) == 1 })
	got := e.audited(t)[0]
	if !strings.HasPrefix(got, `agent.upgrade_failed {"agent":"vm:vm1","arch":"amd64","error":"bad signature xxx`) ||
		!strings.Contains(got, `...","target_version":"2.0.0","version":"1.2.3"}`) {
		t.Errorf("audit = %s", got)
	}
	for _, w := range []string{"the agent runs another version than the control server", "the agent reports a failed upgrade"} {
		if !strings.Contains(e.logs.String(), w) {
			t.Errorf("logs have no %q", w)
		}
	}
	// The same failure again is logged and not audited; another one is
	// audited.
	for _, msg := range []string{"bad signature " + strings.Repeat("x", 300), "another"} {
		c, err := Dial(t.Context(), DialOptions{URL: e.url, TLS: cfg, Hello: Hello{Version: "1.2.3", Arch: "amd64",
			UpgradeTarget: "2.0.0", UpgradeError: msg}})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Close() })
	}
	eventually(t, func() bool { return strings.Count(e.logs.String(), "the agent reports a failed upgrade") == 3 })
	eventually(t, func() bool { return len(e.audited(t)) == 2 })
	if got := e.audited(t); len(got) != 2 || !strings.Contains(got[1], `"error":"another"`) {
		t.Errorf("audits = %v", got)
	}
}

// TestHelloSaidWithoutRecorder logs a failed upgrade a control server
// without a recorder can't audit.
func TestHelloSaidWithoutRecorder(t *testing.T) {
	t.Parallel()
	logs := &logtest.Buffer{}
	HandlerOptions{}.helloSaid(t.Context(), pki.Identity{Kind: pki.KindVM, ID: "vm1"}, "ab",
		Hello{Version: "1", UpgradeTarget: "2", UpgradeError: "failed"}, slog.New(slog.NewJSONHandler(logs, nil)))
	if !strings.Contains(logs.String(), "the agent reports a failed upgrade") {
		t.Errorf("logs = %s", logs)
	}
}
