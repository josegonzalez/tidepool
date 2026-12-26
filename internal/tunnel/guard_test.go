package tunnel

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/josegonzalez/tidepool/internal/clock"
)

// frame is a yamux frame header, with body when given.
func frame(version, typ byte, flags uint16, id, length uint32, body []byte) []byte {
	b := make([]byte, frameHeaderSize, frameHeaderSize+len(body))
	b[0], b[1] = version, typ
	binary.BigEndian.PutUint16(b[2:], flags)
	binary.BigEndian.PutUint32(b[4:], id)
	binary.BigEndian.PutUint32(b[8:], length)
	return append(b, body...)
}

// guardConn serves frameGuard bytes written to it.
type guardConn struct {
	net.Conn
	r      io.Reader
	closed chan struct{}
}

func (c guardConn) Read(p []byte) (int, error) { return c.r.Read(p) }

func (c guardConn) Close() error {
	if c.closed != nil {
		c.closed <- struct{}{}
	}
	return nil
}

func TestFrameGuard(t *testing.T) {
	t.Parallel()
	now := time.Now()
	read := func(data []byte, size int) error {
		g := newFrameGuard(guardConn{r: bytes.NewReader(data)}, func() time.Time { return now })
		buf := make([]byte, size)
		for {
			if _, err := g.Read(buf); err != nil {
				if errors.Is(err, io.EOF) {
					return nil
				}
				return err
			}
		}
	}
	// A data frame's body is passed over, here split across reads, and
	// a ping in it isn't counted.
	body := bytes.Repeat(frame(0, framePing, flagSYN, 0, 1, nil), 10)
	data := frame(0, frameData, flagSYN, 1, uint32(len(body)), body) // #nosec G115 -- a test's small body.
	data = append(data, frame(0, 1, 0, 1, 5, nil)...)
	data = append(data, frame(0, framePing, 2, 0, 1, nil)...)
	data = append(data, frame(0, frameGoAway, 0, 0, 0, nil)...)
	if err := read(data, 5); err != nil {
		t.Errorf("valid frames = %v", err)
	}
	if err := read(frame(1, frameData, 0, 1, 0, nil), 64); !errors.Is(err, errFrameVersion) {
		t.Errorf("version 1 = %v", err)
	}
	if err := read(frame(0, 4, 0, 1, 0, nil), 64); !errors.Is(err, errFrameType) {
		t.Errorf("type 4 = %v", err)
	}
	pings := bytes.Repeat(frame(0, framePing, flagSYN, 0, 1, nil), pingBurst)
	if err := read(pings, 64); err != nil {
		t.Errorf("%d pings = %v", pingBurst, err)
	}
	if err := read(append(pings, pings[:frameHeaderSize]...), 64); !errors.Is(err, errPingFlood) {
		t.Errorf("%d pings = %v", pingBurst+1, err)
	}
	// Pings come back as time passes.
	g := newFrameGuard(guardConn{}, func() time.Time { return now })
	for range pingBurst {
		if err := g.ping(); err != nil {
			t.Fatal(err)
		}
	}
	now = now.Add(pingEvery)
	if err := g.ping(); err != nil {
		t.Errorf("a ping after pingEvery = %v", err)
	}
	if err := g.ping(); !errors.Is(err, errPingFlood) {
		t.Errorf("a second ping after pingEvery = %v", err)
	}
}

// rawConn opens a tunnel's WebSocket as a byte stream, for frames no
// yamux client would send.
func (e *tenv) rawConn(t *testing.T, id string, serial int64) net.Conn {
	t.Helper()
	cfg := &tls.Config{RootCAs: e.ca.pool, MinVersion: tls.VersionTLS13,
		Certificates: []tls.Certificate{e.ca.issue(t, serial, id, false)}}
	ws, _, err := websocket.Dial(t.Context(), "wss"+strings.TrimPrefix(e.url, "https")+"/agent/tunnel", //nolint:bodyclose
		&websocket.DialOptions{HTTPClient: &http.Client{Transport: &http.Transport{TLSClientConfig: cfg}}})
	if err != nil {
		t.Fatal(err)
	}
	c := websocket.NetConn(context.Background(), ws, websocket.MessageBinary)
	t.Cleanup(func() { _ = c.Close() })
	return c
}

// TestPingFloodClosesTheTunnel sends pings without reading the answers,
// as the reviewer's proof of concept did: the tunnel closes before yamux
// starts a goroutine for each, and nothing of it stays behind. The burst
// is answered first, so the excess is what closes it. Only once the
// flood is sent does the agent read again, to finish the WebSocket's
// closing handshake, which the control server's close waits up to 5
// seconds for.
func TestPingFloodClosesTheTunnel(t *testing.T) {
	t.Parallel()
	e := newTEnv(t)
	c := e.rawConn(t, "vm1", 10)
	// The control stream and its hello, in the stream's first frame.
	var body bytes.Buffer
	_ = writeFrame(&body, Header{Type: TypeControl}, MaxHeader)
	_ = writeFrame(&body, Message{Type: MessageHello}, MaxMessage)
	if _, err := c.Write(frame(0, frameData, flagSYN, 1, uint32(body.Len()), body.Bytes())); err != nil { // #nosec G115 -- small.
		t.Fatal(err)
	}
	tn := e.waitTunnel(t, "vm1")
	ping := frame(0, framePing, flagSYN, 0, 1, nil)
	if _, err := c.Write(bytes.Repeat(ping, pingBurst)); err != nil {
		t.Fatal(err)
	}
	readAnswers(t, c, pingBurst)
	flood := bytes.Repeat(ping, 1000)
	for range 100 {
		if _, err := c.Write(flood); err != nil {
			break
		}
	}
	waitDone(t, tn.Done(), "a tunnel flooded with pings")
	read := make(chan struct{})
	go func() {
		_, _ = io.Copy(io.Discard, c)
		close(read)
	}()
	waitDone(t, read, "the agent's side of a flooded tunnel")
	// The handler logs the close once its control stream's goroutine has
	// ended, after unregistering the tunnel.
	eventually(t, func() bool { return strings.Contains(e.logs.String(), "tunnel: closed") })
	if _, ok := e.hub.Get(tn.Agent); ok {
		t.Error("the hub still holds a flooded tunnel")
	}
}

// flagACK marks a yamux ping's answer.
const flagACK = 2

// readAnswers reads the yamux frames the control server sends on c until
// n of them are ping answers.
func readAnswers(t *testing.T, c net.Conn, n int) {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	defer func() { _ = c.SetReadDeadline(time.Time{}) }()
	hdr := make([]byte, frameHeaderSize)
	for n > 0 {
		if _, err := io.ReadFull(c, hdr); err != nil {
			t.Fatalf("reading the answers, %d to go: %v", n, err)
		}
		flags, length := binary.BigEndian.Uint16(hdr[2:4]), binary.BigEndian.Uint32(hdr[8:12])
		switch {
		case hdr[1] == framePing && flags&flagACK != 0:
			n--
		case hdr[1] == frameData:
			if _, err := io.CopyN(io.Discard, c, int64(length)); err != nil {
				t.Fatal(err)
			}
		}
	}
}

// TestNoHelloNoTunnel opens a tunnel that never says hello: it is never
// dialable, and closes after the hello timeout.
func TestNoHelloNoTunnel(t *testing.T) {
	t.Parallel()
	e := newTEnvHello(t, RegistryOptions{}, time.Second)
	c := e.rawConn(t, "vm1", 10)
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.Copy(io.Discard, c); errors.Is(err, os.ErrDeadlineExceeded) {
		t.Error("a tunnel without a hello stayed open")
	}
	if e.hub.Len() != 0 || !strings.Contains(e.logs.String(), "didn't say hello") {
		t.Errorf("hub %d; logs:\n%s", e.hub.Len(), e.logs.String())
	}
}

// heldHandler answers OK and never closes its side, as the reviewer's
// agent did.
type heldHandler struct{}

func (heldHandler) ServeStream(ctx context.Context, _ Header, s *Stream) {
	_ = s.Accept()
	<-ctx.Done()
}

// TestClosedDialsHoldTheirSlots closes dial streams the agent holds
// open: each keeps its slot until it is gone from the session, so the
// session never holds more than MaxStreams.
func TestClosedDialsHoldTheirSlots(t *testing.T) {
	t.Parallel()
	e := newTEnv(t)
	c := e.dial(t, "vm1", 10)
	go c.Serve(t.Context(), heldHandler{})
	tn := e.waitTunnel(t, "vm1")
	// The streams are closed together once all are open: a closed one
	// keeps its slot for at most closeTimeout of real time, which the
	// dials alone can take on a loaded machine.
	var conns []net.Conn
	for range MaxStreams {
		conn, err := tn.Dial(t.Context(), 22)
		if err != nil {
			t.Fatal(err)
		}
		conns = append(conns, conn)
	}
	for _, conn := range conns {
		_ = conn.Close()
	}
	refused := 0
	for range 2 * MaxStreams {
		conn, err := tn.Dial(t.Context(), 22)
		if errors.Is(err, ErrTooManyStreams) {
			refused++
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		_ = conn.Close()
	}
	if refused != 2*MaxStreams {
		t.Errorf("%d dials refused", refused)
	}
	if n := tn.sess.NumStreams(); n > MaxStreams+1 {
		t.Errorf("%d streams in the session", n)
	}
}

// TestProxyHalfCloseEnds ends one direction while the peer of the other
// holds its connection open: after closeTimeout both close.
func TestProxyHalfCloseEnds(t *testing.T) {
	t.Parallel()
	pair := func() (net.Conn, net.Conn) {
		ln := listen(t)
		got := make(chan net.Conn, 1)
		go func() {
			c, _ := ln.Accept()
			got <- c
		}()
		c, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		s := <-got
		t.Cleanup(func() { _ = c.Close(); _ = s.Close() })
		return c, s
	}
	x1, x2 := pair()
	y1, y2 := pair()
	clk := clock.NewFake(time.Now())
	done := make(chan struct{})
	go func() { proxy(x2, y1, clk); close(done) }()
	_ = x1.(*net.TCPConn).CloseWrite()
	// y2 sees the end, and holds its side open.
	if _, err := io.Copy(io.Discard, y2); err != nil {
		t.Fatal(err)
	}
	if err := clk.BlockUntil(t.Context(), 1); err != nil {
		t.Fatal(err)
	}
	clk.Advance(closeTimeout)
	waitDone(t, done, "a proxy with a held half")
}

func listen(t *testing.T) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	return ln
}

// TestAddressAuditedOnce reconnects from the same new address: the
// address change is audited once.
func TestAddressAuditedOnce(t *testing.T) {
	t.Parallel()
	e := newTEnv(t)
	e.mu.Lock()
	e.ips = []string{"198.51.100.2", "198.51.100.2"}
	e.issued = "192.0.2.1"
	e.mu.Unlock()
	c := e.dial(t, "vm1", 10)
	e.waitTunnel(t, "vm1")
	// "tunnel: open" is logged once the tunnel's address is audited.
	opened := func(n int) func() bool {
		return func() bool { return strings.Count(e.logs.String(), `"tunnel: open"`) >= n }
	}
	eventually(t, opened(1))
	_ = c.Close()
	eventually(t, func() bool { return e.hub.Len() == 0 })
	e.dial(t, "vm1", 10)
	eventually(t, opened(2))
	if n := len(e.audited(t)); n != 1 {
		t.Errorf("%d audit entries: %v", n, e.audited(t))
	}
	h := NewTunnelHub(RegistryOptions{})
	for i := range maxSeen + 1 {
		h.markSeen(string(rune(i)), "a")
	}
	if h.seenFrom(string(rune(0)), "a") {
		t.Error("a full registry remembers its oldest pair")
	}
}

// TestFailedAddressAuditRetried can't read the certificate's address:
// the pair isn't marked as seen, so the next tunnel audits it.
func TestFailedAddressAuditRetried(t *testing.T) {
	t.Parallel()
	e := newTEnv(t)
	e.mu.Lock()
	e.ips = []string{"198.51.100.2", "198.51.100.2"}
	e.issued = "192.0.2.1"
	e.issErr = errors.New("database gone")
	e.mu.Unlock()
	c := e.dial(t, "vm1", 10)
	first := e.waitTunnel(t, "vm1")
	eventually(t, func() bool { return strings.Contains(e.logs.String(), "database gone") })
	if e.hub.seenFrom("10", "198.51.100.2") {
		t.Error("a pair whose audit failed is marked as seen")
	}
	_ = c.Close()
	eventually(t, func() bool { return e.hub.Len() == 0 })
	e.mu.Lock()
	e.issErr = nil
	e.mu.Unlock()
	e.dial(t, "vm1", 10)
	eventually(t, func() bool { tn, ok := e.hub.Get(first.Agent); return ok && tn != first })
	// The audit follows the tunnel's registration.
	eventually(t, func() bool { return len(e.audited(t)) == 1 })
}

// TestGuardErrorSticks breaks the rules in a frame that arrives while
// yamux discards the body of a data frame for a stream it doesn't hold,
// which swallows the read's error: the next read fails too, and the
// tunnel ends.
func TestGuardErrorSticks(t *testing.T) {
	t.Parallel()
	e := newTEnv(t)
	c := e.rawConn(t, "vm1", 10)
	var body bytes.Buffer
	_ = writeFrame(&body, Header{Type: TypeControl}, MaxHeader)
	_ = writeFrame(&body, Message{Type: MessageHello}, MaxMessage)
	if _, err := c.Write(frame(0, frameData, flagSYN, 1, uint32(body.Len()), body.Bytes())); err != nil { // #nosec G115 -- small.
		t.Fatal(err)
	}
	tn := e.waitTunnel(t, "vm1")
	// Data for stream 99, which doesn't exist, split so the bad frame
	// comes in the read that refills yamux's buffer.
	junk := make([]byte, 64<<10)
	if _, err := c.Write(frame(0, frameData, 0, 99, uint32(len(junk)), junk[:len(junk)/2])); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Write(append(junk[len(junk)/2:], frame(1, frameData, 0, 1, 0, nil)...)); err != nil {
		t.Fatal(err)
	}
	waitDone(t, tn.Done(), "a tunnel after a bad frame in a discarded body")

	// The guard's own reads: the error stays, and the connection closes.
	closed := make(chan struct{}, 1)
	g := newFrameGuard(guardConn{r: bytes.NewReader(frame(1, 0, 0, 0, 0, nil)), closed: closed}, time.Now)
	buf := make([]byte, 64)
	if _, err := g.Read(buf); !errors.Is(err, errFrameVersion) {
		t.Errorf("Read = %v", err)
	}
	if _, err := g.Read(buf); !errors.Is(err, errFrameVersion) {
		t.Errorf("Read again = %v", err)
	}
	select {
	case <-closed:
	case <-time.After(5 * time.Second):
		t.Error("the guard didn't close its connection")
	}
}

// TestExpireAfterCloseKeepsTheDrain expires a stream that is already
// draining, as a late end of Dial's context does: the drain goes on.
func TestExpireAfterCloseKeepsTheDrain(t *testing.T) {
	t.Parallel()
	a, b := net.Pipe()
	defer func() { _ = b.Close() }()
	s := make(slots, 1)
	s.take()
	var expired atomic.Int32
	c := newSlotConn(deadlineConn{Conn: a, expired: &expired}, s.give)
	_ = c.Close()
	c.expire()
	if expired.Load() != 0 {
		t.Error("expire cut a draining stream's deadline short")
	}
	// Before Close, expire sets the deadline.
	c2 := newSlotConn(deadlineConn{Conn: a, expired: &expired}, nil)
	c2.expire()
	if expired.Load() != 1 {
		t.Error("expire didn't end an open stream")
	}
}

// deadlineConn counts the deadlines set to end it, and its Close is a
// half-close, as a yamux stream's.
type deadlineConn struct {
	net.Conn
	expired *atomic.Int32
}

func (deadlineConn) Close() error { return nil }

func (c deadlineConn) SetDeadline(d time.Time) error {
	if !d.After(time.Now()) {
		c.expired.Add(1)
	}
	return c.Conn.SetDeadline(d)
}
