package tunnel

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"log/slog"
	"net"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hashicorp/yamux"

	"github.com/josegonzalez/tidepool/internal/clock"
)

// containerHandler serves container streams from the listener at addr as
// though it were in the devcontainer, and says what each asked.
type containerHandler struct {
	addr  string
	asked chan Header
}

func (h containerHandler) ServeStream(ctx context.Context, hdr Header, s *Stream) {
	if hdr.Type != TypeContainer {
		LoopbackDialer{}.ServeStream(ctx, hdr, s)
		return
	}
	if h.asked != nil {
		h.asked <- hdr
	}
	c, err := net.Dial("tcp", h.addr)
	if err != nil {
		s.Refuse(err.Error())
		return
	}
	_ = s.Accept()
	s.ServeContainer(ctx, hdr, c)
}

// answering listens and calls serve with each connection.
func answering(t *testing.T, serve func(*net.TCPConn)) string {
	t.Helper()
	ln := listen(t)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go serve(c.(*net.TCPConn))
		}
	}()
	return ln.Addr().String()
}

// TestForwardHalfClose: a forward closed for writing is answered however
// late, longer than a yamux stream closed for writing lives.
func TestForwardHalfClose(t *testing.T) {
	t.Parallel()
	e := newTEnv(t)
	c := e.dial(t, "vm1", 10)
	got, answer := make(chan string, 1), make(chan struct{})
	addr := answering(t, func(c *net.TCPConn) {
		b, _ := io.ReadAll(c)
		got <- string(b)
		<-answer
		_, _ = io.WriteString(c, strings.Repeat("late", 50000))
		_ = c.Close()
	})
	asked := make(chan Header, 1)
	go c.Serve(t.Context(), containerHandler{addr, asked})
	tn := e.waitTunnel(t, "vm1")
	conn, err := tn.DialForward(t.Context(), "::1", 80)
	if err != nil {
		t.Fatal(err)
	}
	if h := <-asked; h.Host != "::1" || h.Port != 80 || h.Fallback || !h.Framed {
		t.Errorf("asked %+v", h)
	}
	sent := strings.Repeat("question", 10000)
	if n, err := io.WriteString(conn, sent); n != len(sent) || err != nil {
		t.Fatalf("wrote %d, %v", n, err)
	}
	cw := conn.(interface{ CloseWrite() error })
	if err := errors.Join(cw.CloseWrite(), cw.CloseWrite()); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write([]byte("x")); !errors.Is(err, net.ErrClosed) {
		t.Errorf("a write after CloseWrite = %v", err)
	}
	if q := <-got; q != sent {
		t.Errorf("the service read %d bytes", len(q))
	}
	// The stream itself isn't closed for writing, which would start
	// yamux's timer that cuts it closeTimeout later: it still takes a
	// frame, which the agent drops.
	if _, err := conn.(*framedConn).Conn.Write([]byte{0, 0}); err != nil {
		t.Errorf("the half-closed forward's stream is closing: %v", err)
	}
	close(answer)
	b, err := io.ReadAll(conn)
	if err != nil || len(b) != 200000 {
		t.Errorf("read %d bytes, %v", len(b), err)
	}
	_ = conn.Close()
	eventuallyFree(t, tn)
}

// eventuallyFree waits for every slot of tn to come back.
func eventuallyFree(t *testing.T, tn *Tunnel) {
	t.Helper()
	eventuallyHeld(t, tn, 0)
}

// eventuallyHeld waits for every slot of tn but n to come back.
func eventuallyHeld(t *testing.T, tn *Tunnel, n int) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for len(tn.slots) != n || len(tn.forwards)+len(tn.lookups) > 0 {
		if time.Now().After(deadline) {
			t.Fatalf("%d streams, not %d, and %d forwards are held", len(tn.slots), n, len(tn.forwards))
		}
		time.Sleep(time.Millisecond)
	}
}

// TestForwardCloseReachesASilentService: a forward the gateway closes
// lets go of a service that neither reads nor writes, half closed or
// not, and gives its place back.
func TestForwardCloseReachesASilentService(t *testing.T) {
	t.Parallel()
	e := newTEnv(t)
	c := e.dial(t, "vm1", 10)
	open, over := make(chan struct{}), make(chan struct{}, 2)
	addr := answering(t, func(c *net.TCPConn) {
		<-open
		// Writing until it fails notices the end without a read.
		for {
			if _, err := c.Write([]byte("x")); err != nil {
				over <- struct{}{}
				return
			}
			time.Sleep(time.Millisecond)
		}
	})
	go c.Serve(t.Context(), containerHandler{addr: addr})
	tn := e.waitTunnel(t, "vm1")
	for _, half := range []bool{false, true} {
		conn, err := tn.DialForward(t.Context(), "", 80)
		if err != nil {
			t.Fatal(err)
		}
		if half {
			_ = conn.(*framedConn).CloseWrite()
		}
		_ = conn.Close()
	}
	eventuallyFree(t, tn)
	close(open)
	for range 2 {
		waitDone(t, over, "the service's connection")
	}
}

// TestForwardsLeaveStreams fills the server's forwards into the
// devcontainer: the next is refused as one too many, and sessions,
// previews and a refresh still get through.
func TestForwardsLeaveStreams(t *testing.T) {
	t.Parallel()
	e := newTEnv(t)
	c := e.dial(t, "vm1", 10)
	addr := answering(t, func(c *net.TCPConn) { _, _ = io.Copy(c, c); _ = c.Close() })
	refreshed := make(chan struct{}, 1)
	go c.Serve(t.Context(), refreshing{containerHandler{addr: addr}, refreshed})
	tn := e.waitTunnel(t, "vm1")
	var mu sync.Mutex
	var conns []net.Conn
	var full int
	var wg sync.WaitGroup
	for range MaxStreams {
		wg.Go(func() {
			conn, err := tn.DialForward(t.Context(), "localhost", 80)
			mu.Lock()
			defer mu.Unlock()
			switch {
			case errors.Is(err, ErrTooManyForwards):
				full++
			case err != nil:
				t.Error(err)
			default:
				conns = append(conns, conn)
			}
		})
	}
	wg.Wait()
	if len(conns) != MaxContainerForwards || full != MaxStreams-MaxContainerForwards {
		t.Fatalf("%d forwards open, %d refused", len(conns), full)
	}
	port := echoServer(t)
	session, err := tn.Dial(t.Context(), port)
	if err != nil {
		t.Fatalf("a session: %v", err)
	}
	preview, err := tn.DialPreview(t.Context(), 80, true)
	if err != nil {
		t.Fatalf("a preview: %v", err)
	}
	if err := tn.Refresh(t.Context()); err != nil {
		t.Fatalf("a refresh: %v", err)
	}
	waitDone(t, refreshed, "the refresh")
	_, _ = session.Close(), preview.Close()
	// One ended makes room for one.
	_ = conns[0].Close()
	deadline := time.Now().Add(10 * time.Second)
	for {
		if conns[0], err = tn.DialForward(t.Context(), "localhost", 80); err == nil {
			break
		}
		if !errors.Is(err, ErrTooManyForwards) || time.Now().After(deadline) {
			t.Fatal(err)
		}
		time.Sleep(time.Millisecond)
	}
	for _, c := range conns {
		_ = c.Close()
	}
	eventuallyFree(t, tn)

	// Streams of other kinds leave a forward none.
	for range MaxStreams - keptFromOthers {
		tn.slots <- struct{}{}
	}
	if _, err := tn.DialForward(t.Context(), "localhost", 80); !errors.Is(err, ErrTooManyStreams) {
		t.Errorf("DialForward on a busy tunnel = %v", err)
	}
	// Forwards that wait for the agent's answers end with their
	// connection, and with the tunnel.
	for range containerLookups {
		tn.lookups <- struct{}{}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := tn.DialForward(ctx, "localhost", 80); !errors.Is(err, context.Canceled) {
		t.Errorf("DialForward of a closed connection = %v", err)
	}
	_ = tn.Close()
	if _, err := tn.DialForward(t.Context(), "localhost", 80); !errors.Is(err, ErrNoTunnel) {
		t.Errorf("DialForward of a closed tunnel = %v", err)
	}
}

// refreshing answers refresh streams and passes the rest on.
type refreshing struct {
	containerHandler
	refreshed chan struct{}
}

func (h refreshing) ServeStream(ctx context.Context, hdr Header, s *Stream) {
	if hdr.Type == TypeRefresh {
		_ = s.Accept()
		h.refreshed <- struct{}{}
		return
	}
	h.containerHandler.ServeStream(ctx, hdr, s)
}

// oldAgent refuses stream types it doesn't know as agents did before
// container streams, without a code.
type oldAgent struct{}

func (oldAgent) ServeStream(ctx context.Context, h Header, s *Stream) {
	if h.Type != TypeDial {
		s.answered = true
		_ = writeFrame(s.Conn, Reply{Error: "the agent doesn't serve these streams"}, MaxHeader)
		return
	}
	LoopbackDialer{}.ServeStream(ctx, h, s)
}

// TestForwardThroughAnOldAgent: an agent of a version without container
// streams has no devcontainer to forward into, and its server's previews
// are on its loopback.
func TestForwardThroughAnOldAgent(t *testing.T) {
	t.Parallel()
	e := newTEnv(t)
	c := e.dial(t, "vm1", 10)
	go c.Serve(t.Context(), oldAgent{})
	tn := e.waitTunnel(t, "vm1")
	if _, err := tn.DialForward(t.Context(), "localhost", 80); !errors.Is(err, ErrNoContainer) {
		t.Errorf("DialForward = %v", err)
	}
	conn, err := tn.DialPreview(t.Context(), echoServer(t), false)
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()
	// Its other refusals are refusals.
	var refused *RefusedError
	if err := tn.Refresh(t.Context()); !errors.As(err, &refused) || refused.Reason != "the agent doesn't serve these streams" {
		t.Errorf("Refresh = %v", err)
	}
}

func TestFramedConn(t *testing.T) {
	t.Parallel()
	var b bytes.Buffer
	w := &framedConn{Conn: bufConn{&b, nil}}
	long := strings.Repeat("x", maxChunk+5)
	if n, err := w.Write([]byte(long)); n != len(long) || err != nil {
		t.Fatalf("wrote %d, %v", n, err)
	}
	if b.Len() != len(long)+4 {
		t.Errorf("%d bytes in the stream", b.Len())
	}
	_ = w.CloseWrite()
	whole := bytes.Clone(b.Bytes())
	r := &framedConn{Conn: bufConn{&b, nil}}
	if n, err := r.Read(nil); n != 0 || err != nil {
		t.Errorf("an empty read = %d, %v", n, err)
	}
	if got, err := io.ReadAll(r); err != nil || string(got) != long {
		t.Errorf("read %d bytes, %v", len(got), err)
	}
	if _, err := r.Read(make([]byte, 1)); err != io.EOF {
		t.Errorf("a read after the end = %v", err)
	}
	// A stream cut anywhere before the empty frame isn't an end.
	for _, n := range []int{0, 1, 100, maxChunk + 2, len(whole) - 2, len(whole) - 1} {
		r := &framedConn{Conn: bufConn{bytes.NewBuffer(whole[:n]), nil}}
		if _, err := io.ReadAll(r); !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Errorf("cut at %d = %v", n, err)
		}
	}
	bad := &framedConn{Conn: bufConn{&b, net.ErrClosed}}
	if n, err := bad.Write([]byte("x")); n != 0 || err == nil {
		t.Errorf("a failed write = %d, %v", n, err)
	}
}

// bufConn is a connection over a buffer, whose writes fail with err.
type bufConn struct {
	b   *bytes.Buffer
	err error
}

func (c bufConn) Read(p []byte) (int, error) { return c.b.Read(p) }
func (c bufConn) Write(p []byte) (int, error) {
	if c.err != nil {
		return 0, c.err
	}
	return c.b.Write(p)
}
func (bufConn) Close() error                     { return nil }
func (bufConn) LocalAddr() net.Addr              { return nil }
func (bufConn) RemoteAddr() net.Addr             { return nil }
func (bufConn) SetDeadline(time.Time) error      { return nil }
func (bufConn) SetReadDeadline(time.Time) error  { return nil }
func (bufConn) SetWriteDeadline(time.Time) error { return nil }

// TestStreamGoneFromAStalledService: a stream the control server closed
// lets go of a service that stopped reading with more waiting for it
// than the agent reads ahead, and its place among the agent's streams
// comes back.
func TestStreamGoneFromAStalledService(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		relay  func(s, c net.Conn, clk clock.Clock)
		framed bool
	}{"forward": {relayForward, true}, "proxy": {proxy, false}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			agentSide, serverSide := net.Pipe()
			log := slog.New(slog.DiscardHandler)
			agent, _ := yamux.Client(agentSide, muxConfig(log))
			cfg := muxConfig(log)
			// What yamux waits before it resets a closed stream.
			cfg.StreamCloseTimeout = 20 * time.Millisecond
			server, _ := yamux.Server(serverSide, cfg)
			t.Cleanup(func() { _ = agent.Close(); _ = server.Close() })
			st, err := server.OpenStream()
			if err != nil {
				t.Fatal(err)
			}
			accepted, err := agent.AcceptStream()
			if err != nil {
				t.Fatal(err)
			}
			released := make(chan struct{})
			s := &streamConn{Conn: accepted, release: sync.OnceFunc(func() { close(released) })}
			service, near := net.Pipe()
			t.Cleanup(func() { _ = service.Close() })
			clk := clock.NewFake(time.Now())
			done := make(chan struct{})
			go func() { tc.relay(s, near, clk); close(done) }()
			var w io.Writer = st
			if tc.framed {
				w = &framedConn{Conn: st}
			}
			if _, err := w.Write(make([]byte, pourBuffers*pourBuffer+100<<10)); err != nil {
				t.Fatal(err)
			}
			if err := clk.BlockUntil(t.Context(), 1); err != nil {
				t.Fatal(err)
			}
			// A service that is slow, on a stream that is there, is
			// waited for.
			clk.Advance(probeEvery)
			select {
			case <-done:
				t.Fatal("a slow service was cut off")
			default:
			}
			_ = st.Close()
			eventually(t, func() bool {
				clk.Advance(probeEvery)
				select {
				case <-done:
					return true
				default:
					return false
				}
			})
			waitDone(t, released, "the stream's place")
			if _, err := service.Read(make([]byte, 1)); err != io.EOF {
				t.Errorf("the service's connection = %v", err)
			}
		})
	}
}

// TestSlowServiceGetsItAll: what a service is slow to take reaches it in
// order, though its stream was read ahead.
func TestSlowServiceGetsItAll(t *testing.T) {
	t.Parallel()
	var want bytes.Buffer
	for i := range 40000 {
		_ = binary.Write(&want, binary.BigEndian, uint64(i))
	}
	service, near := net.Pipe()
	got := make(chan []byte, 1)
	go func() {
		b, _ := io.ReadAll(service)
		got <- b
	}()
	src := bytes.NewReader(want.Bytes())
	over := make(chan error, 1)
	if err := pour(near, src, src, clock.New(), func(err error) { over <- err }); err != nil {
		t.Fatal(err)
	}
	_ = near.Close()
	if err := <-over; err != nil || !bytes.Equal(<-got, want.Bytes()) {
		t.Errorf("poured something else, %v", err)
	}
	// A service that fails takes nothing more, and the rest is dropped.
	_, gone := net.Pipe()
	_ = gone.Close()
	src = bytes.NewReader(want.Bytes())
	if err := pour(gone, src, src, clock.New(), func(err error) { over <- err }); err == nil {
		t.Error("poured into a closed connection")
	}
	if err := <-over; err != nil || src.Len() != 0 {
		t.Errorf("%d bytes were left, %v", src.Len(), err)
	}
}

// TestForwardOnAFullTunnel: with no stream left to ask the agent with,
// a forward goes by its last answer: to sshd when there was no
// devcontainer, and otherwise it is refused.
func TestForwardOnAFullTunnel(t *testing.T) {
	t.Parallel()
	e := newTEnv(t)
	c := e.dial(t, "vm1", 10)
	addr := answering(t, func(c *net.TCPConn) { _, _ = io.Copy(io.Discard, c); _ = c.Close() })
	h := &toggled{in: containerHandler{addr: addr}}
	go c.Serve(t.Context(), h)
	tn := e.waitTunnel(t, "vm1")
	clk := clock.NewFake(time.Now())
	tn.clock = clk
	taken := 0
	fill := func() {
		for tn.takeSlot(keptFromOthers) {
			taken++
		}
	}
	empty := func() {
		for ; taken > 0; taken-- {
			tn.giveSlot()
		}
		eventuallyFree(t, tn)
	}
	forward := func(want error) {
		t.Helper()
		conn, err := tn.DialForward(t.Context(), "localhost", 80)
		if conn != nil {
			_ = conn.Close()
		}
		if !errors.Is(err, want) {
			t.Errorf("DialForward = %v, want %v", err, want)
		}
		// A refused stream holds its place too until it is gone, and
		// would leave one free after fill.
		eventuallyHeld(t, tn, taken)
	}
	fill()
	if n := len(tn.slots); n != MaxStreams-keptFromOthers {
		t.Errorf("%d streams taken", n)
	}
	// Never asked.
	forward(ErrTooManyStreams)
	empty()
	forward(ErrNoContainer)
	fill()
	forward(ErrNoContainer)
	// The answer may be out of date after a while.
	clk.Advance(containerAnswerFor)
	forward(ErrTooManyStreams)
	empty()
	forward(ErrNoContainer)
	h.on.Store(true)
	forward(nil)
	fill()
	forward(ErrTooManyStreams)
	empty()
	// An agent that is full can't be asked either, and a question that
	// was cut short changes nothing.
	h.on.Store(false)
	forward(ErrNoContainer)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := tn.DialForward(ctx, "localhost", 80); err == nil {
		t.Error("a canceled forward opened")
	}
	eventuallyFree(t, tn)
	h.full.Store(true)
	forward(ErrNoContainer)
	h.full.Store(false)
	h.on.Store(true)
	forward(nil)
	h.full.Store(true)
	forward(ErrTooManyStreams)
}

// toggled serves container streams with in while on, answers that it is
// full while full, and otherwise has no devcontainer.
type toggled struct {
	in       containerHandler
	on, full atomic.Bool
}

func (h *toggled) ServeStream(ctx context.Context, hdr Header, s *Stream) {
	switch {
	case h.full.Load():
		s.answered = true
		refuseFull(s.Conn)
	case h.on.Load():
		h.in.ServeStream(ctx, hdr, s)
	default:
		s.RefuseNoContainer()
	}
}

// TestTakeSlotKeeps: forwards that come together never take a stream
// kept from them.
func TestTakeSlotKeeps(t *testing.T) {
	t.Parallel()
	tn := &Tunnel{slots: make(slots, MaxStreams)}
	var most atomic.Int64
	var wg sync.WaitGroup
	for range 2 * MaxStreams {
		wg.Go(func() {
			for range 200 {
				if tn.takeSlot(keptFromOthers) {
					n := int64(len(tn.slots))
					for m := most.Load(); n > m && !most.CompareAndSwap(m, n); m = most.Load() {
						continue
					}
					runtime.Gosched()
					tn.slots.give()
				}
			}
		})
	}
	wg.Wait()
	if got := most.Load(); got > MaxStreams-keptFromOthers {
		t.Errorf("%d streams were taken at once", got)
	}
}
