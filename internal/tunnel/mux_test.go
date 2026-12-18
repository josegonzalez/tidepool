package tunnel

import (
	"errors"
	"io"
	"log/slog"
	"net"
	"syscall"
	"testing"
	"time"

	"github.com/hashicorp/yamux"
)

// heldConn is a connection whose Close waits until release is closed,
// as a WebSocket's does while its closing handshake waits on a peer
// that is gone.
type heldConn struct {
	net.Conn
	release chan struct{}
}

func (c heldConn) Close() error {
	<-c.release
	return c.Conn.Close()
}

// processCPU is the CPU time the test process has used.
func processCPU(t *testing.T) time.Duration {
	t.Helper()
	var ru syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &ru); err != nil {
		t.Fatal(err)
	}
	return time.Duration(ru.Utime.Nano() + ru.Stime.Nano())
}

// heldSession is a session over a connection whose Close is held, its
// peer accepting the streams it opens and leaving them alone.
type heldSession struct {
	mux     *muxConn
	sess    *yamux.Session
	peer    chan net.Conn
	release chan struct{}
}

func newHeldSession(t *testing.T) *heldSession {
	t.Helper()
	a, b := net.Pipe()
	log := slog.New(slog.NewJSONHandler(io.Discard, nil))
	h := &heldSession{peer: make(chan net.Conn, 16), release: make(chan struct{})}
	h.mux = newMuxOver(heldConn{Conn: a, release: h.release})
	h.sess, _ = yamux.Client(h.mux, muxConfig(log))
	peer, _ := yamux.Server(b, muxConfig(log))
	t.Cleanup(func() {
		h.unhold()
		_ = h.sess.Close()
		_ = peer.Close()
	})
	go func() {
		for {
			st, err := peer.AcceptStream()
			if err != nil {
				return
			}
			h.peer <- st
		}
	}()
	return h
}

func (h *heldSession) unhold() {
	select {
	case <-h.release:
	default:
		close(h.release)
	}
}

func (h *heldSession) open(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	st, err := h.sess.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	c := h.mux.stream(st)
	// The stream reaches the peer with its first frame.
	if _, err := c.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	return c, <-h.peer
}

// busy waits until n reads or writes are in progress on the session's
// streams.
func (h *heldSession) busy(t *testing.T, n int) {
	t.Helper()
	eventually(t, func() bool {
		h.mux.mu.Lock()
		defer h.mux.mu.Unlock()
		total := 0
		for _, k := range h.mux.busy {
			total += k
		}
		return total == n
	})
}

// TestSessionCloseEndsBlockedStreams closes a session while reads and a
// write are blocked on its streams, its connection's Close held as a
// WebSocket's is while its closing handshake waits on a peer that is
// gone. yamux wakes them when the close begins and ends the streams
// only once the connection's Close returns, and each would spin
// meanwhile (#167); they return while the close is still held instead,
// the reads with io.EOF and the write with yamux.ErrStreamClosed.
func TestSessionCloseEndsBlockedStreams(t *testing.T) {
	t.Parallel()
	h := newHeldSession(t)
	const readers = 8
	readErrs, writeErr := make(chan error, readers), make(chan error, 1)
	for range readers {
		c, _ := h.open(t)
		go func() {
			_, err := c.Read(make([]byte, 1))
			readErrs <- err
		}()
	}
	// The writer fills the stream's window, which the peer never reads,
	// so its next write waits for a window update.
	w, _ := h.open(t)
	if _, err := w.Write(make([]byte, streamWindow-1)); err != nil {
		t.Fatal(err)
	}
	go func() {
		_, err := w.Write([]byte("x"))
		writeErr <- err
	}()
	h.busy(t, readers+1)
	closed := make(chan struct{})
	start := processCPU(t)
	go func() { _ = h.sess.Close(); close(closed) }()
	timeout := time.After(10 * time.Second)
	for i := range readers + 1 {
		var err error
		select {
		case err = <-readErrs:
			if !errors.Is(err, io.EOF) {
				t.Errorf("a blocked read ended with %v", err)
			}
		case err = <-writeErr:
			if !errors.Is(err, yamux.ErrStreamClosed) {
				t.Errorf("a blocked write ended with %v", err)
			}
		case <-timeout:
			t.Fatalf("%d of %d blocked reads and writes went on with the connection's close held; the process used %v of CPU meanwhile",
				readers+1-i, readers+1, processCPU(t)-start)
		}
	}
	select {
	case <-closed:
		t.Fatal("the session closed though its connection's close is held")
	default:
	}
	h.unhold()
	waitDone(t, closed, "the session's close")
}

// TestStreamsOfAClosedConn reads, writes and sets deadlines on a
// stream once its session's connection is closing: what the stream
// still buffers is read, then reads end with io.EOF at once, though a
// deadline set later is in the future, and writes fail with
// yamux.ErrStreamClosed, though the stream has window left.
func TestStreamsOfAClosedConn(t *testing.T) {
	t.Parallel()
	h := newHeldSession(t)
	c, peer := h.open(t)
	if _, err := peer.Write([]byte("buffered")); err != nil {
		t.Fatal(err)
	}
	// The bytes came in one frame: once one is read, the rest is
	// buffered.
	buf := make([]byte, 16)
	if _, err := io.ReadFull(c, buf[:1]); err != nil {
		t.Fatal(err)
	}
	go func() { _ = h.sess.Close() }()
	eventually(t, h.mux.isClosed)
	if n, err := c.Read(buf); string(buf[:n]) != "uffered" || err != nil {
		t.Errorf("read %q, %v of what was buffered", buf[:n], err)
	}
	for _, set := range []func(time.Time) error{c.SetDeadline, c.SetReadDeadline} {
		_ = set(time.Now().Add(time.Hour))
		if _, err := c.Read(buf); !errors.Is(err, io.EOF) {
			t.Errorf("a read of a closing session's stream = %v", err)
		}
	}
	_ = c.SetWriteDeadline(time.Now().Add(time.Hour))
	if _, err := c.Write([]byte("x")); !errors.Is(err, yamux.ErrStreamClosed) {
		t.Errorf("a write to a closing session's stream = %v", err)
	}
}
