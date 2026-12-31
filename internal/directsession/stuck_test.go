package directsession

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/gateway"
)

// ackTap is a resumable tap that keeps nothing of what it is sent.
type ackTap struct {
	mu     sync.Mutex
	saved  uint64
	closed chan string
	// missing is set once the agent says that the end may be.
	missing atomic.Bool
}

func (a *ackTap) Request(bool, string, []byte) error { return nil }
func (a *ackTap) Output([]byte) error                { return nil }
func (a *ackTap) Input([]byte) error                 { return nil }
func (a *ackTap) EndMissing()                        { a.missing.Store(true) }
func (a *ackTap) Close(reason string)                { a.closed <- reason }
func (a *ackTap) Resumable() (string, string, bool)  { return "s-1", "token", true }
func (a *ackTap) Suspend(uint64) error               { a.closed <- "suspended"; return nil }
func (a *ackTap) Checkpoint(n uint64) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.saved = n
	return nil
}

func (a *ackTap) holds() uint64 {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.saved
}

type ackTapper chan *ackTap

func (a ackTapper) Open(context.Context, gateway.TapInfo) gateway.SessionTap {
	t := &ackTap{closed: make(chan string, 1)}
	a <- t
	return t
}

// startAcked starts a session the agent saves, and returns its
// recorder's connection, the Server's end of it, and its tap.
func startAcked(t *testing.T, srv *Server, path string, taps ackTapper) (net.Conn, *net.UnixConn, *ackTap) {
	t.Helper()
	had := srv.sessions()
	c := dialT(t, path)
	_ = WriteJSON(c, FrameHello, Hello{Request: RequestShell, PTY: true})
	expectIn(t, c, FrameAccept)
	tap := recv(t, taps, "the session's tap")
	for sc := range srv.sessions() {
		if had[sc] == nil {
			return c, sc, tap
		}
	}
	t.Fatal("the server doesn't have the session")
	return nil, nil, nil
}

// stick has the session's recorder send output and never read, until the
// agent's answer to it is stuck.
func stick(t *testing.T, srv *Server, c net.Conn, sc *net.UnixConn) {
	t.Helper()
	l := srv.liveOf(sc)
	// So that fewer unread answers fill it.
	_ = sc.SetWriteBuffer(4 << 10)
	sent := make(chan struct{})
	go func() {
		defer close(sent)
		b := make([]byte, MaxFrame)
		for WriteFrame(c, FrameOutput, b) == nil {
		}
	}()
	t.Cleanup(func() { _ = c.Close(); <-sent })
	held := 0
	until(t, "the agent's answer to be stuck", func() bool {
		if l.mu.TryLock() {
			l.mu.Unlock()
			held = 0
			return false
		}
		held++
		time.Sleep(5 * time.Millisecond)
		return held > 20
	})
}

// TestEndStuckRecorder: a recorder that sends and never reads holds up
// neither the end of its session, nor the others', nor the Server.
func TestEndStuckRecorder(t *testing.T) {
	t.Parallel()
	taps := make(ackTapper, 4)
	clk := clock.NewFake(time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC))
	path := filepath.Join(socketDir(t), "run", "s.sock")
	srv, stop := serve(t, path, taps, clk)
	srv.writeBy = func() time.Time { return time.Now().Add(time.Hour) }
	c, sc, tap := startAcked(t, srv, path, taps)
	other, _, otherTap := startAcked(t, srv, path, taps)
	stick(t, srv, c, sc)
	ended := make(chan int, 1)
	go func() { ended <- srv.End(1000, "gone") }()
	expectIn(t, other, FrameEnd)
	// Each session has its ticker, and now the end of its time.
	blockUntil(t, clk, 4)
	clk.Advance(endTimeout)
	if n := recv(t, ended, "the sessions' end"); n != 2 {
		t.Errorf("ended %d sessions, want 2", n)
	}
	for _, tp := range []*ackTap{tap, otherTap} {
		if r := recv(t, tp.closed, "the session's end"); r != EndedReason {
			t.Errorf("reason = %q, want %q", r, EndedReason)
		}
	}
	stopped := make(chan struct{})
	go func() { stop(); close(stopped) }()
	recv(t, stopped, "the server's stop")
}

// TestStopWithStuckRecorder: nor does it hold up the agent's stop, which
// leaves the session for the next agent.
func TestStopWithStuckRecorder(t *testing.T) {
	t.Parallel()
	taps := make(ackTapper, 4)
	path := filepath.Join(socketDir(t), "run", "s.sock")
	srv, stop := serve(t, path, taps, nil)
	srv.writeBy = func() time.Time { return time.Now().Add(time.Hour) }
	c, sc, tap := startAcked(t, srv, path, taps)
	stick(t, srv, c, sc)
	stopped := make(chan struct{})
	go func() { stop(); close(stopped) }()
	recv(t, stopped, "the server's stop")
	if r := recv(t, tap.closed, "the session's end"); r != "suspended" {
		t.Errorf("the session ended with %q, want it suspended", r)
	}
}

// TestDropStuckRecorder: the session of a recorder that sends and never
// reads is closed once its answer is late, and the others go on.
func TestDropStuckRecorder(t *testing.T) {
	t.Parallel()
	taps := make(ackTapper, 4)
	path := filepath.Join(socketDir(t), "run", "s.sock")
	srv, _ := serve(t, path, taps, nil)
	srv.writeBy = func() time.Time { return time.Now().Add(time.Second) }
	c, sc, tap := startAcked(t, srv, path, taps)
	other, _, _ := startAcked(t, srv, path, taps)
	_ = sc.SetWriteBuffer(4 << 10)
	b := make([]byte, MaxFrame)
	_ = c.SetWriteDeadline(time.Now().Add(waitTime))
	for err := error(nil); err == nil; {
		if err = WriteFrame(c, FrameOutput, b); errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatal("its connection is still open")
		}
	}
	if r := recv(t, tap.closed, "the session's end"); r != gateway.EndClient || !tap.missing.Load() {
		t.Errorf("reason = %q, want %q; missing %v, want true", r, gateway.EndClient, tap.missing.Load())
	}
	if n := srv.Notify(notice); n != 1 {
		t.Errorf("notified %d sessions, want 1", n)
	}
	expectIn(t, other, FrameNotice)
}

// TestPausedRecorderKeepsItsSession: a recorder that is stopped, and so
// reads nothing, has at most DefaultMaxBuffer the agent hasn't said it
// saved. The answers to that, and notices, never wait for it: the
// session goes on however long it was stopped.
func TestPausedRecorderKeepsItsSession(t *testing.T) {
	t.Parallel()
	taps := make(ackTapper, 4)
	path := filepath.Join(socketDir(t), "run", "s.sock")
	srv, _ := serve(t, path, taps, nil)
	c, sc, tap := startAcked(t, srv, path, taps)
	b := make([]byte, 16<<10)
	const frames = DefaultMaxBuffer / (16 << 10)
	_ = c.SetWriteDeadline(time.Now().Add(waitTime))
	for range frames {
		if err := WriteFrame(c, FrameOutput, b); err != nil {
			t.Fatal(err)
		}
	}
	until(t, "the agent to save it", func() bool { return tap.holds() == frames })
	const notices = 10
	for range notices {
		if srv.Notify(notice) != 1 {
			t.Fatal("the notice wasn't written")
		}
	}
	if !srv.liveOf(sc).notified() {
		t.Fatal("the session was closed")
	}
	// It reads again. Notices may come before the last Ack, which the
	// agent sends just after the tap holds what it is for.
	const acks = frames * (16 << 10) / ackEvery
	acked, noticed := 0, 0
	_ = c.SetReadDeadline(time.Now().Add(waitTime))
	for acked < acks || noticed < notices {
		typ, p, err := ReadFrame(c)
		if err != nil {
			t.Fatalf("after %d Acks and %d notices: %v", acked, noticed, err)
		}
		switch typ {
		case FrameAck:
			acked++
			var a Ack
			if err := json.Unmarshal(p, &a); err != nil || a.Frames != uint64(acked*frames/acks) {
				t.Errorf("Ack %d = %s, %v; want %d frames", acked, p, err, acked*frames/acks)
			}
		case FrameNotice:
			noticed++
		default:
			t.Fatalf("frame = %q %s, want an Ack or a notice", typ, p)
		}
	}
	if acked != acks || noticed != notices {
		t.Errorf("got %d Acks and %d notices, want %d and %d", acked, noticed, acks, notices)
	}
	_ = WriteJSON(c, FrameClose, Close{Reason: gateway.EndTarget})
	if r := recv(t, tap.closed, "the session's end"); r != gateway.EndTarget {
		t.Errorf("reason = %q, want %q", r, gateway.EndTarget)
	}
}
