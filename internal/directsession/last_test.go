package directsession

import (
	"context"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/gateway"
	"github.com/josegonzalez/tidepool/internal/recording"
)

// lastTap is a resumableTap whose input waits for pass, so what comes after
// it is still unread by the agent.
type lastTap struct {
	*resumableTap
	reached chan struct{}
	pass    chan struct{}
	missing atomic.Bool
}

func (l *lastTap) EndMissing() { l.missing.Store(true) }

func (l *lastTap) Input(p []byte) error {
	if string(p) == "wait" {
		close(l.reached)
		<-l.pass
	}
	return l.resumableTap.Input(p)
}

type lastTapper chan *lastTap

func (l lastTapper) Open(_ context.Context, info gateway.TapInfo) gateway.SessionTap {
	t := &lastTap{resumableTap: newResumer().open(info), reached: make(chan struct{}), pass: make(chan struct{})}
	l <- t
	return t
}

// startLast starts a session whose agent is busy with its first input. stop
// stops the agent.
func startLast(t *testing.T) (srv *Server, stop func(), clk *clock.Fake, c net.Conn, tap *lastTap) {
	t.Helper()
	taps := make(lastTapper, 1)
	path := filepath.Join(socketDir(t), "s.sock")
	clk = clock.NewFake(time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC))
	srv, stop = serve(t, path, taps, clk)
	c = dialT(t, path)
	_ = c.SetDeadline(time.Now().Add(waitTime))
	_ = WriteJSON(c, FrameHello, Hello{Request: RequestShell, PTY: true})
	expectIn(t, c, FrameAccept)
	tap = recv(t, taps, "the session's tap")
	_ = WriteFrame(c, FrameInput, []byte("wait"))
	recv(t, tap.reached, "the first input")
	return srv, stop, clk, c, tap
}

// TestLastInputIsRecorded: what a recorder passed on before it was told of
// the end is recorded, and what it says of the end then changes nothing.
func TestLastInputIsRecorded(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		// then is what it sends once the session was ended.
		then              func(c net.Conn)
		in, out, requests string
	}{
		"it closes its connection": {func(net.Conn) {}, "wait1", "one", "pty-req,shell"},
		"input before it reads the end": {func(c net.Conn) {
			_ = WriteFrame(c, FrameInput, []byte("2"))
			_ = WriteFrame(c, FrameOutput, []byte("two"))
			_ = WriteJSON(c, FrameResize, Size{Cols: 90, Rows: 30})
		}, "wait12", "onetwo", "pty-req,shell,window-change"},
		"an exit status": {func(c net.Conn) {
			zero := 0
			_ = WriteJSON(c, FrameExit, Exit{Status: &zero})
			_ = WriteFrame(c, FrameInput, []byte("2"))
		}, "wait12", "one", "pty-req,shell"},
		"its own end": {func(c net.Conn) {
			_ = WriteJSON(c, FrameClose, Close{Reason: gateway.EndClient})
			_ = WriteFrame(c, FrameInput, []byte("2"))
		}, "wait1", "one", "pty-req,shell"},
		"a frame there isn't": {func(c net.Conn) {
			_ = WriteFrame(c, 'z', nil)
			_ = WriteFrame(c, FrameInput, []byte("2"))
		}, "wait1", "one", "pty-req,shell"},
		"half a frame": {func(c net.Conn) { _, _ = c.Write([]byte{FrameInput, 0, 0, 0, 9, 'x'}) }, "wait1", "one", "pty-req,shell"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			srv, _, _, conn, tap := startLast(t)
			_ = WriteFrame(conn, FrameInput, []byte("1"))
			_ = WriteFrame(conn, FrameOutput, []byte("one"))
			if n := srv.End(1000, "gone"); n != 1 {
				t.Fatalf("ended %d", n)
			}
			c.then(conn)
			expectIn(t, conn, FrameEnd)
			_ = conn.Close()
			close(tap.pass)
			if r := recv(t, tap.closed, "the session's end"); r != EndedReason {
				t.Errorf("reason = %q", r)
			}
			reqs, out, in, _ := tap.saw()
			if in != c.in || out != c.out || strings.Join(reqs, ",") != c.requests || tap.missing.Load() {
				t.Errorf("recorded %q, %q, %v, missing %v; want %q, %q, %s", in, out, reqs, tap.missing.Load(), c.in, c.out, c.requests)
			}
		})
	}
}

// TestEndOfARecorderThatStays: a recorder that doesn't close its connection
// has endTimeout, and its recording says that its end may be missing.
func TestEndOfARecorderThatStays(t *testing.T) {
	t.Parallel()
	srv, _, clk, c, tap := startLast(t)
	close(tap.pass)
	srv.End(1000, "gone")
	expectIn(t, c, FrameEnd)
	clk.Advance(endTimeout - 1)
	_ = WriteFrame(c, FrameInput, []byte("1"))
	until(t, "the input to be recorded", func() bool { _, _, in, _ := tap.saw(); return in == "wait1" })
	clk.Advance(1)
	if r := recv(t, tap.closed, "the session's end"); r != EndedReason || !tap.missing.Load() {
		t.Errorf("reason = %q, missing %v", r, tap.missing.Load())
	}
	if _, _, err := ReadFrame(c); err == nil {
		t.Error("its connection is still open")
	}
}

// TestAgentStopsAfterTheEnd: an agent that stops before the recorder closed
// its connection says that the end may be missing.
func TestAgentStopsAfterTheEnd(t *testing.T) {
	t.Parallel()
	srv, stop, _, c, tap := startLast(t)
	close(tap.pass)
	srv.End(1000, "gone")
	expectIn(t, c, FrameEnd)
	stop()
	if r := recv(t, tap.closed, "the session's end"); r != EndedReason || !tap.missing.Load() {
		t.Errorf("reason = %q, missing %v", r, tap.missing.Load())
	}
}

// TestFloodAfterTheEnd: past what a recorder may hold unsaved, a session that
// was ended takes nothing more, however fast it comes. It isn't saved meanwhile
// either, also when the time for that comes, which would let more in.
func TestFloodAfterTheEnd(t *testing.T) {
	t.Parallel()
	srv, _, clk, c, tap := startLast(t)
	close(tap.pass)
	clk.Advance(checkpointEvery - endTimeout/2)
	srv.End(1000, "gone")
	b := make([]byte, MaxFrame)
	// "wait" is unsaved too, so the last of them is one too many.
	const frames = DefaultMaxBuffer / MaxFrame
	for i := range frames {
		if i == frames/2 {
			until(t, "the first half", func() bool { _, out, _, _ := tap.saw(); return len(out) == i*MaxFrame })
			clk.Advance(endTimeout / 2)
		}
		_ = WriteFrame(c, FrameOutput, b)
	}
	if r := recv(t, tap.closed, "the session's end"); r != EndedReason || !tap.missing.Load() {
		t.Errorf("reason = %q, missing %v", r, tap.missing.Load())
	}
	if _, out, _, _ := tap.saw(); len(out) != DefaultMaxBuffer-MaxFrame {
		t.Errorf("recorded %d bytes, want %d", len(out), DefaultMaxBuffer-MaxFrame)
	}
	if len(tap.checkpoints) != 0 {
		t.Errorf("saved it %d times", len(tap.checkpoints))
	}
	expectIn(t, c, FrameEnd)
	if typ, _, err := ReadFrame(c); err == nil {
		t.Errorf("got %q after the end", typ)
	}
}

// TestEndOfAResumedSession: a session resumed as its lease ended says that
// what its recorder held may be missing, and a new one, which ran nothing,
// doesn't.
func TestEndOfAResumedSession(t *testing.T) {
	t.Parallel()
	for name, fresh := range map[string]bool{"resumed": false, "new": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var over atomic.Bool
			over.Store(true)
			rs := &endingResumer{newResumer(), make(chan *lastTap, 1)}
			_, path := serveHost(t, rs, &over)
			c := dialT(t, path)
			if fresh {
				_ = WriteJSON(c, FrameHello, Hello{Request: RequestShell, Lease: "l1"})
			} else {
				_ = WriteJSON(c, FrameResume, Resume{ID: "s-1", Token: "tok"})
			}
			expectIn(t, c, FrameRefuse)
			tap := recv(t, rs.last, "the tap")
			if r := recv(t, tap.closed, "the session's end"); r != EndedReason || tap.missing.Load() == fresh {
				t.Errorf("reason = %q, missing %v", r, tap.missing.Load())
			}
		})
	}
}

// endingResumer opens and resumes sessions of the lease l1 as lastTaps.
type endingResumer struct {
	*resumer
	last chan *lastTap
}

type leasedLastTap struct{ *lastTap }

func (leasedLastTap) Lease() string { return "l1" }

func (e *endingResumer) Open(_ context.Context, info gateway.TapInfo) gateway.SessionTap {
	t := &lastTap{resumableTap: e.open(info)}
	e.last <- t
	return leasedLastTap{t}
}

func (e *endingResumer) Resume(ctx context.Context, _, _, _ string) (gateway.SessionTap, uint64, error) {
	return e.Open(ctx, gateway.TapInfo{}), 0, nil
}

// running are the spool's sessions that haven't ended. One whose end is just
// being saved may not be listed, and counts as running.
func running(t *testing.T, sp *recording.Spool) int {
	t.Helper()
	l, err := sp.List()
	if err != nil {
		t.Fatal(err)
	}
	n := 1
	for _, e := range l {
		if e.End != nil {
			n--
		}
	}
	return n
}

// TestLastInputInTheSpool: the same with the agent's own spool: what its
// recording's last lines are, and that one that fills up keeps why it ended.
func TestLastInputInTheSpool(t *testing.T) {
	t.Parallel()
	const gone = "session ended: the owner's access to the server was taken away"
	for name, c := range map[string]struct {
		max        int64
		stays      bool
		last       string
		reason     string
		incomplete bool
	}{
		"it closes": {0, false, gone + `"]`, EndedReason, false},
		"it stays":  {0, true, gone + `; the last of what was typed and printed may be missing"]`, EndedReason, true},
		// The recording takes the start but not the output after the end.
		"the spool is full": {2000, false, "", EndedReason, true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			clk := clock.NewFake(time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC))
			sp, err := recording.NewSpool(recording.SpoolOptions{Dir: filepath.Join(t.TempDir(), "spool"), MaxBytes: c.max,
				Policy: func() string { return recording.PolicyOutputInput }, Clock: clk, Logger: slog.New(slog.DiscardHandler)})
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(socketDir(t), "s.sock")
			srv, _ := serve(t, path, sp, clk)
			conn := dialT(t, path)
			_ = WriteJSON(conn, FrameHello, Hello{Request: RequestShell, PTY: true})
			expectIn(t, conn, FrameAccept)
			until(t, "the session's end", func() bool { return srv.End(1000, "gone") == 1 })
			expectIn(t, conn, FrameEnd)
			_ = WriteFrame(conn, FrameInput, []byte("last"))
			if c.max > 0 {
				for range 4 {
					_ = WriteFrame(conn, FrameOutput, make([]byte, MaxFrame))
				}
			}
			if c.stays {
				until(t, "the agent to give up on it", func() bool {
					clk.Advance(endTimeout)
					return running(t, sp) == 0
				})
			} else {
				_ = conn.Close()
			}
			until(t, "the recording's end", func() bool { return running(t, sp) == 0 })
			l, err := sp.List()
			if err != nil || len(l) != 1 {
				t.Fatalf("spool = %v, %v", l, err)
			}
			e := l[0]
			if e.End.Reason != c.reason || e.End.Incomplete != c.incomplete {
				t.Errorf("end = %+v", e.End)
			}
			b, err := os.ReadFile(sp.CastPath(e.ID))
			if err != nil {
				t.Fatal(err)
			}
			lines := strings.Split(strings.TrimSpace(string(b)), "\n")
			if last := lines[len(lines)-1]; !strings.HasSuffix(last, c.last) {
				t.Errorf("the last line is %s", last)
			}
			if c.max == 0 && !c.stays && !strings.HasSuffix(lines[len(lines)-2], `"i", "last"]`) {
				t.Errorf("the line before it is %s", lines[len(lines)-2])
			}
		})
	}
}
