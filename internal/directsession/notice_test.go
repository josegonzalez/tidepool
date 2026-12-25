package directsession

import (
	"errors"
	"io"
	"net"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/gateway"
)

const notice = "brave-otter stops for being idle in 15 minutes"

// TestServerNotifies: a notice (§7.22) goes to each running session but
// a file transfer's, and isn't recorded.
func TestServerNotifies(t *testing.T) {
	t.Parallel()
	h := newHarness(t, 1000)
	sh := h.dial()
	_ = WriteJSON(sh, FrameHello, Hello{Request: RequestShell, PTY: true})
	expect(t, sh, FrameAccept)
	tap := <-h.taps.taps
	sftp := h.dial()
	_ = WriteJSON(sftp, FrameHello, Hello{Request: RequestSubsystem, Command: "sftp"})
	expect(t, sftp, FrameAccept)
	<-h.taps.taps
	if n := h.srv.Notify(notice); n != 1 {
		t.Fatalf("notified %d sessions, want 1", n)
	}
	if b := expect(t, sh, FrameNotice); !strings.Contains(string(b), notice) {
		t.Errorf("notice = %s", b)
	}
	if _, out, _, stderr := tap.saw(); strings.Contains(out+stderr, notice) {
		t.Error("the notice was recorded")
	}
	// An ended session gets none.
	h.srv.End(1000, "gone")
	if n := h.srv.Notify(notice); n != 0 {
		t.Errorf("notified %d ended sessions", n)
	}
}

// TestWrapNotice: the wrapper writes the agent's notice on the session's
// stderr.
func TestWrapNotice(t *testing.T) {
	t.Parallel()
	h := newHarness(t, 1000)
	s := newSession(t, h.path, map[string]string{"SSH_ORIGINAL_COMMAND": "read x"})
	done := make(chan int)
	go func() { done <- s.run() }()
	<-h.taps.taps
	for h.srv.Notify(notice) == 0 {
		// The session is accepted just after its tap opens.
		select {
		case code := <-done:
			t.Fatalf("ended early: %d", code)
		default:
		}
	}
	// The wrapper writes it before the session ends.
	if !s.stderr.waitFor(notice) {
		t.Fatal("the notice never reached stderr")
	}
	// A notice without a message is ignored.
	h.srv.mu.Lock()
	for c, l := range h.srv.conns {
		l.mu.Lock()
		_ = WriteJSON(c, FrameNotice, Message{})
		l.mu.Unlock()
	}
	h.srv.mu.Unlock()
	_, _ = s.stdin.WriteString("\n")
	if code := <-done; code != 0 {
		t.Fatalf("code = %d", code)
	}
	if got := s.stderr.String(); got != "tidepool: "+notice+"\r\n" {
		t.Errorf("stderr = %q", got)
	}
}

// TestNoticeStalls: a recorder that stops reading has its notice's write
// time out, which may leave part of a frame behind, so its connection is
// closed and the session ends as the client's; the other sessions, and
// the server, go on. The test sets the write's deadline: an hour away no
// write is late, and at the epoch every write is.
func TestNoticeStalls(t *testing.T) {
	t.Parallel()
	var late atomic.Bool
	taps := &tapper{taps: make(chan *fakeTap, 4)}
	path := filepath.Join(socketDir(t), "run", "s.sock")
	srv, _ := serve(t, path, taps, nil)
	srv.noticeBy = func() time.Time {
		if late.Load() {
			return time.Unix(0, 0)
		}
		return time.Now().Add(time.Hour)
	}
	stuck := dialT(t, path)
	_ = WriteJSON(stuck, FrameHello, Hello{Request: RequestShell, PTY: true})
	expectIn(t, stuck, FrameAccept)
	tap := recv(t, taps.taps, "the session's tap")
	// In time, it gets its notices.
	if n := srv.Notify(notice); n != 1 {
		t.Fatalf("notified %d sessions, want 1", n)
	}
	expectIn(t, stuck, FrameNotice)
	// Its next one is late.
	late.Store(true)
	if n := srv.Notify(notice); n != 0 {
		t.Fatalf("notified %d stalled sessions", n)
	}
	if r := recv(t, tap.closed, "the stalled session's end"); r != gateway.EndClient {
		t.Errorf("reason = %q, want %q", r, gateway.EndClient)
	}
	// Its connection is closed, with no notice on it.
	_ = stuck.SetReadDeadline(time.Now().Add(waitTime))
	if typ, b, err := ReadFrame(stuck); !errors.Is(err, io.EOF) {
		t.Errorf("after the stall: frame = %q %s, %v; want EOF", typ, b, err)
	}
	late.Store(false)
	if n := srv.Notify(notice); n != 0 {
		t.Errorf("notified %d sessions after the stall", n)
	}
	// A new session still gets them.
	sh := dialT(t, path)
	_ = WriteJSON(sh, FrameHello, Hello{Request: RequestShell, PTY: true})
	expectIn(t, sh, FrameAccept)
	recv(t, taps.taps, "the new session's tap")
	if n := srv.Notify(notice); n != 1 {
		t.Errorf("notified %d sessions, want 1", n)
	}
	expectIn(t, sh, FrameNotice)
}

// expectIn is expect, failing the test when no frame comes in waitTime.
func expectIn(t *testing.T, c net.Conn, want byte) []byte {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(waitTime))
	defer func() { _ = c.SetReadDeadline(time.Time{}) }()
	return expect(t, c, want)
}

// TestServerStartNotice: a new session but a file transfer's gets the
// Notice line, as a temporary home's warning (§7.9.6), just after it is
// accepted, and it isn't recorded.
func TestServerStartNotice(t *testing.T) {
	t.Parallel()
	h := newHarness(t, 1000)
	home := "your network home couldn't be mounted"
	h.notice.Store(&home)
	sh := h.dial()
	_ = WriteJSON(sh, FrameHello, Hello{Request: RequestShell, PTY: true})
	expect(t, sh, FrameAccept)
	tap := <-h.taps.taps
	if b := expect(t, sh, FrameNotice); !strings.Contains(string(b), home) {
		t.Errorf("notice = %s", b)
	}
	sftp := h.dial()
	_ = WriteJSON(sftp, FrameHello, Hello{Request: RequestSubsystem, Command: "sftp"})
	expect(t, sftp, FrameAccept)
	<-h.taps.taps
	// The next frame the file transfer gets is its end, not a notice.
	h.srv.End(1000, "gone")
	expect(t, sftp, FrameEnd)
	if _, out, _, stderr := tap.saw(); strings.Contains(out+stderr, home) {
		t.Error("the notice was recorded")
	}
	// Without a line there is none.
	empty := ""
	h.notice.Store(&empty)
	c := h.dial()
	_ = WriteJSON(c, FrameHello, Hello{Request: RequestShell, PTY: true})
	expect(t, c, FrameAccept)
	<-h.taps.taps
	h.srv.End(1000, "gone")
	expect(t, c, FrameEnd)
}
