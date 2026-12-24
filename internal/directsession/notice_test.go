package directsession

import (
	"strings"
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
// the server, go on.
func TestNoticeStalls(t *testing.T) {
	t.Parallel()
	h := newHarness(t, 1000)
	h.srv.noticeTimeout = 20 * time.Millisecond
	stuck := h.dial()
	_ = WriteJSON(stuck, FrameHello, Hello{Request: RequestShell, PTY: true})
	expect(t, stuck, FrameAccept)
	tap := <-h.taps.taps
	// The stuck recorder reads nothing more, so its socket fills.
	long := strings.Repeat("x", 900)
	for i := 0; h.srv.Notify(long) == 1; i++ {
		if i > 100000 {
			t.Fatal("the notices never stalled")
		}
	}
	select {
	case r := <-tap.closed:
		if r != gateway.EndClient {
			t.Errorf("reason = %q, want %q", r, gateway.EndClient)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the stalled session didn't end")
	}
	if n := h.srv.Notify(notice); n != 0 {
		t.Errorf("notified %d sessions after the stall", n)
	}
	// A new session still gets them.
	sh := h.dial()
	_ = WriteJSON(sh, FrameHello, Hello{Request: RequestShell, PTY: true})
	expect(t, sh, FrameAccept)
	<-h.taps.taps
	if n := h.srv.Notify(notice); n != 1 {
		t.Errorf("notified %d sessions, want 1", n)
	}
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
