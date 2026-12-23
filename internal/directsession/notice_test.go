package directsession

import (
	"strings"
	"testing"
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
