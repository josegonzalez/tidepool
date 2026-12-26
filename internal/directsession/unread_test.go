package directsession

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/exectest"
)

// full returns the end of a pipe that takes nothing more, as sshd's is to a
// session whose client doesn't read.
func full(t *testing.T) *os.File {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Close(); _ = w.Close() })
	_ = w.SetWriteDeadline(time.Now().Add(200 * time.Millisecond))
	for b := make([]byte, 4096); ; {
		if _, err := w.Write(b); err != nil {
			break
		}
	}
	_ = w.SetWriteDeadline(time.Time{})
	return w
}

// TestEndASessionWhoseClientDoesNotRead: a session whose owner lost their
// access ends though its client reads nothing, also with a notice waiting
// for it, and nothing it types meanwhile reaches its program.
func TestEndASessionWhoseClientDoesNotRead(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		sftp, notice bool
	}{
		"a command":                {false, false},
		"a command, with a notice": {false, true},
		"a file transfer":          {true, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			// The agent can resume it, so its recorder holds what it can't
			// send.
			taps := make(ackTapper, 1)
			path := filepath.Join(socketDir(t), "run", "s.sock")
			srv, _ := serve(t, path, taps, nil)
			dir := t.TempDir()
			got, server := filepath.Join(dir, "got"), filepath.Join(dir, "sftp-server")
			script := `while read l; do echo "$l" >> ` + got + `; echo out; echo err >&2; done`
			exectest.Write(t, server, "#!/bin/sh\n"+script+"\n")
			if c.sftp {
				script = "internal-sftp"
			}
			s := newSession(t, path, map[string]string{"SSH_ORIGINAL_COMMAND": script})
			s.o.SFTPServers = []string{server}
			clk := clock.NewFake(time.Now())
			s.o.Clock, s.o.Stdout, s.o.Stderr = clk, full(t), full(t)
			done := make(chan int, 1)
			go func() { done <- s.run() }()
			tap := recv(t, taps, "the session's tap")
			_, _ = s.stdin.WriteString("before\n")
			read := func() string { b, _ := os.ReadFile(got); return string(b) }
			until(t, "the input to reach the program", func() bool { return read() == "before\n" })
			if c.notice {
				if n := srv.Notify(notice); n != 1 {
					t.Fatalf("notified %d sessions", n)
				}
			}
			srv.End(1000, "gone")
			if r := recv(t, tap.closed, "the recording's end"); r != EndedReason {
				t.Errorf("reason = %q", r)
			}
			var code int
			until(t, "the session to end", func() bool {
				select {
				case code = <-done:
					return true
				default:
					clk.Advance(time.Second)
					return false
				}
			})
			if code != 1 {
				t.Errorf("code = %d", code)
			}
			_, _ = s.stdin.WriteString("after\n")
			if g := read(); g != "before\n" {
				t.Errorf("the program got %q", g)
			}
		})
	}
}
