package directsession

import (
	"encoding/json"
	"net"
	"path/filepath"
	"strings"
	"testing"
)

// TestWrapResumeTooFar has a restarted agent claim more frames than the
// wrapper sent: the session can't go on, and ends.
func TestWrapResumeTooFar(t *testing.T) {
	t.Parallel()
	path := filepath.Join(socketDir(t), "a.sock")
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	resumed := make(chan Resume, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		_, _, _ = ReadFrame(c)
		_ = WriteJSON(c, FrameAccept, Accepted{ID: "s", Token: "t"})
		// The agent stops.
		_ = c.Close()
		c, err = ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = c.Close() }()
		typ, b, _ := ReadFrame(c)
		var r Resume
		if typ == FrameResume && json.Unmarshal(b, &r) == nil {
			resumed <- r
		}
		_ = WriteJSON(c, FrameAccept, Accepted{ID: "s", Token: "t", Frames: 1 << 40})
		for {
			if _, _, err := ReadFrame(c); err != nil {
				return
			}
		}
	}()
	s := newSession(t, path, map[string]string{"SSH_ORIGINAL_COMMAND": "read x"})
	if code := s.run(); code != 1 || !strings.Contains(s.stderr.String(), "stopped") {
		t.Errorf("code = %d %q", code, s.stderr.String())
	}
	if r := <-resumed; r.ID != "s" || r.Token != "t" {
		t.Errorf("resume = %+v", r)
	}
	_ = s.stdin.Close()
}
