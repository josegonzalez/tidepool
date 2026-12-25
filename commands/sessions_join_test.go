package commands

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/josegonzalez/tidepool/internal/exectest"
)

// fakeSSH puts an ssh on PATH that writes its arguments to a file and
// exits with status, and returns the file.
func fakeSSH(t *testing.T, status int) string {
	t.Helper()
	dir := t.TempDir()
	args := filepath.Join(dir, "args")
	script := "#!/bin/sh\nprintf '%s\\n' \"$@\" > " + args + "\nexit " + string(rune('0'+status)) + "\n"
	exectest.Write(t, filepath.Join(dir, "ssh"), script)
	t.Setenv("PATH", dir)
	return args
}

// TestSessionsJoin sets the environment, so it isn't parallel.
func TestSessionsJoin(t *testing.T) {
	const id = "3vqq2x7d5s4bwyp6n2o6g7k5aa"
	sshConfigAPI(t, "tidepool.example.com", 2222)
	args := fakeSSH(t, 0)
	ok(t, "sessions", "join", id)
	b, _ := os.ReadFile(args)
	if got := string(b); got != "-t\n-p\n2222\n--\njoin+"+id+"@tidepool.example.com\n" {
		t.Errorf("ssh args %q", got)
	}
	ok(t, "sessions", "join", "--write", id)
	b, _ = os.ReadFile(args)
	if !strings.Contains(string(b), "join+"+id+"+rw@tidepool.example.com") {
		t.Errorf("ssh args %q", b)
	}
	// ssh's status is the command's.
	fakeSSH(t, 3)
	if r := runCLI(t, "sessions", "join", id); r.code != 3 {
		t.Errorf("exit %d", r.code)
	}
	if out := fail(t, "sessions", "join", "brave-otter"); !strings.Contains(out, `"brave-otter" isn't a session id`) {
		t.Errorf("a server name: %q", out)
	}
	t.Setenv("PATH", t.TempDir())
	if out := fail(t, "sessions", "join", id); !strings.Contains(out, "isn't on your PATH") {
		t.Errorf("no ssh: %q", out)
	}
}

func TestSessionsJoinFlags(t *testing.T) {
	t.Parallel()
	c := &SessionsJoinCommand{}
	if f := c.AutocompleteFlags(); !hasKey(f, "--write") || !hasKey(f, "--server") {
		t.Errorf("flags %v", f)
	}
}

// TestSessionsJoinBadGateway sets the environment, so it isn't parallel.
func TestSessionsJoinBadGateway(t *testing.T) {
	sshConfigAPI(t, "bad host", 22)
	fakeSSH(t, 0)
	if out := fail(t, "sessions", "join", "3vqq2x7d5s4bwyp6n2o6g7k5aa"); !strings.Contains(out, "can't be used") {
		t.Errorf("bad gateway: %q", out)
	}
	t.Setenv("TIDEPOOL_SERVER", "http://127.0.0.1:1")
	if out := fail(t, "sessions", "join", "3vqq2x7d5s4bwyp6n2o6g7k5aa"); out == "" {
		t.Error("no error for an unreachable server")
	}
}
