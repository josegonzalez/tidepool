package directsession

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/exectest"
	"github.com/josegonzalez/tidepool/internal/gateway"
)

func TestRecorderCommand(t *testing.T) {
	t.Parallel()
	// What the agent writes is what the login shell records.
	for _, self := range []string{"/usr/local/bin/tidepool", "/opt/tp/bin/tidepool"} {
		if !IsRecorderCommand(RecorderCommand(self)) {
			t.Errorf("%q isn't the recorder", RecorderCommand(self))
		}
	}
	for _, c := range []string{"tidepool session-record", "/x session-record --mosh", "/x  session-record", "/x other",
		"/x session-record;id", ""} {
		if IsRecorderCommand(c) {
			t.Errorf("%q is the recorder", c)
		}
	}
	for argv0, want := range map[string]bool{"-tidepool-shell": true, "/usr/local/bin/tidepool-shell": true,
		"tidepool": false, "-bash": false} {
		if IsShell(argv0) != want {
			t.Errorf("IsShell(%q) != %v", argv0, want)
		}
	}
}

func TestReadShellFile(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	file := filepath.Join(dir, "shell")
	_ = os.WriteFile(file, []byte("/bin/zsh\n"), 0o644)
	_, err := ReadShellFile(file)
	if os.Geteuid() != 0 && !errors.Is(err, ErrShellFile) {
		t.Errorf("a file root doesn't own = %v", err)
	}
	if _, err := ReadShellFile(filepath.Join(dir, "none")); err == nil {
		t.Error("read a missing file")
	}
	for content, want := range map[string]string{"/bin/zsh\n": "/bin/zsh", " /bin/bash ": "/bin/bash", "zsh\n": "",
		"/usr/local/bin/tidepool-shell\n": "", "/bin/a b\n": "", "": ""} {
		_ = os.WriteFile(file, []byte(content), 0o644)
		f, _ := os.Open(file)
		got, _ := parseShellFile(f)
		_ = f.Close()
		if got != want {
			t.Errorf("parse(%q) = %q", content, got)
		}
	}
}

func TestShell(t *testing.T) {
	t.Parallel()
	var ran []string
	var env []string
	exec := func(argv0 string, argv, e []string) error {
		ran, env = append([]string{argv0}, argv...), e
		return errors.New("no exec in tests")
	}
	_, errW, _ := os.Pipe()
	defer func() { _ = errW.Close() }()
	o := ShellOptions{Wrap: WrapOptions{Shell: "/bin/zsh", Environ: []string{"SHELL=/usr/local/bin/tidepool-shell", "A=1"},
		Stderr: errW}, Exec: exec}
	// A login: the account's shell, as a login shell.
	o.Args = []string{"-tidepool-shell"}
	if code := Shell(context.Background(), o); code != 1 {
		t.Errorf("code = %d", code)
	}
	if !slices.Equal(ran, []string{"/bin/zsh", "-zsh"}) || !slices.Contains(env, "SHELL=/bin/zsh") || !slices.Contains(env, "A=1") ||
		slices.Contains(env, "SHELL=/usr/local/bin/tidepool-shell") {
		t.Errorf("ran %q with %q", ran, env)
	}
	// A command, as the gateway's login or su runs it.
	o.Args = []string{"tidepool-shell", "-c", "echo hi"}
	Shell(context.Background(), o)
	if !slices.Equal(ran, []string{"/bin/zsh", "zsh", "-c", "echo hi"}) {
		t.Errorf("ran %q", ran)
	}
	// The forced command runs the recorder, never the account's shell.
	ran = nil
	o.Args = []string{"tidepool-shell", "-c", RecorderCommand("/usr/local/bin/tidepool")}
	o.Wrap.Socket = filepath.Join(socketDir(t), "none.sock")
	o.Wrap.Getenv = func(string) string { return "" }
	inR, inW, _ := os.Pipe()
	defer func() { _ = inR.Close(); _ = inW.Close() }()
	o.Wrap.Stdin, o.Wrap.Stdout = inR, errW
	if code := Shell(context.Background(), o); code != 1 || ran != nil {
		t.Errorf("recorder: code %d, ran %q", code, ran)
	}
	// No arguments at all.
	o.Args = nil
	Shell(context.Background(), ShellOptions{Wrap: WrapOptions{Shell: "/bin/sh", Stderr: errW}, Exec: exec})
	if !slices.Equal(ran, []string{"/bin/sh", "sh"}) {
		t.Errorf("ran %q", ran)
	}
}

func TestWrapMoshRemoteIP(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	fake := filepath.Join(dir, "mosh-server")
	exectest.Write(t, fake, "#!/bin/sh\necho \"$@\"\n")
	s := newSession(t, "", map[string]string{"SSH_ORIGINAL_COMMAND": `sh -c '[ -n "$SSH_CONNECTION" ] && printf "\nMOSH SSH_CONNECTION %s\n" "$SSH_CONNECTION"' ; mosh-server 'new' '-c' '8'`,
		"SSH_CONNECTION": "203.0.113.5 50000 10.0.0.1 22"})
	s.o.MoshServers, s.o.Self = []string{"relative/mosh-server", fake}, "/usr/local/bin/tidepool"
	if code := s.run(); code != 0 {
		t.Fatalf("code = %d %q", code, s.stderr.String())
	}
	if got := s.stdout.String(); got != "\nMOSH SSH_CONNECTION 203.0.113.5 50000 10.0.0.1 22\nnew -c 8 -- /usr/local/bin/tidepool session-record --mosh\n" {
		t.Errorf("stdout = %q", got)
	}
	s = newSession(t, "", map[string]string{"SSH_ORIGINAL_COMMAND": "mosh-server new -x"})
	if code := s.run(); code != 1 || strings.Contains(s.stderr.String(), "gateway") {
		t.Errorf("bad bootstrap: %d %q", code, s.stderr.String())
	}
}

func TestWrapClientGone(t *testing.T) {
	t.Parallel()
	h := newHarness(t, 1000)
	s := newSession(t, h.path, map[string]string{"SSH_ORIGINAL_COMMAND": "echo ready; read x; while :; do echo y; done"})
	outR, outW, _ := os.Pipe()
	s.o.Stdout = outW
	done := make(chan int)
	go func() { done <- s.run() }()
	readUntil(t, outR, "ready")
	// The client goes away: its end of the output closes, and writes to
	// it fail rather than kill the wrapper.
	_ = outR.Close()
	_, _ = s.stdin.WriteString("x\n")
	<-done
	if r := <-(<-h.taps.taps).closed; r != gateway.EndClient {
		t.Errorf("reason = %q", r)
	}
	_ = s.stdin.Close()
}

func TestWrapGivesUpOnProcessesThatOutliveTheKill(t *testing.T) {
	t.Parallel()
	py, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("no python3")
	}
	h := newHarness(t, 1000)
	clk := clock.NewFake(time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC))
	// A process in a session of its own holds the output open past the
	// session's process group.
	s := newSession(t, h.path, map[string]string{"SSH_ORIGINAL_COMMAND": py +
		` -c 'import os,time; os.setsid(); print("ready", flush=True); time.sleep(5)' & read x`})
	s.o.Clock = clk
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan int)
	go func() { done <- Wrap(ctx, s.o) }()
	tap := <-h.taps.taps
	for {
		if _, out, _, _ := tap.saw(); strings.Contains(out, "ready") {
			break
		}
		runtime.Gosched()
	}
	cancel()
	for range 2 {
		if err := clk.BlockUntil(t.Context(), 1); err != nil {
			t.Fatal(err)
		}
		clk.Advance(stopGrace)
	}
	if code := <-done; code != 1 {
		t.Errorf("code = %d", code)
	}
	if r := <-tap.closed; r != gateway.EndTarget {
		t.Errorf("reason = %q", r)
	}
	_ = s.o.Stdout.Close()
	_ = s.o.Stderr.Close()
	_ = s.stdin.Close()
}
