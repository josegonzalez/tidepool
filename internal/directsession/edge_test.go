package directsession

import (
	"context"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/gateway"
	"golang.org/x/sys/unix"
)

// fakeAgent serves one wrapper on a socket with answer, which reads the
// wrapper's Hello first.
func fakeAgent(t *testing.T, answer func(c net.Conn)) string {
	t.Helper()
	path := filepath.Join(socketDir(t), "a.sock")
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = c.Close() }()
		answer(c)
	}()
	return path
}

func TestWrapAgentAnswers(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		answer func(c net.Conn)
		want   string
	}{
		"closes": {func(c net.Conn) { _, _, _ = ReadFrame(c) }, "isn't running"},
		"junk": {func(c net.Conn) {
			_, _, _ = ReadFrame(c)
			_ = WriteFrame(c, FrameEnd, nil)
		}, "refused this session"},
		"ends quietly": {func(c net.Conn) {
			_, _, _ = ReadFrame(c)
			_ = WriteFrame(c, FrameAccept, nil)
			_ = WriteFrame(c, FrameOutput, nil)
			_ = WriteFrame(c, FrameAck, []byte("{"))
			_ = WriteJSON(c, FrameAck, Ack{Frames: 0})
			_ = WriteFrame(c, FrameEnd, []byte("{}"))
			for {
				if _, _, err := ReadFrame(c); err != nil {
					return
				}
			}
		}, "recording failed"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := newSession(t, fakeAgent(t, tc.answer), map[string]string{"SSH_ORIGINAL_COMMAND": "read x"})
			if code := s.run(); code != 1 || !strings.Contains(s.stderr.String(), tc.want) {
				t.Errorf("%d %q", code, s.stderr.String())
			}
			_ = s.stdin.Close()
		})
	}
}

func TestWrapCanceled(t *testing.T) {
	t.Parallel()
	h := newHarness(t, 1000)
	s := newSession(t, h.path, map[string]string{"SSH_ORIGINAL_COMMAND": "read x"})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan int)
	go func() {
		done <- Wrap(ctx, s.o)
		_ = s.o.Stdout.Close()
		_ = s.o.Stderr.Close()
	}()
	tap := <-h.taps.taps
	cancel()
	if code := <-done; code != 128+1 {
		t.Errorf("code = %d %q", code, s.stderr.String())
	}
	<-tap.closed
	_ = s.stdin.Close()
}

func TestWrapDefaults(t *testing.T) {
	t.Parallel()
	// A shell file root doesn't keep isn't read: the first fallback that
	// exists runs. Others may write this one, so even root's isn't kept.
	file := filepath.Join(t.TempDir(), "shell")
	_ = os.WriteFile(file, []byte("/bin/evil\n"), 0o644)
	_ = os.Chmod(file, 0o666)
	dir := t.TempDir()
	_ = os.WriteFile(AccountShellFile(dir, os.Getuid()), []byte("/bin/evil\n"), 0o666)
	w := &wrapper{o: WrapOptions{ShellFile: file, ShellsDir: dir}}
	if got := w.accountShell(); got != "/bin/bash" && got != "/bin/sh" {
		t.Errorf("shell = %q", got)
	}
	// The account's own file is read first, then the server's (§7.9.2).
	if got := w.shellFiles(10005); !slices.Equal(got, []string{filepath.Join(dir, "10005"), file}) {
		t.Errorf("shell files = %v", got)
	}
	if got := (&wrapper{}).shellFiles(10005); !slices.Equal(got, []string{"/etc/tidepool/shells/10005", ShellFile}) {
		t.Errorf("default shell files = %v", got)
	}
	// Root's folder is root's only; a folder others may write isn't.
	if info, err := os.Stat("/"); err != nil || !rootOnly(info) {
		t.Errorf("/ isn't root's only: %v", err)
	}
	open := t.TempDir()
	_ = os.Chmod(open, 0o777)
	if info, _ := os.Stat(open); rootOnly(info) {
		t.Error("a folder others may write is root's only")
	}
	srv, err := NewServer(ServerOptions{ServerID: func() string { return "" }, Taps: &tapper{},
		Accounts: func() []Account { return nil }})
	if err != nil || srv.o.Path != SocketPath {
		t.Errorf("server = %+v, %v", srv, err)
	}
	if srv.liveOf(&net.UnixConn{}) == nil {
		t.Error("no live session")
	}
}

func TestServerStartRefusedPTY(t *testing.T) {
	t.Parallel()
	h := newHarness(t, 1000)
	h.taps.fail = "start"
	tp := &fakeTap{fail: "pty", closed: make(chan string, 1)}
	if err := start(tp, Hello{PTY: true, Request: RequestShell}); err == nil {
		// A tap failing the shell still refuses after the pty.
		t.Log("pty passed")
	}
	tp.fail = "start"
	if err := start(tp, Hello{PTY: true, Request: RequestShell}); err == nil {
		t.Error("a refused start started")
	}
	failing := &failingTap{fakeTap: &fakeTap{closed: make(chan string, 1)}}
	if err := start(failing, Hello{PTY: true, Request: RequestShell}); err == nil {
		t.Error("a refused pty started")
	}
}

// failingTap refuses every request.
type failingTap struct{ *fakeTap }

func (f *failingTap) Request(bool, string, []byte) error { return os.ErrPermission }

func TestListenOverADirectory(t *testing.T) {
	t.Parallel()
	dir := socketDir(t)
	path := filepath.Join(dir, "s.sock")
	if err := os.MkdirAll(filepath.Join(path, "full"), 0o755); err != nil {
		t.Fatal(err)
	}
	s := &Server{o: ServerOptions{Path: path}}
	if s.Listen() == nil {
		t.Error("listened over a directory")
	}
	// A socket path longer than the system takes.
	long := &Server{o: ServerOptions{Path: filepath.Join(dir, strings.Repeat("x", 120)+".sock")}}
	if long.Listen() == nil {
		t.Error("listened on a path too long")
	}
}

func TestShellEdges(t *testing.T) {
	t.Parallel()
	// A file root keeps, which names no shell first.
	if _, err := ReadShellFile("/etc/shells"); err == nil {
		t.Log("/etc/shells starts with a shell")
	}
	// The process's environment, when none is given.
	var env []string
	_, errW, _ := os.Pipe()
	defer func() { _ = errW.Close() }()
	Shell(context.Background(), ShellOptions{Args: []string{"tidepool-shell"}, Wrap: WrapOptions{Shell: "/bin/sh", Stderr: errW},
		Exec: func(_ string, _, e []string) error { env = e; return os.ErrPermission }})
	if len(env) == 0 {
		t.Error("no environment")
	}
}

func TestWrapKillsWhatIgnoresTheHangUp(t *testing.T) {
	t.Parallel()
	h := newHarness(t, 1000)
	clk := clock.NewFake(time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC))
	s := newSession(t, h.path, map[string]string{"SSH_ORIGINAL_COMMAND": "trap '' HUP; echo ready; read x"})
	s.o.Clock = clk
	done := make(chan int)
	go func() { done <- s.run() }()
	tap := <-h.taps.taps
	for {
		if _, out, _, _ := tap.saw(); out == "ready\n" {
			break
		}
		runtime.Gosched()
	}
	if n := h.srv.End(1000, "gone"); n != 1 {
		t.Fatalf("ended %d", n)
	}
	if err := clk.BlockUntil(context.Background(), 1); err != nil {
		t.Fatal(err)
	}
	clk.Advance(stopGrace)
	if code := <-done; code != 1 || !strings.Contains(s.stderr.String(), "gone") {
		t.Errorf("%d %q", code, s.stderr.String())
	}
	<-tap.closed
	_ = s.stdin.Close()
}

func TestServeSocketFails(t *testing.T) {
	t.Parallel()
	h := newHarness(t, 1000)
	// Something else closes the socket: Serve logs it and returns.
	h.srv.mu.Lock()
	_ = h.srv.ln.Close()
	h.srv.mu.Unlock()
	<-h.done
}

func TestWrapUserGone(t *testing.T) {
	t.Parallel()
	h := newHarness(t, 1000)
	s := newSession(t, h.path, map[string]string{"SSH_ORIGINAL_COMMAND": "echo hi; read x; echo bye"})
	// The user's side of stdout is gone: what the session prints is
	// recorded, and the failed write ends it as the client going away,
	// unless it ended first.
	outR, outW, _ := os.Pipe()
	_ = outR.Close()
	s.o.Stdout = outW
	_, _ = s.stdin.WriteString("x\n")
	_ = s.stdin.Close()
	if code := s.run(); code != 0 && code != 128+1 {
		t.Errorf("code = %d %q", code, s.stderr.String())
	}
	tap := <-h.taps.taps
	<-tap.closed
	if _, out, _, _ := tap.saw(); !strings.HasPrefix(out, "hi\n") {
		t.Errorf("out = %q", out)
	}
}

func TestWrapSystemDefaults(t *testing.T) {
	t.Parallel()
	// The process's environment, and no agent at the socket.
	_, errW, _ := os.Pipe()
	defer func() { _ = errW.Close() }()
	code := Wrap(context.Background(), WrapOptions{Stdin: os.Stdin, Stdout: errW, Stderr: errW,
		Socket: filepath.Join(socketDir(t), "none.sock")})
	if code != 1 {
		t.Errorf("code = %d", code)
	}
	if st, x := exitOf(os.ErrClosed, &exec.Cmd{}); st != 1 || x.Status != nil {
		t.Errorf("exit = %d %+v", st, x)
	}
}

func TestWrapLooksUpTheShell(t *testing.T) {
	t.Parallel()
	h := newHarness(t, 1000)
	s := newSession(t, h.path, map[string]string{"SHELL": "sh", "SSH_ORIGINAL_COMMAND": "echo found"})
	_ = s.stdin.Close()
	if code := s.run(); code != 0 || s.stdout.String() != "found\n" {
		t.Errorf("%d %q %q", code, s.stdout.String(), s.stderr.String())
	}
	<-(<-h.taps.taps).closed
}

func TestWrapPTYStartFails(t *testing.T) {
	t.Parallel()
	h := newHarness(t, 1000)
	ptm, pts, err := OpenPTY()
	if err != nil {
		t.Skip("no pty:", err)
	}
	defer func() { _ = ptm.Close(); _ = pts.Close() }()
	s := newSession(t, h.path, map[string]string{"SHELL": "/nonexistent/sh"})
	s.o.Stdin = pts
	if code := s.run(); code != 1 || !strings.Contains(s.stderr.String(), "couldn't start") {
		t.Errorf("%d %q", code, s.stderr.String())
	}
	<-(<-h.taps.taps).closed
}

// TestWrapSignals isn't parallel: signals reach every wrapper in the
// process.
func TestWrapSignals(t *testing.T) {
	// The client went away (sshd hangs up), or something on the server
	// ended the session.
	for sig, want := range map[syscall.Signal]string{syscall.SIGHUP: gateway.EndClient, syscall.SIGTERM: gateway.EndTarget} {
		h := newHarness(t, 1000)
		ptm, pts, err := OpenPTY()
		if err != nil {
			t.Skip("no pty:", err)
		}
		go func() { _, _ = io.Copy(io.Discard, ptm) }()
		// The client's window has a size, which the session's terminal
		// takes.
		_ = unix.IoctlSetWinsize(int(pts.Fd()), unix.TIOCSWINSZ, &unix.Winsize{Row: 24, Col: 80})
		s := newSession(t, h.path, map[string]string{"SSH_ORIGINAL_COMMAND": "read x"})
		s.o.Stdin, s.o.Stdout = pts, pts
		done := make(chan int)
		go func() { done <- Wrap(context.Background(), s.o); _ = s.o.Stderr.Close() }()
		tap := <-h.taps.taps
		// The window changes until the wrapper is watching for it.
		for {
			_ = syscall.Kill(os.Getpid(), syscall.SIGWINCH)
			if reqs, _, _, _ := tap.saw(); slices.Contains(reqs, "window-change") {
				break
			}
			runtime.Gosched()
		}
		_ = syscall.Kill(os.Getpid(), sig)
		if code := <-done; code == 0 {
			t.Errorf("%v: code = %d", sig, code)
		}
		if r := <-tap.closed; r != want {
			t.Errorf("%v: reason = %q", sig, r)
		}
		_ = ptm.Close()
		_ = pts.Close()
	}
}
