package directsession

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/josegonzalez/tidepool/internal/gateway"
)

// fakeTap keeps what a session's tap saw.
type fakeTap struct {
	mu       sync.Mutex
	info     gateway.TapInfo
	requests []string
	// command is what an exec request ran.
	command string
	out, in bytes.Buffer
	stderr  bytes.Buffer
	closed  chan string
	// fail makes the named call fail: "start", "output" or "input".
	fail string
}

func (f *fakeTap) Request(fromUser bool, typ string, payload []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.requests = append(f.requests, typ)
	if typ == "exec" {
		var m struct{ Command string }
		_ = ssh.Unmarshal(payload, &m)
		f.command = m.Command
	}
	if f.fail == "start" && (typ == "shell" || typ == "exec" || typ == "subsystem") {
		return &gateway.Refusal{Code: "x", Message: "no recording today"}
	}
	if f.fail == "resize" && typ == "window-change" {
		return errors.New("broken")
	}
	return nil
}

func (f *fakeTap) Output(p []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fail == "output" {
		return errors.New("disk full")
	}
	f.out.Write(p)
	return nil
}

func (f *fakeTap) Input(p []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.in.Write(p)
	return nil
}

func (f *fakeTap) Stderr(p []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.stderr.Write(p)
	return nil
}

func (f *fakeTap) Close(reason string) { f.closed <- reason }

func (f *fakeTap) saw() (reqs []string, out, in, stderr string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.requests...), f.out.String(), f.in.String(), f.stderr.String()
}

// plainTap is a tap without Stderr.
type plainTap struct{ fakeTap *fakeTap }

func (p plainTap) Request(u bool, t string, b []byte) error { return p.fakeTap.Request(u, t, b) }
func (p plainTap) Output(b []byte) error                    { return p.fakeTap.Output(b) }
func (p plainTap) Input(b []byte) error                     { return p.fakeTap.Input(b) }
func (p plainTap) Close(r string)                           { p.fakeTap.Close(r) }

type tapper struct {
	mu    sync.Mutex
	taps  chan *fakeTap
	fail  string
	plain bool
}

func (tp *tapper) Open(_ context.Context, info gateway.TapInfo) gateway.SessionTap {
	tp.mu.Lock()
	defer tp.mu.Unlock()
	t := &fakeTap{info: info, closed: make(chan string, 1), fail: tp.fail}
	tp.taps <- t
	if tp.plain {
		return plainTap{fakeTap: t}
	}
	return t
}

// socketDir is a short folder for a socket: macOS caps socket paths at
// 104 bytes, which t.TempDir passes.
func socketDir(t *testing.T) string {
	t.Helper()
	d, err := os.MkdirTemp("", "ds")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(d) })
	return d
}

type harness struct {
	t    *testing.T
	srv  *Server
	taps *tapper
	path string
	uid  int
	done chan struct{}
	// notice is the Notice line, "" for none.
	notice atomic.Pointer[string]
}

// newHarness serves a Server whose callers are uid, the account ada of
// uid 1000.
func newHarness(t *testing.T, uid int) *harness {
	t.Helper()
	h := &harness{t: t, taps: &tapper{taps: make(chan *fakeTap, 4)}, uid: uid, done: make(chan struct{})}
	h.path = filepath.Join(socketDir(t), "run", "s.sock")
	srv, err := NewServer(ServerOptions{Path: h.path, ServerID: func() string { return "vm-1" }, Taps: h.taps,
		Accounts: func() []Account { return []Account{{Login: "ada", UID: 1000}} }, Logger: slog.New(slog.DiscardHandler),
		Notice: func() string {
			if m := h.notice.Load(); m != nil {
				return *m
			}
			return ""
		},
		peer: func(*net.UnixConn) (int, error) {
			if h.uid < 0 {
				return 0, errors.New("no creds")
			}
			return h.uid, nil
		}})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Listen(); err != nil {
		t.Fatal(err)
	}
	h.srv = srv
	ctx, cancel := context.WithCancel(context.Background())
	go func() { srv.Serve(ctx); close(h.done) }()
	t.Cleanup(func() { cancel(); <-h.done })
	return h
}

func (h *harness) dial() net.Conn {
	h.t.Helper()
	c, err := net.Dial("unix", h.path)
	if err != nil {
		h.t.Fatal(err)
	}
	h.t.Cleanup(func() { _ = c.Close() })
	return c
}

func expect(t *testing.T, c net.Conn, want byte) []byte {
	t.Helper()
	typ, b, err := ReadFrame(c)
	if err != nil || typ != want {
		t.Fatalf("frame = %q %s, %v; want %q", typ, b, err, want)
	}
	return b
}

func TestServerRecordsASession(t *testing.T) {
	t.Parallel()
	h := newHarness(t, 1000)
	if info, err := os.Stat(h.path); err != nil || info.Mode().Perm() != 0o666 {
		t.Fatalf("socket = %v, %v", info, err)
	}
	c := h.dial()
	if err := WriteJSON(c, FrameHello, Hello{Request: RequestShell, PTY: true, Term: "xterm", Cols: 80, Rows: 24,
		ClientAddr: "203.0.113.4", Key: "SHA256:abc"}); err != nil {
		t.Fatal(err)
	}
	expect(t, c, FrameAccept)
	tap := <-h.taps.taps
	if tap.info.Target.Agent.ID != "vm-1" || tap.info.Target.Name != "vm-1" || tap.info.Target.Login != "ada" ||
		tap.info.ClientIP != "203.0.113.4" || tap.info.Key != "SHA256:abc" {
		t.Errorf("info = %+v", tap.info)
	}
	status := 3
	for _, f := range []struct {
		typ byte
		v   any
	}{{FrameResize, Size{Cols: 100, Rows: -1}}, {FrameExit, Exit{Status: &status}}, {FrameExit, Exit{Signal: "KILL"}}} {
		_ = WriteJSON(c, f.typ, f.v)
	}
	_ = WriteFrame(c, FrameOutput, []byte("hello"))
	_ = WriteFrame(c, FrameStderr, []byte("oops"))
	_ = WriteFrame(c, FrameInput, []byte("ls\r"))
	_ = WriteJSON(c, FrameClose, Close{Reason: gateway.EndClient})
	if r := <-tap.closed; r != gateway.EndClient {
		t.Errorf("reason = %q", r)
	}
	reqs, out, in, stderr := tap.saw()
	if strings.Join(reqs, ",") != "pty-req,shell,window-change,exit-status,exit-signal" || out != "hello" || in != "ls\r" ||
		stderr != "oops" {
		t.Errorf("saw %v %q %q %q", reqs, out, in, stderr)
	}
}

func TestServerRequests(t *testing.T) {
	t.Parallel()
	h := newHarness(t, 1000)
	h.taps.plain = true
	for _, tc := range []struct {
		hello  Hello
		want   string
		closer func(net.Conn)
		reason string
	}{
		{Hello{Request: RequestExec, Command: "ls"}, "exec", func(c net.Conn) { _ = WriteJSON(c, FrameClose, Close{Reason: "weird"}) }, gateway.EndTarget},
		{Hello{Request: RequestSubsystem, Command: "sftp"}, "subsystem", func(c net.Conn) { _ = c.Close() }, gateway.EndTarget},
		{Hello{Request: RequestShell}, "shell", func(c net.Conn) { _ = WriteFrame(c, 'z', nil) }, gateway.EndTarget},
	} {
		c := h.dial()
		_ = WriteJSON(c, FrameHello, tc.hello)
		expect(t, c, FrameAccept)
		tap := <-h.taps.taps
		_ = WriteFrame(c, FrameStderr, []byte("e"))
		tc.closer(c)
		if r := <-tap.closed; r != tc.reason {
			t.Errorf("%s: reason = %q", tc.want, r)
		}
		if reqs, out, _, _ := tap.saw(); len(reqs) != 1 || reqs[0] != tc.want || out != "e" {
			t.Errorf("%s: saw %v %q", tc.want, reqs, out)
		}
	}
}

func TestServerRefuses(t *testing.T) {
	t.Parallel()
	h := newHarness(t, 1000)
	// A start the tap refuses, and a request it doesn't know.
	h.taps.fail = "start"
	c := h.dial()
	_ = WriteJSON(c, FrameHello, Hello{Request: RequestShell})
	if b := expect(t, c, FrameRefuse); !strings.Contains(string(b), "no recording today") {
		t.Errorf("refusal = %s", b)
	}
	<-(<-h.taps.taps).closed
	h.taps.fail = ""
	c = h.dial()
	_ = WriteJSON(c, FrameHello, Hello{Request: "x11"})
	expect(t, c, FrameRefuse)
	<-(<-h.taps.taps).closed
	// A first frame that isn't a Hello.
	c = h.dial()
	_ = WriteFrame(c, FrameInput, []byte("x"))
	expect(t, c, FrameRefuse)

	other := newHarness(t, 1001)
	c = other.dial()
	if b := expect(t, c, FrameRefuse); !strings.Contains(string(b), "no direct access") {
		t.Errorf("stranger = %s", b)
	}
	nobody := newHarness(t, -1)
	expect(t, nobody.dial(), FrameRefuse)
}

func TestServerEndsSessions(t *testing.T) {
	t.Parallel()
	h := newHarness(t, 1000)
	// A tap that fails ends the session with its reason.
	h.taps.fail = "output"
	c := h.dial()
	_ = WriteJSON(c, FrameHello, Hello{Request: RequestShell})
	expect(t, c, FrameAccept)
	tap := <-h.taps.taps
	_ = WriteFrame(c, FrameOutput, []byte("x"))
	if b := expect(t, c, FrameEnd); !strings.Contains(string(b), "can't be recorded") {
		t.Errorf("end = %s", b)
	}
	if r := <-tap.closed; r != endIncomplete {
		t.Errorf("reason = %q", r)
	}
	// The server forgets the session just after its tap closes, and End
	// counts each one it still has.
	until(t, "the server forgetting the ended session", func() bool {
		h.srv.mu.Lock()
		defer h.srv.mu.Unlock()
		return len(h.srv.conns) == 0
	})
	// A revocation ends the account's sessions.
	h.taps.fail = ""
	c = h.dial()
	_ = WriteJSON(c, FrameHello, Hello{Request: RequestShell})
	expect(t, c, FrameAccept)
	tap = <-h.taps.taps
	if n := h.srv.End(1001, "no"); n != 0 {
		t.Errorf("ended %d of another uid", n)
	}
	if n := h.srv.End(1000, "access went away"); n != 1 {
		t.Errorf("ended %d", n)
	}
	if b := expect(t, c, FrameEnd); !strings.Contains(string(b), "access went away") {
		t.Errorf("end = %s", b)
	}
	_ = c.Close()
	if r := <-tap.closed; r != EndedReason {
		t.Errorf("reason = %q", r)
	}
}

func TestServerStop(t *testing.T) {
	t.Parallel()
	tp := &tapper{taps: make(chan *fakeTap, 1)}
	path := filepath.Join(socketDir(t), "s.sock")
	// An old socket is replaced.
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	srv, err := NewServer(ServerOptions{Path: path, ServerID: func() string { return "vm-1" }, Taps: tp,
		Accounts: func() []Account { return []Account{{Login: "ada", UID: os.Getuid()}} }})
	if err != nil {
		t.Fatal(err)
	}
	srv.Serve(context.Background()) // not listening: returns at once
	if err := srv.Listen(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { srv.Serve(ctx); close(done) }()
	c, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	// The real peer check: this process is the account.
	_ = WriteJSON(c, FrameHello, Hello{Request: RequestShell})
	expect(t, c, FrameAccept)
	tap := <-tp.taps
	cancel()
	<-done
	// A session the agent can't resume ends incomplete when it stops.
	if r := <-tap.closed; r != endIncomplete {
		t.Errorf("reason = %q", r)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("socket left: %v", err)
	}
	if _, err := NewServer(ServerOptions{}); err == nil {
		t.Error("a server without taps")
	}
	bad := &Server{o: ServerOptions{Path: "/dev/null/x/s.sock"}}
	if bad.Listen() == nil {
		t.Error("listened under a file")
	}
}

// TestServerFull: sessions and the connections for SSH agents' sockets have
// limits of their own, and neither takes the other's places.
func TestServerFull(t *testing.T) {
	t.Parallel()
	h := newHarness(t, 1000)
	fill := func(n int, u use) {
		h.srv.mu.Lock()
		defer h.srv.mu.Unlock()
		for range n {
			h.srv.conns[&net.UnixConn{}] = &live{use: u}
		}
	}
	refused := func(typ byte, body, want string) {
		t.Helper()
		c := h.dial()
		_ = c.SetDeadline(time.Now().Add(20 * time.Second))
		if typ != 0 {
			if err := WriteFrame(c, typ, []byte(body)); err != nil {
				t.Fatal(err)
			}
		}
		if b := expect(t, c, FrameRefuse); !strings.Contains(string(b), want) {
			t.Errorf("%c: refused with %s, want %s", typ, b, want)
		}
		// The server closes the connection once it gave its place back,
		// which the next one here counts on.
		if _, err := c.Read(make([]byte, 1)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("%c: after the refusal, read = %v", typ, err)
		}
	}
	const sessions, agents = "too many direct sessions open", "too many sessions with a forwarded agent open"
	fill(MaxAgentSockets, useAgent)
	refused(FrameAgent, "{}", agents)
	refused(FrameHello, "[]", "didn't start as")
	fill(MaxSessions-1, useSession)
	refused(FrameHello, "[]", "didn't start as")
	h.srv.mu.Lock()
	clear(h.srv.conns)
	h.srv.mu.Unlock()
	fill(MaxSessions, useSession)
	refused(FrameHello, "[]", sessions)
	refused(FrameResume, "{}", sessions)
	refused(FrameAgent, "{}", "no devcontainers")
	// One that says nothing isn't waited for once there is room for none.
	fill(MaxAgentSockets, useUnknown)
	refused(0, "", sessions)
	h.srv.mu.Lock()
	clear(h.srv.conns)
	h.srv.mu.Unlock()
}

func TestFrames(t *testing.T) {
	t.Parallel()
	var b bytes.Buffer
	if err := WriteFrame(&b, FrameOutput, make([]byte, MaxFrame+1)); !errors.Is(err, ErrFrame) {
		t.Errorf("big frame = %v", err)
	}
	if err := WriteJSON(&b, FrameOutput, func() {}); err == nil {
		t.Error("wrote a func")
	}
	// A Hello carries more, but not without end.
	if err := WriteFrame(&b, FrameHello, make([]byte, maxHello+1)); !errors.Is(err, ErrFrame) {
		t.Errorf("big hello = %v", err)
	}
	b.Write([]byte{'o', 0xff, 0, 0, 0})
	if _, _, err := ReadFrame(&b); !errors.Is(err, ErrFrame) {
		t.Errorf("huge header = %v", err)
	}
	b.Reset()
	b.Write([]byte{'o', 0, 0, 0, 4, 'a'})
	if _, _, err := ReadFrame(&b); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("short = %v", err)
	}
	if dim(-1) != 0 || dim(1<<20) != 10000 || cutString("abc", 2) != "ab" {
		t.Error("helpers")
	}
	if refusalMessage(errors.New("x")) == "" {
		t.Error("no message")
	}
	_ = ssh.Marshal(ptyReq{})
}

func TestServerHelloTimeoutIsBounded(t *testing.T) {
	t.Parallel()
	// The deadline is set on the socket; a closed connection before a
	// Hello is refused at once.
	h := newHarness(t, 1000)
	c := h.dial()
	_ = c.(*net.UnixConn).CloseWrite()
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	expect(t, c, FrameRefuse)
}
