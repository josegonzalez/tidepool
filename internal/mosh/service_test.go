package mosh

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/exectest"
	"github.com/josegonzalez/tidepool/internal/gateway"
)

// TestMain runs the test binary as mosh-attach when the fake mosh-server
// of TestRealProcess starts it.
func TestMain(m *testing.M) {
	if os.Getenv("MOSH_FAKE_CHILD") == "1" {
		status, _ := Attach(context.Background(), AttachOptions{Socket: os.Getenv(EnvSocket), Token: os.Getenv(EnvToken),
			In: os.Stdin, Out: os.Stdout, Term: os.Getenv("TERM")})
		os.Exit(status)
	}
	os.Exit(m.Run())
}

// fakeSession is a session on a server, for MoshStart.Open.
type fakeSession struct {
	outR    *io.PipeReader
	outW    *io.PipeWriter
	in      chan []byte
	resizes chan [2]int
	closed  chan struct{}
	once    sync.Once

	mu     sync.Mutex
	status int
	ok     bool
}

func newFakeSession() *fakeSession {
	r, w := io.Pipe()
	return &fakeSession{outR: r, outW: w, in: make(chan []byte, 16), resizes: make(chan [2]int, 16), closed: make(chan struct{})}
}

func (f *fakeSession) Read(p []byte) (int, error) { return f.outR.Read(p) }

func (f *fakeSession) Write(p []byte) (int, error) {
	select {
	case <-f.closed:
		return 0, io.ErrClosedPipe
	case f.in <- bytes.Clone(p):
		return len(p), nil
	}
}

func (f *fakeSession) Resize(cols, rows int) error {
	f.resizes <- [2]int{cols, rows}
	return nil
}

func (f *fakeSession) Exit() (int, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.status, f.ok
}

func (f *fakeSession) Close() error {
	f.once.Do(func() { close(f.closed) })
	_ = f.outW.Close()
	return nil
}

// end ends the session as the server does, with an exit status.
func (f *fakeSession) end(status int, ok bool) {
	f.mu.Lock()
	f.status, f.ok = status, ok
	f.mu.Unlock()
	_ = f.outW.Close()
}

// syncBuffer is a terminal's output that a test waits on.
type syncBuffer struct {
	mu   sync.Mutex
	cond *sync.Cond
	b    bytes.Buffer
}

func newSyncBuffer() *syncBuffer {
	s := &syncBuffer{}
	s.cond = sync.NewCond(&s.mu)
	return s
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.b.Write(p)
	s.cond.Broadcast()
	return len(p), nil
}

// waitFor waits until the output holds sub.
func (s *syncBuffer) waitFor(sub string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for !strings.Contains(s.b.String(), sub) {
		s.cond.Wait()
	}
}

// attached is how a fake mosh-attach ended.
type attached struct {
	status int
	err    error
}

// fixture is a Service whose mosh-server is a fake that starts
// mosh-attach in the test's process.
type fixture struct {
	t    *testing.T
	s    *Service
	clk  *clock.Fake
	sess *fakeSession
	// opened sees each MoshStart.Open; openErr fails it and openWait
	// holds it.
	opened   chan gateway.MoshOpen
	openErr  error
	openWait chan struct{}
	// noAttach runs mosh-server without starting mosh-attach; tokens
	// sees each token it was given.
	noAttach bool
	stdout   string
	stderr   string
	runErr   error
	// block holds mosh-server's start until its context ends.
	block  bool
	tokens chan string
	argv   chan []string
	// released sees each MoshStart.Release, and killed each mosh-server
	// stopped.
	released chan struct{}
	killed   chan int
	// The fake mosh-attach's terminal, and how it ended.
	in        *io.PipeWriter
	inR       *io.PipeReader
	out       *syncBuffer
	resize    chan [2]int
	attachCtx context.Context
	leave     context.CancelFunc
	attaches  chan attached
	served    chan error
}

func newFixture(t *testing.T, opts ...func(*Options)) *fixture {
	t.Helper()
	inR, inW := io.Pipe()
	actx, leave := context.WithCancel(context.Background())
	f := &fixture{t: t, clk: clock.NewFake(time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)), sess: newFakeSession(),
		opened: make(chan gateway.MoshOpen, 4), tokens: make(chan string, 16), argv: make(chan []string, 16), in: inW, inR: inR,
		out: newSyncBuffer(), resize: make(chan [2]int, 4), attachCtx: actx, leave: leave, attaches: make(chan attached, 4),
		served: make(chan error, 1), stdout: "mosh-server banner\n\r\nMOSH CONNECT 60001 AAAAAAAAAAAAAAAAAAAAAA\r\n",
		stderr: "mosh-server (mosh 1.4.0)\n[mosh-server detached, pid = 4242]\n", released: make(chan struct{}, 16), killed: make(chan int, 16)}
	o := Options{Ports: config.PortRange{Low: 60000, High: 60010}, Server: "/usr/bin/mosh-server",
		Attach: []string{"/usr/local/bin/tidepool", "mosh-attach"}, Run: f.run, Kill: func(pid int) { f.killed <- pid },
		Clock: f.clk, Logger: slog.New(slog.DiscardHandler)}
	for _, fn := range opts {
		fn(&o)
	}
	s, err := New(o)
	if err != nil {
		t.Fatal(err)
	}
	f.s = s
	go func() { f.served <- s.Serve(context.Background()) }()
	t.Cleanup(func() {
		leave()
		_ = inW.Close()
		s.Close()
		if err := <-f.served; err != nil {
			t.Errorf("Serve() = %v", err)
		}
	})
	return f
}

// run is the fake mosh-server.
func (f *fixture) run(ctx context.Context, argv, env []string) ([]byte, []byte, error) {
	f.argv <- argv
	vars := map[string]string{}
	for _, kv := range env {
		k, v, _ := strings.Cut(kv, "=")
		vars[k] = v
	}
	f.tokens <- vars[EnvToken]
	if f.block {
		<-ctx.Done()
		return nil, nil, ctx.Err()
	}
	if !f.noAttach {
		go func() {
			status, err := Attach(f.attachCtx, AttachOptions{Socket: vars[EnvSocket], Token: vars[EnvToken], In: f.inR, Out: f.out,
				Term: "xterm-256color", Cols: 100, Rows: 30, Resize: f.resize})
			f.attaches <- attached{status, err}
		}()
	}
	return []byte(f.stdout), []byte(f.stderr), f.runErr
}

func (f *fixture) open(_ context.Context, o gateway.MoshOpen) (gateway.MoshSession, error) {
	f.opened <- o
	if f.openWait != nil {
		<-f.openWait
	}
	if f.openErr != nil {
		return nil, f.openErr
	}
	return f.sess, nil
}

const bootstrap = "mosh-server 'new' '-c' '256' '-s' '-l' 'LANG=en_US.UTF-8' '--' 'top'"

func (f *fixture) start(ctx context.Context, command string) ([]byte, error) {
	return f.startAs(ctx, "", command)
}

// startAs starts command for the user with the id userID.
func (f *fixture) startAs(ctx context.Context, userID, command string) ([]byte, error) {
	return f.s.Start(ctx, gateway.MoshStart{User: auth.User{ID: userID}, Command: command, Open: f.open,
		Release: func() { f.released <- struct{}{} }})
}

// waitSessions waits until the Service counts n sessions.
func (f *fixture) waitSessions(n int) {
	for f.s.Sessions() != n {
		runtime.Gosched()
	}
}

// refusal checks err is a refusal with code.
func refusal(t *testing.T, err error, code string) *gateway.Refusal {
	t.Helper()
	r := &gateway.Refusal{}
	if !errors.As(err, &r) || r.Code != code {
		t.Fatalf("error = %v, want a refusal with code %s", err, code)
	}
	return r
}

func TestStartRelaysTheSession(t *testing.T) {
	t.Parallel()
	f := newFixture(t, func(o *Options) { o.Bind = "192.0.2.1" })
	out, err := f.start(t.Context(), bootstrap)
	if err != nil {
		t.Fatal(err)
	}
	if string(out) != "\r\nMOSH CONNECT 60001 AAAAAAAAAAAAAAAAAAAAAA\r\n" {
		t.Fatalf("Start() = %q", out)
	}
	argv := <-f.argv
	want := []string{"/usr/bin/mosh-server", "new", "-p", "60000:60010", "-i", "192.0.2.1", "-c", "256", "--",
		"/usr/local/bin/tidepool", "mosh-attach"}
	if !slices.Equal(argv, want) {
		t.Fatalf("mosh-server argv = %q, want %q", argv, want)
	}
	o := <-f.opened
	wantOpen := gateway.MoshOpen{Term: "xterm-256color", Cols: 100, Rows: 30, Env: [][2]string{{"LANG", "en_US.UTF-8"}},
		Command: "'top'"}
	if !reflect.DeepEqual(o, wantOpen) {
		t.Fatalf("Open() = %#v, want %#v", o, wantOpen)
	}
	if n := f.s.Sessions(); n != 1 {
		t.Fatalf("Sessions() = %d, want 1", n)
	}
	_, _ = f.sess.outW.Write([]byte("hello from the server"))
	f.out.waitFor("hello from the server")
	_, _ = f.in.Write([]byte("ls\n"))
	if got := <-f.sess.in; string(got) != "ls\n" {
		t.Fatalf("input = %q", got)
	}
	f.resize <- [2]int{120, 40}
	if got := <-f.sess.resizes; got != [2]int{120, 40} {
		t.Fatalf("resize = %v", got)
	}
	f.sess.end(7, true)
	if a := <-f.attaches; a.status != 7 || a.err != nil {
		t.Fatalf("mosh-attach = %+v, want exit 7", a)
	}
	// mosh-attach exiting ends mosh-server, which frees its port; the
	// Service stops counting it.
	f.waitSessions(0)
}

func TestTokenIsSingleUse(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	if _, err := f.start(t.Context(), bootstrap); err != nil {
		t.Fatal(err)
	}
	<-f.opened
	token := <-f.tokens
	// The token was taken: presenting it again, or any other, gets a
	// failure and nothing else.
	for _, tok := range []string{token, "not-a-token", ""} {
		typ, p := helloRaw(t, f.s.Socket(), hello{Token: tok})
		if typ != frameFail || !strings.Contains(string(p), "isn't known") {
			t.Fatalf("hello with %q = %c %q, want a failure", tok, typ, p)
		}
	}
	select {
	case o := <-f.opened:
		t.Fatalf("a second Open: %+v", o)
	default:
	}
	f.sess.end(0, true)
	<-f.attaches
	f.waitSessions(0)
}

// helloRaw connects to socket, sends h and returns the first frame of
// the answer.
func helloRaw(t *testing.T, socket string, h hello) (byte, []byte) {
	t.Helper()
	c, err := net.Dial("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	b, _ := json.Marshal(h)
	if err := (&frameWriter{w: c}).write(frameHello, b); err != nil {
		t.Fatal(err)
	}
	typ, p, err := readFrame(c)
	if err != nil {
		t.Fatalf("readFrame() = %v", err)
	}
	return typ, p
}

func TestSocketIsTheServerUsersAlone(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	st, err := os.Stat(filepath.Dir(f.s.Socket()))
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o700 {
		t.Fatalf("the socket's folder has mode %v, want 0700", st.Mode().Perm())
	}
}

func TestClientNeverConnects(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.noAttach = true
	if _, err := f.start(t.Context(), bootstrap); err != nil {
		t.Fatal(err)
	}
	token := <-f.tokens
	if n := f.s.Sessions(); n != 1 {
		t.Fatalf("Sessions() = %d, want 1 while the client may still connect", n)
	}
	if err := f.clk.BlockUntil(t.Context(), 1); err != nil {
		t.Fatal(err)
	}
	f.clk.Advance(ConnectTimeout)
	// The session is given up: the bootstrap's slot and mosh-server's
	// port are free again.
	<-f.released
	if pid := <-f.killed; pid != 4242 {
		t.Fatalf("stopped mosh-server %d, want 4242", pid)
	}
	// A mosh-attach that comes late finds no session.
	if typ, _ := helloRaw(t, f.s.Socket(), hello{Token: token}); typ != frameFail {
		t.Fatalf("a late hello = %c, want a failure", typ)
	}
	if n := f.s.Sessions(); n != 0 {
		t.Fatalf("Sessions() = %d, want 0", n)
	}
}

func TestMoshServerTimesOut(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.block = true
	errc := make(chan error, 1)
	go func() {
		_, err := f.start(t.Context(), bootstrap)
		errc <- err
	}()
	<-f.tokens
	if err := f.clk.BlockUntil(t.Context(), 1); err != nil {
		t.Fatal(err)
	}
	f.clk.Advance(StartTimeout)
	_ = refusal(t, <-errc, CodeFailed)
	<-f.released
	if n := f.s.Sessions(); n != 0 {
		t.Fatalf("Sessions() = %d, want 0", n)
	}
}

func TestBootstrapLeavesWhileStarting(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.block = true
	ctx, cancel := context.WithCancel(t.Context())
	errc := make(chan error, 1)
	go func() {
		_, err := f.start(ctx, bootstrap)
		errc <- err
	}()
	<-f.tokens
	cancel()
	if err := <-errc; !errors.Is(err, context.Canceled) {
		t.Fatalf("Start() = %v, want context.Canceled", err)
	}
	<-f.released
	if n := f.s.Sessions(); n != 0 {
		t.Fatalf("Sessions() = %d, want 0", n)
	}
}

func TestCloseWhileStarting(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.noAttach = true
	release := make(chan struct{})
	f.s.run = func(ctx context.Context, argv, env []string) ([]byte, []byte, error) {
		<-release
		return f.run(ctx, argv, env)
	}
	errc := make(chan error, 1)
	go func() {
		_, err := f.start(t.Context(), bootstrap)
		errc <- err
	}()
	f.waitSessions(1)
	f.s.Close()
	<-f.released
	close(release)
	// mosh-server started after the gateway gave the session up: it is
	// stopped, and the bootstrap refused.
	_ = refusal(t, <-errc, CodeUnavailable)
	if pid := <-f.killed; pid != 4242 {
		t.Fatalf("stopped mosh-server %d, want 4242", pid)
	}
}

func TestCloseGivesUpWaitingSessions(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.noAttach = true
	if _, err := f.start(t.Context(), bootstrap); err != nil {
		t.Fatal(err)
	}
	f.s.Close()
	<-f.released
	if pid := <-f.killed; pid != 4242 {
		t.Fatalf("stopped mosh-server %d, want 4242", pid)
	}
	f.waitSessions(0)
}

func TestKillProcess(t *testing.T) {
	t.Parallel()
	cmd := exec.Command("sleep", "60")
	if err := cmd.Start(); err != nil {
		t.Skipf("sleep: %v", err)
	}
	killProcess(cmd.Process.Pid)
	if err := cmd.Wait(); err == nil {
		t.Fatal("sleep exited cleanly; want it stopped")
	}
}

func TestMoshServerDoesNotStart(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.noAttach, f.stdout, f.runErr = true, "", errors.New("exit status 1")
	_, err := f.start(t.Context(), bootstrap)
	_ = refusal(t, err, CodeFailed)
	<-f.released
	if n := f.s.Sessions(); n != 0 {
		t.Fatalf("Sessions() = %d, want 0", n)
	}
}

func TestOpenFails(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		err  error
		msg  string
	}{
		{"refusal", &gateway.Refusal{Code: "too_many_connections", Message: "you have too many connections"}, "tidepool: you have too many connections"},
		{"error", errors.New("boom"), "tidepool: the gateway couldn't open the mosh session"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newFixture(t)
			f.openErr = tc.err
			if _, err := f.start(t.Context(), bootstrap); err != nil {
				t.Fatal(err)
			}
			// The refusal reaches the mosh client's terminal, and
			// mosh-attach exits, taking mosh-server with it.
			a := <-f.attaches
			if a.status != 1 || a.err == nil {
				t.Fatalf("mosh-attach = %+v", a)
			}
			f.out.waitFor(tc.msg)
			f.waitSessions(0)
		})
	}
}

func TestPortsBoundSessions(t *testing.T) {
	t.Parallel()
	f := newFixture(t, func(o *Options) { o.Ports = config.PortRange{Low: 60000, High: 60000} })
	if _, err := f.start(t.Context(), bootstrap); err != nil {
		t.Fatal(err)
	}
	<-f.opened
	_, err := f.start(t.Context(), bootstrap)
	_ = refusal(t, err, CodeNoPorts)
	f.sess.end(0, true)
	<-f.attaches
	f.waitSessions(0)
}

func TestUnsupportedBootstrap(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	_, err := f.start(t.Context(), "mosh-server new -x")
	if r := refusal(t, err, CodeUnsupported); !strings.Contains(r.Message, "-x") {
		t.Fatalf("message = %q", r.Message)
	}
	if !f.s.Match(bootstrap) || f.s.Match("ls") {
		t.Fatal("Match() is wrong")
	}
	// A mosh-server command line the gateway can't read is still its
	// own, refused rather than run on the server.
	const shell = "mosh-server; true 'new'"
	if !f.s.Match(shell) {
		t.Fatalf("Match(%q) = false", shell)
	}
	_, err = f.start(t.Context(), shell)
	_ = refusal(t, err, CodeUnsupported)
}

func TestCloseEndsSessions(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	if _, err := f.start(t.Context(), bootstrap); err != nil {
		t.Fatal(err)
	}
	<-f.opened
	dir := filepath.Dir(f.s.Socket())
	f.s.Close()
	<-f.sess.closed
	if a := <-f.attaches; a.status != 1 {
		t.Fatalf("mosh-attach = %+v, want exit 1", a)
	}
	if err := <-f.served; err != nil {
		t.Fatalf("Serve() = %v", err)
	}
	f.served <- nil
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("the socket's folder is still there: %v", err)
	}
	_, err := f.start(t.Context(), bootstrap)
	_ = refusal(t, err, CodeUnavailable)
}

func TestAttachLeaving(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	if _, err := f.start(t.Context(), bootstrap); err != nil {
		t.Fatal(err)
	}
	<-f.opened
	// mosh-server ended, taking mosh-attach with it: the session ends.
	f.leave()
	<-f.sess.closed
	<-f.attaches
	f.waitSessions(0)
	select {
	case <-f.released:
		t.Fatal("an opened session was released")
	default:
	}
}

// manual starts a bootstrap whose mosh-attach the test plays itself, and
// returns its connection once the session opened.
func manual(t *testing.T, f *fixture) net.Conn {
	t.Helper()
	f.noAttach = true
	errc := make(chan error, 1)
	go func() {
		_, err := f.start(t.Context(), bootstrap)
		errc <- err
	}()
	token := <-f.tokens
	c, err := net.Dial("unix", f.s.Socket())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	b, _ := json.Marshal(hello{Token: token, Term: "bad term!", Cols: 0, Rows: 99999})
	if err := (&frameWriter{w: c}).write(frameHello, b); err != nil {
		t.Fatal(err)
	}
	if o := <-f.opened; o.Term != "xterm-256color" || o.Cols != 1 || o.Rows != maxSize {
		t.Fatalf("Open() = %+v", o)
	}
	if err := <-errc; err != nil {
		t.Fatal(err)
	}
	return c
}

func TestRelayProtocolErrors(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name  string
		typ   byte
		frame []byte
	}{
		{"unknown frame", 'z', nil},
		{"bad resize", frameResize, []byte{1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newFixture(t)
			c := manual(t, f)
			// The frame goes in one write: frameWriter writes the header
			// and then the payload, even an empty one, and the Service
			// may read a frame without a payload from its header alone
			// and close the connection before the second write.
			b := append([]byte{tc.typ, 0, 0, 0, byte(len(tc.frame))}, tc.frame...)
			if _, err := c.Write(b); err != nil {
				t.Fatal(err)
			}
			<-f.sess.closed
			f.waitSessions(0)
		})
	}
}

func TestRelayInputAfterTheSessionClosed(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	c := manual(t, f)
	_ = f.sess.Close()
	// The session's end reaches mosh-attach as an exit frame without a
	// status, and input after it isn't relayed.
	_ = (&frameWriter{w: c}).write(frameData, []byte("x"))
	for {
		typ, p, err := readFrame(c)
		if err != nil {
			t.Fatalf("readFrame() = %v", err)
		}
		if typ == frameExit {
			if s, _ := readExit(p); s != -1 {
				t.Fatalf("exit = %d, want -1", s)
			}
			break
		}
	}
	f.waitSessions(0)
}

func TestHelloTimesOut(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	c, err := net.Dial("unix", f.s.Socket())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	if err := f.clk.BlockUntil(t.Context(), 1); err != nil {
		t.Fatal(err)
	}
	f.clk.Advance(HelloTimeout)
	if _, _, err := readFrame(c); !errors.Is(err, io.EOF) {
		t.Fatalf("readFrame() = %v, want io.EOF", err)
	}
}

func TestMalformedHello(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	for _, tc := range []struct {
		typ byte
		p   []byte
	}{{frameData, []byte("x")}, {frameHello, []byte("{")}} {
		c, err := net.Dial("unix", f.s.Socket())
		if err != nil {
			t.Fatal(err)
		}
		_ = (&frameWriter{w: c}).write(tc.typ, tc.p)
		if _, _, err := readFrame(c); !errors.Is(err, io.EOF) {
			t.Fatalf("readFrame() = %v, want io.EOF", err)
		}
		_ = c.Close()
	}
}

func TestHandshakesAreBounded(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	for range maxHandshakes {
		c, err := net.Dial("unix", f.s.Socket())
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = c.Close() }()
	}
	if err := f.clk.BlockUntil(t.Context(), maxHandshakes); err != nil {
		t.Fatal(err)
	}
	c, err := net.Dial("unix", f.s.Socket())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	if _, _, err := readFrame(c); !errors.Is(err, io.EOF) {
		t.Fatalf("readFrame() past the bound = %v, want io.EOF", err)
	}
}

func TestNew(t *testing.T) {
	t.Parallel()
	base := Options{Ports: config.PortRange{Low: 1, High: 2}, Server: "/bin/true", Attach: []string{"x"}}
	for _, tc := range []struct {
		name string
		fn   func(*Options)
		err  string
	}{
		{"no attach", func(o *Options) { o.Attach = nil }, "Attach"},
		{"bad ports", func(o *Options) { o.Ports = config.PortRange{Low: 5, High: 1} }, "port range"},
	} {
		o := base
		tc.fn(&o)
		if _, err := New(o); err == nil || !strings.Contains(err.Error(), tc.err) {
			t.Errorf("%s: New() = %v, want %q", tc.name, err, tc.err)
		}
	}
	// Without a socket the Service refuses bootstraps rather than
	// failing the server's start. A folder under a file is one the
	// socket can't be made in, even by root.
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for name, dir := range map[string]string{
		"no folder":  "/nonexistent/folder",
		"long path":  "/" + strings.Repeat("d", 200),
		"not listen": filepath.Join(file, "folder"),
	} {
		o := base
		o.Dir, o.Logger = dir, slog.New(slog.DiscardHandler)
		s, err := New(o)
		if err != nil {
			t.Fatalf("%s: New() = %v", name, err)
		}
		if s.Available() {
			t.Errorf("%s: Available() = true without a socket", name)
		}
		_, err = s.Start(t.Context(), gateway.MoshStart{Command: bootstrap})
		_ = refusal(t, err, CodeUnavailable)
		done := make(chan error, 1)
		go func() { done <- s.Serve(t.Context()) }()
		s.Close()
		if err := <-done; err != nil {
			t.Errorf("%s: Serve() = %v", name, err)
		}
	}
	s, err := New(base)
	if err != nil {
		t.Fatal(err)
	}
	if !s.Available() {
		t.Fatal("Available() = false")
	}
	s.Close()
	s.Close()
	if err := s.Serve(t.Context()); err != nil {
		t.Fatalf("Serve() after Close = %v", err)
	}
}

func TestUnavailable(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	s, err := New(Options{Ports: config.PortRange{Low: 1, High: 2}, Attach: []string{"x"}, Logger: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if s.Available() {
		t.Fatal("Available() = true without mosh-server")
	}
	_, err = s.Start(t.Context(), gateway.MoshStart{Command: bootstrap})
	if r := refusal(t, err, CodeUnavailable); r.Message != "mosh isn't available on this gateway" {
		t.Fatalf("message = %q", r.Message)
	}
}

func TestUTF8Locale(t *testing.T) {
	for _, tc := range []struct {
		env  map[string]string
		want string
	}{
		{map[string]string{"LC_ALL": "", "LC_CTYPE": "", "LANG": "en_US.UTF-8"}, "en_US.UTF-8"},
		{map[string]string{"LC_ALL": "de_DE.utf8", "LC_CTYPE": "", "LANG": ""}, "de_DE.utf8"},
		{map[string]string{"LC_ALL": "", "LC_CTYPE": "POSIX", "LANG": "en_US.UTF-8"}, "C.UTF-8"},
		{map[string]string{"LC_ALL": "", "LC_CTYPE": "", "LANG": ""}, "C.UTF-8"},
	} {
		for k, v := range tc.env {
			t.Setenv(k, v)
		}
		if got := utf8Locale(); got != tc.want {
			t.Errorf("utf8Locale() with %v = %q, want %q", tc.env, got, tc.want)
		}
	}
}

func TestTerm(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		term   string
		colors int
		want   string
	}{
		{"screen-256color", 8, "screen-256color"},
		{"", 256, "xterm-256color"},
		{"", 8, "xterm"},
		{strings.Repeat("x", 65), 8, "xterm"},
		{"x;y", 8, "xterm"},
	} {
		if got := term(tc.term, tc.colors); got != tc.want {
			t.Errorf("term(%q, %d) = %q, want %q", tc.term, tc.colors, got, tc.want)
		}
	}
}

func TestLimitedBuffer(t *testing.T) {
	t.Parallel()
	var l limitedBuffer
	for range 3 {
		if n, err := l.Write(make([]byte, maxOutput/2+1)); n != maxOutput/2+1 || err != nil {
			t.Fatalf("Write() = %d, %v", n, err)
		}
	}
	if len(l.b) != maxOutput {
		t.Fatalf("kept %d bytes, want %d", len(l.b), maxOutput)
	}
}

func TestAttachErrors(t *testing.T) {
	t.Parallel()
	if _, err := Attach(t.Context(), AttachOptions{Socket: filepath.Join(t.TempDir(), "none")}); err == nil {
		t.Fatal("Attach() to a missing socket succeeded")
	}
	// A server that answers with a frame mosh-attach doesn't know, or
	// whose terminal can't be written.
	for _, tc := range []struct {
		name string
		typ  byte
		out  io.Writer
		want error
	}{
		{"unknown frame", 'z', io.Discard, errFrame},
		{"bad exit", frameExit, io.Discard, errFrame},
		{"terminal fails", frameData, failWriter{}, io.ErrClosedPipe},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dir, err := os.MkdirTemp("", "mosh-test-")
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = os.RemoveAll(dir) }()
			sock := filepath.Join(dir, "s")
			ln, err := net.Listen("unix", sock)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = ln.Close() }()
			go func() {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				defer func() { _ = c.Close() }()
				_, _, _ = readFrame(c)
				_ = (&frameWriter{w: c}).write(tc.typ, []byte{1})
				_, _ = io.Copy(io.Discard, c)
			}()
			inR, inW := io.Pipe()
			defer func() { _ = inW.Close() }()
			if _, err := Attach(t.Context(), AttachOptions{Socket: sock, In: inR, Out: tc.out}); !errors.Is(err, tc.want) {
				t.Fatalf("Attach() = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestRealProcess(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	server := filepath.Join(dir, "mosh-server")
	script := `#!/bin/sh
# A fake mosh-server: it prints its port and key, and runs the command
# after -- in the background with its output on /dev/null, as
# mosh-server's daemon does.
while [ "$#" -gt 0 ] && [ "$1" != "--" ]; do shift; done
shift
echo "MOSH CONNECT 60001 BBBBBBBBBBBBBBBBBBBBBB"
MOSH_FAKE_CHILD=1 "$@" </dev/null >/dev/null 2>&1 &
`
	exectest.Write(t, server, script)
	f := newFixture(t, func(o *Options) {
		o.Server, o.Run, o.Attach, o.Clock = server, nil, []string{os.Args[0]}, clock.New()
	})
	out, err := f.start(t.Context(), bootstrap)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(out), "MOSH CONNECT 60001 BBBBBBBBBBBBBBBBBBBBBB") {
		t.Fatalf("Start() = %q", out)
	}
	<-f.opened
	f.sess.end(0, true)
	f.waitSessions(0)
}

func TestStartingSessionsPerUserAreBounded(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.noAttach = true
	for range MaxStartingPerUser {
		if _, err := f.startAs(t.Context(), "u1", bootstrap); err != nil {
			t.Fatal(err)
		}
	}
	// One user can't hold more of the range with clients that never
	// come; another user still can start.
	_, err := f.startAs(t.Context(), "u1", bootstrap)
	if r := refusal(t, err, CodeNoPorts); !strings.Contains(r.Message, "mosh sessions starting") {
		t.Fatalf("message %q", r.Message)
	}
	if _, err := f.startAs(t.Context(), "u2", bootstrap); err != nil {
		t.Fatal(err)
	}
	// Once they are given up, the user can start again.
	if err := f.clk.BlockUntil(t.Context(), MaxStartingPerUser+1); err != nil {
		t.Fatal(err)
	}
	f.clk.Advance(ConnectTimeout)
	for range MaxStartingPerUser + 1 {
		<-f.released
	}
	if _, err := f.startAs(t.Context(), "u1", bootstrap); err != nil {
		t.Fatal(err)
	}
}

func TestStartWhenTheSocketIsGone(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	if err := os.Remove(f.s.Socket()); err != nil {
		t.Fatal(err)
	}
	_, err := f.start(t.Context(), bootstrap)
	_ = refusal(t, err, CodeUnavailable)
}

func TestCloseInterruptsHandshakes(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	c, err := net.Dial("unix", f.s.Socket())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	// The connection waits on its hello; Close doesn't wait for it.
	if err := f.clk.BlockUntil(t.Context(), 1); err != nil {
		t.Fatal(err)
	}
	f.s.Close()
	if _, _, err := readFrame(c); !errors.Is(err, io.EOF) {
		t.Fatalf("readFrame() = %v, want io.EOF", err)
	}
	if err := <-f.served; err != nil {
		t.Fatalf("Serve() = %v", err)
	}
	f.served <- nil
}

func TestSocketInATooLongTempDir(t *testing.T) {
	t.Setenv("TMPDIR", "/"+strings.Repeat("t", 200))
	s, err := New(Options{Ports: config.PortRange{Low: 1, High: 2}, Server: "/bin/true", Attach: []string{"x"},
		Logger: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if !s.Available() || !strings.HasPrefix(s.Socket(), "/tmp/") {
		t.Fatalf("socket %q, available %v; want one in /tmp", s.Socket(), s.Available())
	}
}

func TestMaxSocketPath(t *testing.T) {
	t.Parallel()
	if maxSocketPath("linux") != 107 || maxSocketPath("darwin") != 103 {
		t.Fatal("maxSocketPath() is wrong")
	}
}

func TestAttachRefusesAForeignSocket(t *testing.T) {
	t.Parallel()
	for name, peer := range map[string]func(*net.UnixConn) (int, error){
		"another user": func(*net.UnixConn) (int, error) { return os.Getuid() + 1, nil },
		"unreadable":   func(*net.UnixConn) (int, error) { return -1, errors.New("no peer credentials") },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			dir, err := os.MkdirTemp("", "mosh-test-")
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = os.RemoveAll(dir) }()
			sock := filepath.Join(dir, "s")
			ln, err := net.Listen("unix", sock)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = ln.Close() }()
			got := make(chan error, 1)
			go func() {
				c, err := ln.Accept()
				if err != nil {
					got <- err
					return
				}
				defer func() { _ = c.Close() }()
				_, _, err = readFrame(c)
				got <- err
			}()
			// Someone else's socket at the path gets neither the token
			// nor any keystroke.
			_, err = Attach(t.Context(), AttachOptions{Socket: sock, Token: "secret", In: strings.NewReader("typed"),
				Out: io.Discard, peer: peer})
			if err == nil || !strings.Contains(err.Error(), "isn't the gateway's socket") {
				t.Fatalf("Attach() = %v", err)
			}
			if err := <-got; !errors.Is(err, io.EOF) {
				t.Fatalf("the foreign socket read %v, want io.EOF and nothing else", err)
			}
		})
	}
}

func TestPeerUID(t *testing.T) {
	t.Parallel()
	dir, err := os.MkdirTemp("", "mosh-test-")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.RemoveAll(dir) }()
	ln, err := net.Listen("unix", filepath.Join(dir, "s"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		if c, err := ln.Accept(); err == nil {
			_, _ = io.Copy(io.Discard, c)
		}
	}()
	c, err := net.Dial("unix", filepath.Join(dir, "s"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	if uid, err := peerUID(c.(*net.UnixConn)); err != nil || uid != os.Getuid() {
		t.Fatalf("peerUID() = %d, %v, want %d", uid, err, os.Getuid())
	}
	_ = c.Close()
	if _, err := peerUID(c.(*net.UnixConn)); err == nil {
		t.Fatal("peerUID() of a closed connection succeeded")
	}
}

func TestStartRefusesAReplacedSocketFolder(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		change func(t *testing.T, dir string)
	}{
		{"replaced", func(t *testing.T, dir string) {
			// The old folder is kept, so the new one can't reuse its
			// inode.
			if err := os.Rename(dir, dir+".old"); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.RemoveAll(dir + ".old") })
			if err := os.Mkdir(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			ln, err := net.Listen("unix", filepath.Join(dir, socketName))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = ln.Close() })
		}},
		{"opened up", func(t *testing.T, dir string) {
			if err := os.Chmod(dir, 0o755); err != nil {
				t.Fatal(err)
			}
		}},
		{"removed", func(t *testing.T, dir string) {
			if err := os.RemoveAll(dir); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newFixture(t)
			tc.change(t, filepath.Dir(f.s.Socket()))
			_, err := f.start(t.Context(), bootstrap)
			_ = refusal(t, err, CodeUnavailable)
			select {
			case argv := <-f.argv:
				t.Fatalf("mosh-server ran: %q", argv)
			default:
			}
		})
	}
}

// noOwner is a FileInfo without an owner.
type noOwner struct{ os.FileInfo }

func (noOwner) Sys() any { return nil }

func TestOwnedBySelf(t *testing.T) {
	t.Parallel()
	fi, err := os.Lstat(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if !ownedBySelf(fi) || ownedBySelf(noOwner{fi}) {
		t.Fatal("ownedBySelf() is wrong")
	}
}
