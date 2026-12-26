package directsession

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/devcontainer"
)

// shortDir is a folder whose name leaves room for a socket's.
func shortDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "tp")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

// echoAgent is a user's SSH agent: it sends back what it gets.
func echoAgent(t *testing.T) string {
	t.Helper()
	path := filepath.Join(shortDir(t), "own")
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { _, _ = io.Copy(c, c); _ = c.Close() }()
		}
	}()
	return path
}

var containerGroup = "0::/docker/" + containerID

// agentSetup is a Server whose AgentSocket is open, and options of a
// session with a forwarded agent that asks it: the container's inspect
// answers for it, and its ids are 1000 and 1001.
func agentSetup(t *testing.T, open func(ctx context.Context, uid int, r AgentRequest) (*AgentSocket, error)) (WrapOptions, func() (string, string), *dockerCalls, *Server) {
	t.Helper()
	o, output, calls := containerSetup(t, goodRecord(), map[string]string{"SSH_CONNECTION": "127.0.0.1 1 127.0.0.1 22", "SSH_AUTH_SOCK": echoAgent(t)})
	inspect := o.Inspect
	o.Inspect = func(ctx context.Context, docker string, args ...string) ([]byte, error) {
		b, err := inspect(ctx, docker, args...)
		if slices.Contains(args, "exec") {
			b = []byte("1000 1001\n")
		}
		return b, err
	}
	o.Socket = filepath.Join(shortDir(t), "s")
	o.procCgroup = func(pid int) ([]byte, error) {
		if pid != 42 {
			return nil, os.ErrNotExist
		}
		return []byte(containerGroup + "\n"), nil
	}
	o.agentPeer = func(_ *net.UnixConn, groups []string) bool { return slices.Equal(groups, []string{containerGroup}) }
	srv, err := NewServer(ServerOptions{Path: o.Socket, Taps: &tapper{}, ServerID: func() string { return "vm" },
		Accounts:    func() []Account { return []Account{{Login: "ada", UID: os.Getuid()}} },
		AgentSocket: open, Clock: clock.NewFake(time.Now())})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Listen(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); srv.Serve(ctx) }()
	t.Cleanup(func() { cancel(); <-done })
	return o, output, calls, srv
}

// needsLinux skips a test that relays over a listener that was passed to it:
// macOS now and then ends a connection to such a one while both of its ends
// are open. Servers run Linux.
func needsLinux(t *testing.T) {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("connections to a passed listener only last on Linux")
	}
}

// socketAt has the agent make a socket at path.
func socketAt(path string) (*AgentSocket, error) {
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, err
	}
	ln.SetUnlinkOnClose(false)
	defer func() { _ = ln.Close() }()
	f, err := ln.File()
	return &AgentSocket{Listener: f, Remove: func(context.Context) { _ = os.Remove(path) },
		AgentAccepted: AgentAccepted{Path: path, PID: 42, Cgroups: []string{containerGroup}}}, err
}

// removed waits until the socket at path was removed.
func removed(t *testing.T, path string) {
	t.Helper()
	for by := time.Now().Add(20 * time.Second); ; runtime.Gosched() {
		if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
			return
		}
		if time.Now().After(by) {
			t.Fatal("the socket wasn't removed")
		}
	}
}

// planned is a session of the options in the container.
func planned(t *testing.T, o WrapOptions, kind devcontainer.Kind) (*wrapper, *devcontainer.Plan) {
	t.Helper()
	w := &wrapper{o: o}
	p := w.enter(t.Context(), devcontainer.Request{Kind: kind, Env: o.Environ})
	if p == nil {
		t.Fatal("the session stayed on the server")
	}
	return w, p
}

// ask sends msg to the socket at path and reads the answer.
func ask(path, msg string) (string, error) {
	c, err := net.Dial("unix", path)
	if err != nil {
		return "", err
	}
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(20 * time.Second))
	_, _ = io.WriteString(c, msg)
	_ = c.(*net.UnixConn).CloseWrite()
	b, err := io.ReadAll(c)
	return string(b), err
}

// TestAgentReachesTheContainer: what connects to the socket in the
// container reaches the user's agent while the session lasts, and what
// doesn't come from the container doesn't.
func TestAgentReachesTheContainer(t *testing.T) {
	t.Parallel()
	needsLinux(t)
	path := filepath.Join(shortDir(t), "in")
	var asked atomic.Value
	o, output, calls, _ := agentSetup(t, func(_ context.Context, uid int, r AgentRequest) (*AgentSocket, error) {
		asked.Store(r)
		if uid != os.Getuid() {
			return nil, errors.New("another's")
		}
		return socketAt(path)
	})
	var outside atomic.Bool
	inside := o.agentPeer
	o.agentPeer = func(c *net.UnixConn, groups []string) bool { return !outside.Load() && inside(c, groups) }
	w, p := planned(t, o, devcontainer.KindCommand)
	if r := asked.Load(); r != (AgentRequest{Container: containerID, UID: 1000, GID: 1001}) {
		t.Errorf("asked for %+v", r)
	}
	if !strings.HasSuffix(string(p.EnvFile), "\nSSH_AUTH_SOCK="+path+"\n") {
		t.Errorf("env file %q", p.EnvFile)
	}
	for range 3 {
		if got, err := ask(path, "keys?"); got != "keys?" || err != nil {
			t.Errorf("the agent answered %q, %v", got, err)
		}
	}
	outside.Store(true)
	if got, _ := ask(path, "keys?"); got != "" {
		t.Errorf("the agent answered %q outside the container", got)
	}
	outside.Store(false)
	// One that is open ends with the session, and none can be opened.
	c, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	_ = c.SetDeadline(time.Now().Add(20 * time.Second))
	one := make([]byte, 1)
	_, _ = c.Write(one)
	if _, err := io.ReadFull(c, one); err != nil {
		t.Fatal(err)
	}
	w.agent.close()
	if _, err := c.Read(one); err != io.EOF {
		t.Errorf("an open connection after the session: %v", err)
	}
	// The test's own server may hold the listener for a moment more.
	if got, _ := ask(path, "keys?"); got != "" {
		t.Errorf("the socket still answers %q", got)
	}
	removed(t, path)
	// The session's end asks docker for nothing.
	if seen := calls.seen(); len(seen) != 2 {
		t.Errorf("docker ran %q", seen)
	}
	if w.agent.keep(c) {
		t.Error("a connection was taken after the end")
	}
	if _, errOut := output(); errOut != "" {
		t.Errorf("stderr = %q", errOut)
	}
}

// TestAgentConnectionsAreBounded: a session relays maxAgentConns at once.
func TestAgentConnectionsAreBounded(t *testing.T) {
	t.Parallel()
	needsLinux(t)
	path := filepath.Join(shortDir(t), "in")
	o, _, _, _ := agentSetup(t, func(context.Context, int, AgentRequest) (*AgentSocket, error) { return socketAt(path) })
	w, _ := planned(t, o, devcontainer.KindShell)
	defer w.agent.close()
	one := make([]byte, 1)
	for i := range maxAgentConns + 1 {
		c, err := net.Dial("unix", path)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = c.Close() }()
		_ = c.SetDeadline(time.Now().Add(20 * time.Second))
		_, _ = c.Write(one)
		if _, err := io.ReadFull(c, one); (err == nil) != (i < maxAgentConns) {
			t.Errorf("connection %d: %v", i, err)
		}
	}
}

// TestAgentStaysOut: a session whose agent doesn't reach the container
// starts without it, and says why.
func TestAgentStaysOut(t *testing.T) {
	t.Parallel()
	made := func(path string) func(context.Context, int, AgentRequest) (*AgentSocket, error) {
		return func(context.Context, int, AgentRequest) (*AgentSocket, error) { return socketAt(path) }
	}
	// ownAgent has the devcontainer name an agent of its own.
	ownAgent := func(o *WrapOptions) {
		rec := goodRecord()
		rec.UID, rec.Env = os.Getuid(), []string{"SSH_AUTH_SOCK=/their/own"}
		b, _ := devcontainer.Marshal(*rec)
		file := devcontainer.File(o.DevcontainerDir, rec.UID)
		_ = os.Remove(file)
		_ = os.WriteFile(file, b, 0o440)
	}
	failed := func(why string) string { return strings.Replace(devcontainer.NoticeAgentFailed, "%s", why, 1) }
	for name, tc := range map[string]struct {
		open   func(context.Context, int, AgentRequest) (*AgentSocket, error)
		change func(*WrapOptions)
		kind   devcontainer.Kind
		// notice is what a session says, "" for nothing.
		notice string
	}{
		"refused, a command": {open: func(context.Context, int, AgentRequest) (*AgentSocket, error) {
			return nil, errors.New("it stopped")
		}, kind: devcontainer.KindCommand, notice: failed("it stopped")},
		"not a socket": {open: func(context.Context, int, AgentRequest) (*AgentSocket, error) {
			f, err := os.Open(os.DevNull)
			return &AgentSocket{Listener: f, Remove: func(context.Context) {}}, err
		}, notice: "its socket can't be used"},
		"no devcontainers": {notice: failed("this server has no devcontainers")},
		"no agent":         {change: func(o *WrapOptions) { o.Socket += "-none" }, notice: failed(errNoSocket.Error())},
		"no ids": {change: func(o *WrapOptions) {
			inspect := o.Inspect
			o.Inspect = func(ctx context.Context, docker string, args ...string) ([]byte, error) {
				if slices.Contains(args, "exec") {
					return nil, errors.New("exit status 127")
				}
				return inspect(ctx, docker, args...)
			}
		}, notice: "didn't say which uid"},
		"unseen processes": {open: made(filepath.Join(shortDir(t), "a")), change: func(o *WrapOptions) {
			o.procCgroup = func(int) ([]byte, error) { return nil, os.ErrPermission }
		}, notice: "can't see which processes"},
		"remoteEnv, a command": {kind: devcontainer.KindCommand, change: ownAgent},
		"remoteEnv":            {change: ownAgent, notice: devcontainer.NoticeAgentEnv},
		"mosh":                 {change: func(o *WrapOptions) { o.Mosh = true }},
		"sftp":                 {kind: devcontainer.KindSFTP},
	} {
		o, output, _, _ := agentSetup(t, tc.open)
		if tc.change != nil {
			tc.change(&o)
		}
		w, p := planned(t, o, tc.kind)
		if w.agent != nil || (p.SetsAgent() && !strings.HasPrefix(name, "remoteEnv")) {
			t.Errorf("%s: the agent reaches the container: %q", name, p.EnvFile)
		}
		w.agent.close()
		if _, errOut := output(); (tc.notice == "") != (errOut == "") || !strings.Contains(errOut, tc.notice) {
			t.Errorf("%s: stderr %q", name, errOut)
		}
	}
}

// TestAgentSocketsAreBounded: an account may have so many sockets made at
// once, and another user none.
func TestAgentSocketsAreBounded(t *testing.T) {
	t.Parallel()
	var opened atomic.Int32
	o, _, _, srv := agentSetup(t, func(context.Context, int, AgentRequest) (*AgentSocket, error) {
		opened.Add(1)
		return nil, errors.New("asked")
	})
	w := &wrapper{o: o}
	r := AgentRequest{Container: containerID, UID: 1, GID: 1}
	for i := range socketBurst + 1 {
		_, _, _, err := w.askSocket(t.Context(), r)
		if (i < socketBurst) != (err != nil && err.Error() == "asked") {
			t.Errorf("socket %d: %v", i, err)
		}
	}
	if n := opened.Load(); n != socketBurst {
		t.Errorf("%d were made", n)
	}
	srv.o.Clock.(*clock.Fake).Advance(time.Minute)
	// Ids no process has, and what isn't a request.
	r.UID = -1
	if _, _, _, err := w.askSocket(t.Context(), r); err == nil || !strings.Contains(err.Error(), "can't be read") {
		t.Errorf("no uid: %v", err)
	}
	c, err := net.Dial("unix", o.Socket)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(20 * time.Second))
	_ = WriteFrame(c, FrameAgent, []byte("{"))
	typ, b, err := ReadFrame(c)
	var m Message
	if _ = json.Unmarshal(b, &m); err != nil || typ != FrameRefuse || !strings.Contains(m.Message, "can't be read") {
		t.Errorf("answered %c %q, %v", typ, b, err)
	}
}

// TestShellRunsWithTheAgent: the login shell gives docker the socket, and
// ends it with the session.
func TestShellRunsWithTheAgent(t *testing.T) {
	t.Parallel()
	path := filepath.Join(shortDir(t), "in")
	o, output, calls, _ := agentSetup(t, func(context.Context, int, AgentRequest) (*AgentSocket, error) { return socketAt(path) })
	if _, code := shellRun(t, o, "tidepool-shell", "-c", "git push"); code != 7 {
		t.Errorf("code = %d", code)
	}
	if out, _ := output(); !strings.Contains(out, "SSH_AUTH_SOCK="+path) {
		t.Errorf("docker printed %q", out)
	}
	// The test's own server may hold the listener for a moment more.
	if got, _ := ask(path, "keys?"); got != "" {
		t.Errorf("the socket still answers %q", got)
	}
	removed(t, path)
	if seen := calls.seen(); len(seen) != 2 {
		t.Errorf("docker ran %q", seen)
	}
}

// TestAgentAnswersOddly: what isn't an answer with one socket is none.
func TestAgentAnswersOddly(t *testing.T) {
	t.Parallel()
	tcp, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tcp.Close() }()
	tcpFile, err := tcp.File()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tcpFile.Close() }()
	made, err := socketAt(filepath.Join(shortDir(t), "a"))
	if err != nil {
		t.Fatal(err)
	}
	unixFile := made.Listener
	defer func() { _ = unixFile.Close() }()
	frame := func(typ byte, payload string) []byte {
		var b strings.Builder
		_ = WriteFrame(&b, typ, []byte(payload))
		return []byte(b.String())
	}
	for name, tc := range map[string]struct {
		answer []byte
		files  []*os.File
		ok     bool
	}{
		"nothing":            {},
		"another frame":      {answer: frame(FrameAck, "{}")},
		"a refusal unsaid":   {answer: frame(FrameRefuse, "{}")},
		"no socket":          {answer: frame(FrameAccept, `{"path":"/x"}`)},
		"not JSON":           {answer: frame(FrameAccept, "{"), files: []*os.File{unixFile}},
		"another's listener": {answer: frame(FrameAccept, "{}"), files: []*os.File{tcpFile}},
		"two":                {answer: frame(FrameAccept, `{"path":"/x"}`), files: []*os.File{unixFile, tcpFile}, ok: true},
	} {
		path := filepath.Join(shortDir(t), "s")
		ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
		if err != nil {
			t.Fatal(err)
		}
		done := make(chan struct{})
		go func() {
			defer close(done)
			c, err := ln.AcceptUnix()
			if err != nil {
				return
			}
			defer func() { _ = c.Close() }()
			_, _, _ = ReadFrame(c)
			var fds []int
			for _, f := range tc.files {
				fds = append(fds, int(f.Fd()))
			}
			if tc.answer != nil {
				_, _, _ = c.WriteMsgUnix(tc.answer, syscall.UnixRights(fds...), nil)
			}
		}()
		w := &wrapper{o: WrapOptions{Socket: path}}
		acc, got, held, err := w.askSocket(t.Context(), AgentRequest{})
		if (err == nil) != tc.ok || (tc.ok && acc.Path != "/x") {
			t.Errorf("%s: %+v, %v", name, acc, err)
		}
		if got != nil {
			_ = got.Close()
			_ = held.Close()
		}
		_ = ln.Close()
		<-done
	}
}

// TestAgentThatWentAway: a connection from the container ends when the
// user's own agent isn't there any more.
func TestAgentThatWentAway(t *testing.T) {
	t.Parallel()
	path := filepath.Join(shortDir(t), "in")
	o, _, _, _ := agentSetup(t, func(context.Context, int, AgentRequest) (*AgentSocket, error) { return socketAt(path) })
	getenv := o.Getenv
	o.Getenv = func(name string) string {
		if name == "SSH_AUTH_SOCK" {
			return path + "-gone"
		}
		return getenv(name)
	}
	w, _ := planned(t, o, devcontainer.KindShell)
	defer w.agent.close()
	if got, _ := ask(path, "keys?"); got != "" {
		t.Errorf("answered %q", got)
	}
}

// TestAgentOfAnOlderVersion: one that knows no sockets answers what isn't a
// Hello so, and the user is told.
func TestAgentOfAnOlderVersion(t *testing.T) {
	t.Parallel()
	path := filepath.Join(shortDir(t), "s")
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		if c, err := ln.Accept(); err == nil {
			_, _, _ = ReadFrame(c)
			_ = WriteJSON(c, FrameRefuse, Message{Message: msgBadStart})
			_ = c.Close()
		}
	}()
	w := &wrapper{o: WrapOptions{Socket: path}}
	if _, _, _, err := w.askSocket(t.Context(), AgentRequest{}); !errors.Is(err, errOldAgent) {
		t.Errorf("an older agent = %v", err)
	}
}

// TestAgentSocketIsRemoved: a socket whose session went while it was made,
// or was killed since, is removed, and one of an agent that stops stays,
// since its session goes on.
func TestAgentSocketIsRemoved(t *testing.T) {
	t.Parallel()
	path := filepath.Join(shortDir(t), "in")
	asked, gone, took := make(chan struct{}, 1), make(chan struct{}, 1), make(chan struct{}, 1)
	o, _, _, _ := agentSetup(t, func(context.Context, int, AgentRequest) (*AgentSocket, error) {
		asked <- struct{}{}
		<-gone
		made, err := socketAt(path)
		if err == nil {
			made.Remove = func(context.Context) { _ = os.Remove(path); took <- struct{}{} }
		}
		return made, err
	})
	request := func() *net.UnixConn {
		t.Helper()
		c, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: o.Socket, Net: "unix"})
		if err != nil {
			t.Fatal(err)
		}
		_ = c.SetDeadline(time.Now().Add(20 * time.Second))
		if err := WriteJSON(c, FrameAgent, AgentRequest{Container: containerID}); err != nil {
			t.Fatal(err)
		}
		<-asked
		return c
	}
	removed := func() {
		t.Helper()
		select {
		case <-took:
		case <-time.After(20 * time.Second):
			t.Fatal("the socket wasn't removed")
		}
	}
	c := request()
	_ = c.Close()
	gone <- struct{}{}
	removed()

	c = request()
	gone <- struct{}{}
	if typ, _, err := ReadFrame(c); err != nil || typ != FrameAccept {
		t.Fatalf("answered %c, %v", typ, err)
	}
	if _, err := os.Lstat(path); err != nil {
		t.Errorf("the session's socket: %v", err)
	}
	_ = c.Close()
	removed()
}

// TestStoppedAgentLeavesTheSocket: the session goes on when Tidepool's
// agent restarts, and its SSH agent with it.
func TestStoppedAgentLeavesTheSocket(t *testing.T) {
	t.Parallel()
	server, client := unixPair(t)
	ctx, stop := context.WithCancel(t.Context())
	var took atomic.Bool
	made, err := socketAt(filepath.Join(shortDir(t), "in"))
	if err != nil {
		t.Fatal(err)
	}
	made.Remove = func(context.Context) { took.Store(true) }
	s, err := NewServer(ServerOptions{Taps: &tapper{}, ServerID: func() string { return "vm" }, Accounts: func() []Account { return nil },
		AgentSocket: func(context.Context, int, AgentRequest) (*AgentSocket, error) { return made, nil }})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { defer close(done); s.agentSocket(ctx, server, Account{UID: 1}, 2) }()
	_, _ = client.Write([]byte("{}"))
	if typ, _, err := ReadFrame(client); err != nil || typ != FrameAccept {
		t.Fatalf("answered %c, %v", typ, err)
	}
	stop()
	_ = server.Close()
	<-done
	if took.Load() {
		t.Error("the socket was removed")
	}
}

// unixPair is the two ends of a connection.
func unixPair(t *testing.T) (a, b *net.UnixConn) {
	t.Helper()
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: filepath.Join(shortDir(t), "s"), Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	if b, err = net.DialUnix("unix", nil, ln.Addr().(*net.UnixAddr)); err != nil {
		t.Fatal(err)
	}
	if a, err = ln.AcceptUnix(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = a.Close(); _ = b.Close() })
	return a, b
}
