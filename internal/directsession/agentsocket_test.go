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
func agentSetup(t *testing.T, open func(ctx context.Context, uid int, r AgentRequest) (AgentAccepted, *os.File, error)) (WrapOptions, func() (string, string), *dockerCalls, *Server) {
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
func socketAt(path string) (AgentAccepted, *os.File, error) {
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return AgentAccepted{}, nil, err
	}
	ln.SetUnlinkOnClose(false)
	defer func() { _ = ln.Close() }()
	f, err := ln.File()
	return AgentAccepted{Path: path, PID: 42, Cgroups: []string{containerGroup}}, f, err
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
	o, output, calls, _ := agentSetup(t, func(_ context.Context, uid int, r AgentRequest) (AgentAccepted, *os.File, error) {
		asked.Store(r)
		if uid != os.Getuid() {
			return AgentAccepted{}, nil, errors.New("another's")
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
	w.endAgent(t.Context())
	if _, err := c.Read(one); err != io.EOF {
		t.Errorf("an open connection after the session: %v", err)
	}
	// The test's own server may hold the listener for a moment more.
	if got, _ := ask(path, "keys?"); got != "" {
		t.Errorf("the socket still answers %q", got)
	}
	if seen := calls.seen(); !strings.HasSuffix(seen[len(seen)-1], " sh "+path) {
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
	o, _, _, _ := agentSetup(t, func(context.Context, int, AgentRequest) (AgentAccepted, *os.File, error) { return socketAt(path) })
	w, _ := planned(t, o, devcontainer.KindShell)
	defer w.endAgent(t.Context())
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
	made := func(path string) func(context.Context, int, AgentRequest) (AgentAccepted, *os.File, error) {
		return func(context.Context, int, AgentRequest) (AgentAccepted, *os.File, error) { return socketAt(path) }
	}
	failed := func(why string) string { return strings.Replace(devcontainer.NoticeAgentFailed, "%s", why, 1) }
	for name, tc := range map[string]struct {
		open   func(context.Context, int, AgentRequest) (AgentAccepted, *os.File, error)
		change func(*WrapOptions)
		kind   devcontainer.Kind
		// notice is what a session says, "" for nothing.
		notice string
	}{
		"off": {open: func(context.Context, int, AgentRequest) (AgentAccepted, *os.File, error) {
			return AgentAccepted{Off: true}, nil, nil
		}, notice: devcontainer.NoticeAgent},
		"off, a command": {open: func(context.Context, int, AgentRequest) (AgentAccepted, *os.File, error) {
			return AgentAccepted{Off: true}, nil, nil
		}, kind: devcontainer.KindCommand},
		"refused, a command": {open: func(context.Context, int, AgentRequest) (AgentAccepted, *os.File, error) {
			return AgentAccepted{}, nil, errors.New("it stopped")
		}, kind: devcontainer.KindCommand, notice: failed("it stopped")},
		"no socket": {open: func(context.Context, int, AgentRequest) (AgentAccepted, *os.File, error) {
			return AgentAccepted{Path: "/x"}, nil, nil
		}, notice: failed(errNoSocket.Error())},
		"not a socket": {open: func(context.Context, int, AgentRequest) (AgentAccepted, *os.File, error) {
			f, err := os.Open(os.DevNull)
			return AgentAccepted{Path: "/x"}, f, err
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
		"remoteEnv": {change: func(o *WrapOptions) {
			rec := goodRecord()
			rec.UID, rec.Env = os.Getuid(), []string{"SSH_AUTH_SOCK=/their/own"}
			b, _ := devcontainer.Marshal(*rec)
			file := devcontainer.File(o.DevcontainerDir, rec.UID)
			_ = os.Remove(file)
			_ = os.WriteFile(file, b, 0o440)
		}, notice: devcontainer.NoticeAgentEnv},
		"mosh": {change: func(o *WrapOptions) { o.Mosh = true }},
		"sftp": {kind: devcontainer.KindSFTP},
	} {
		o, output, _, _ := agentSetup(t, tc.open)
		if tc.change != nil {
			tc.change(&o)
		}
		w, p := planned(t, o, tc.kind)
		if w.agent != nil || (p.SetsAgent() && name != "remoteEnv") {
			t.Errorf("%s: the agent reaches the container: %q", name, p.EnvFile)
		}
		w.endAgent(t.Context())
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
	o, _, _, srv := agentSetup(t, func(context.Context, int, AgentRequest) (AgentAccepted, *os.File, error) {
		opened.Add(1)
		return AgentAccepted{Off: true}, nil, nil
	})
	w := &wrapper{o: o}
	r := AgentRequest{Container: containerID, UID: 1, GID: 1}
	for i := range socketBurst + 1 {
		_, _, err := w.askSocket(t.Context(), r)
		if (i < socketBurst) != errors.Is(err, errAgentOff) {
			t.Errorf("socket %d: %v", i, err)
		}
	}
	if n := opened.Load(); n != socketBurst {
		t.Errorf("%d were made", n)
	}
	srv.o.Clock.(*clock.Fake).Advance(time.Minute)
	// Ids no process has, and what isn't a request.
	r.UID = -1
	if _, _, err := w.askSocket(t.Context(), r); err == nil || err.Error() != msgBadStart {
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
	if _ = json.Unmarshal(b, &m); err != nil || typ != FrameRefuse || m.Message != msgBadStart {
		t.Errorf("answered %c %q, %v", typ, b, err)
	}
}

// TestShellRunsWithTheAgent: the login shell gives docker the socket, and
// ends it with the session.
func TestShellRunsWithTheAgent(t *testing.T) {
	t.Parallel()
	path := filepath.Join(shortDir(t), "in")
	o, output, calls, _ := agentSetup(t, func(context.Context, int, AgentRequest) (AgentAccepted, *os.File, error) { return socketAt(path) })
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
	if seen := calls.seen(); len(seen) != 3 || !strings.HasSuffix(seen[2], " sh "+path) {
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
	_, unixFile, err := socketAt(filepath.Join(shortDir(t), "a"))
	if err != nil {
		t.Fatal(err)
	}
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
		acc, got, err := w.askSocket(t.Context(), AgentRequest{})
		if (err == nil) != tc.ok || (tc.ok && acc.Path != "/x") {
			t.Errorf("%s: %+v, %v", name, acc, err)
		}
		if got != nil {
			_ = got.Close()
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
	o, _, _, _ := agentSetup(t, func(context.Context, int, AgentRequest) (AgentAccepted, *os.File, error) { return socketAt(path) })
	getenv := o.Getenv
	o.Getenv = func(name string) string {
		if name == "SSH_AUTH_SOCK" {
			return path + "-gone"
		}
		return getenv(name)
	}
	w, _ := planned(t, o, devcontainer.KindShell)
	defer w.endAgent(t.Context())
	if got, _ := ask(path, "keys?"); got != "" {
		t.Errorf("answered %q", got)
	}
}
