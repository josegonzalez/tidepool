package directsession

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/josegonzalez/tidepool/internal/devcontainer"
)

// The user's SSH agent in the devcontainer (§7.20.3). A session with a
// forwarded agent asks Tidepool's agent for a socket in the container,
// which only the remote user and root there may use. The session's login
// shell or recorder holds the socket's listener itself, so it ends with
// the session however that ends, and relays each connection to the
// session's own SSH_AUTH_SOCK, as the account. It keeps its connection to
// Tidepool's agent, which removes the socket once that is closed: the
// session's end waits for nothing, and one that was killed leaves nothing.

const (
	// agentSocketTime bounds making the socket, which the session waits
	// for.
	agentSocketTime = 5 * time.Second
	// maxAgentConns is the most connections to the user's agent a session
	// relays at once.
	maxAgentConns = 16
)

// AgentSocket is a socket made for an SSH agent: what the session is told
// of it, its listener, and what removes it.
type AgentSocket struct {
	AgentAccepted
	Listener *os.File
	Remove   func(ctx context.Context)
}

// agentSocket answers acct's request, of n bytes, for a socket for an SSH
// agent, and removes it once the session closed c. An agent that stops leaves
// it, since the session goes on.
func (s *Server) agentSocket(ctx context.Context, c *net.UnixConn, acct Account, n int) {
	if !s.take(s.sockets, acct.UID, socketBurst, socketEvery) {
		s.log.Warn("agent: refused a socket for an SSH agent: too many asked for at once", slog.String("login", acct.Login))
		s.refuse(c, "too many sessions with a forwarded agent started at once")
		return
	}
	var r AgentRequest
	b, err := readPayload(c, n)
	if err != nil || json.Unmarshal(b, &r) != nil || !devcontainer.ValidIDs(r.UID, r.GID) {
		s.refuse(c, "the request for a socket can't be read")
		return
	}
	if s.o.AgentSocket == nil {
		s.refuse(c, "this server has no devcontainers")
		return
	}
	mctx, cancel := context.WithTimeout(ctx, agentSocketTime)
	made, err := s.o.AgentSocket(mctx, acct.UID, r)
	cancel()
	if err != nil {
		s.log.Warn("agent: a forwarded SSH agent doesn't reach the devcontainer", slog.String("login", acct.Login),
			slog.String("error", err.Error()))
		s.refuse(c, err.Error())
		return
	}
	b, _ = json.Marshal(made.AgentAccepted)
	frame := binary.BigEndian.AppendUint32([]byte{FrameAccept}, uint32(len(b))) //nolint:gosec // G115: a short path and some groups
	_ = c.SetWriteDeadline(s.writeDeadline())
	_, _, err = c.WriteMsgUnix(append(frame, b...), syscall.UnixRights(int(made.Listener.Fd())), nil)
	_ = made.Listener.Close()
	if err == nil {
		// Nothing more comes of it but its end.
		_ = c.SetReadDeadline(time.Time{})
		_, _ = c.Read(make([]byte, 1))
	}
	if ctx.Err() == nil {
		made.Remove(ctx)
	}
}

// forwardAgent has the session r of the plan reach the user's forwarded
// SSH agent in the container, when it has one, with a notice of why it
// doesn't. A file transfer has no use for it, and mosh-server's session
// outlives the login whose agent it was.
func (w *wrapper) forwardAgent(ctx context.Context, r devcontainer.Request, p *devcontainer.Plan) {
	own := w.getenv("SSH_AUTH_SOCK")
	if own == "" || w.o.Mosh || r.Kind == devcontainer.KindSFTP {
		return
	}
	if p.SetsAgent() {
		// The devcontainer is set up so: a shell is told, not each
		// command's stderr.
		if r.Kind == devcontainer.KindShell {
			w.notice(devcontainer.NoticeAgentEnv)
		}
		return
	}
	relay, err := w.agentIn(ctx, own, p)
	if err != nil {
		w.notice(strings.Replace(devcontainer.NoticeAgentFailed, "%s", err.Error(), 1))
		return
	}
	p.UseAgent(relay.path)
	w.agent = relay
}

// agentIn has a socket made in the plan's container, and relays what
// connects to it to own.
func (w *wrapper) agentIn(ctx context.Context, own string, p *devcontainer.Plan) (*agentRelay, error) {
	ctx, cancel := context.WithTimeout(ctx, agentSocketTime)
	defer cancel()
	uid, gid, err := p.RemoteIDs(ctx, w.o.Inspect)
	if err != nil {
		return nil, err
	}
	acc, ln, held, err := w.askSocket(ctx, AgentRequest{Container: p.Container, UID: uid, GID: gid})
	if err != nil {
		return nil, err
	}
	a := &agentRelay{ln: ln, held: held, path: acc.Path, own: own, groups: acc.Cgroups, inside: w.o.agentPeer,
		conns: map[net.Conn]bool{}}
	if a.inside == nil {
		a.inside = peerInCgroups
	}
	read := w.o.procCgroup
	if read == nil {
		read = readCgroup
	}
	// What can't be read of the container can't be read of what connects
	// either, which would be refused each time.
	if b, err := read(acc.PID); err != nil || !devcontainer.InCgroups(b, acc.Cgroups) {
		a.close()
		return nil, errors.New("this account can't see which processes are the devcontainer's")
	}
	go a.serve()
	return a, nil
}

// readCgroup reads the control groups of the process pid.
func readCgroup(pid int) ([]byte, error) {
	f, err := os.Open("/proc/" + strconv.Itoa(pid) + "/cgroup")
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return io.ReadAll(io.LimitReader(f, 64<<10))
}

var (
	// errNoSocket means the agent gave no socket.
	errNoSocket = errors.New("the Tidepool agent on the server didn't answer")
	// errOldAgent means the agent that runs doesn't know of sockets, as
	// right before it restarts as the version this binary is of.
	errOldAgent = errors.New("the Tidepool agent running on the server is of an older version that can't do that; try again once it was upgraded")
)

// askSocket asks the agent for a socket in the container. It is there until
// the connection it returns with it is closed.
func (w *wrapper) askSocket(ctx context.Context, r AgentRequest) (_ AgentAccepted, _ *net.UnixListener, held net.Conn, err error) {
	socket := w.o.Socket
	if socket == "" {
		socket = SocketPath
	}
	conn, err := (&net.Dialer{}).DialContext(ctx, "unix", socket)
	if err != nil {
		return AgentAccepted{}, nil, nil, errNoSocket
	}
	c := conn.(*net.UnixConn)
	defer func() {
		if err != nil {
			_ = c.Close()
		}
	}()
	if by, ok := ctx.Deadline(); ok {
		_ = c.SetDeadline(by)
	}
	_ = WriteJSON(c, FrameAgent, r)
	in := &rightsReader{c: c}
	defer in.close()
	typ, b, err := ReadFrame(in)
	if err != nil {
		return AgentAccepted{}, nil, nil, errNoSocket
	}
	if typ != FrameAccept {
		var m Message
		if typ != FrameRefuse || json.Unmarshal(b, &m) != nil || m.Message == "" {
			return AgentAccepted{}, nil, nil, errNoSocket
		}
		if m.Message == msgBadStart {
			return AgentAccepted{}, nil, nil, errOldAgent
		}
		return AgentAccepted{}, nil, nil, errors.New(m.Message)
	}
	var acc AgentAccepted
	if err := json.Unmarshal(b, &acc); err != nil {
		return AgentAccepted{}, nil, nil, errNoSocket
	}
	if in.file == nil {
		return AgentAccepted{}, nil, nil, errNoSocket
	}
	ln, err := net.FileListener(in.file)
	if err != nil {
		return AgentAccepted{}, nil, nil, fmt.Errorf("its socket can't be used: %w", err)
	}
	ul, ok := ln.(*net.UnixListener)
	if !ok {
		_ = ln.Close()
		return AgentAccepted{}, nil, nil, errNoSocket
	}
	return acc, ul, c, nil
}

// rightsReader reads a connection and keeps the first descriptor that
// comes with what it reads.
type rightsReader struct {
	c    *net.UnixConn
	file *os.File
}

func (r *rightsReader) Read(p []byte) (int, error) {
	oob := make([]byte, syscall.CmsgSpace(4*4))
	n, oobn, _, _, err := r.c.ReadMsgUnix(p, oob)
	if err == nil && n == 0 && len(p) > 0 {
		err = io.EOF
	}
	if msgs, perr := syscall.ParseSocketControlMessage(oob[:oobn]); perr == nil {
		for i := range msgs {
			fds, _ := syscall.ParseUnixRights(&msgs[i])
			for _, fd := range fds {
				f := os.NewFile(uintptr(fd), "agent socket") //nolint:gosec // G115: a descriptor
				if r.file != nil {
					_ = f.Close()
					continue
				}
				r.file = f
			}
		}
	}
	return n, err
}

func (r *rightsReader) close() {
	if r.file != nil {
		_ = r.file.Close()
	}
}

// agentRelay relays what connects to a session's agent socket in the
// container to the session's agent. A nil one does nothing.
type agentRelay struct {
	ln *net.UnixListener
	// held is the connection to Tidepool's agent that keeps the socket.
	held net.Conn
	// path is the socket in the container, and own the agent's on the
	// server.
	path, own string
	// groups are the container's control groups, and inside reports
	// whether a connection comes from within them: the folder the socket is
	// in may be shared with the server or another container, where another
	// account can have the remote user's uid.
	groups []string
	inside func(*net.UnixConn, []string) bool

	mu     sync.Mutex
	closed bool
	conns  map[net.Conn]bool
	wg     sync.WaitGroup
}

// serve relays until the listener is closed.
func (a *agentRelay) serve() {
	slots := make(chan struct{}, maxAgentConns)
	for {
		c, err := a.ln.AcceptUnix()
		if err != nil {
			return
		}
		select {
		case slots <- struct{}{}:
		default:
			_ = c.Close()
			continue
		}
		if !a.keep(c) {
			return
		}
		go func() {
			defer func() { <-slots }()
			defer a.drop(c)
			if a.inside(c, a.groups) {
				a.relay(c)
			}
		}()
	}
}

// keep has close close c, and reports false when it was called before,
// with c closed.
func (a *agentRelay) keep(c net.Conn) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.closed {
		_ = c.Close()
		return false
	}
	a.conns[c] = true
	a.wg.Add(1)
	return true
}

func (a *agentRelay) drop(c net.Conn) {
	_ = c.Close()
	a.mu.Lock()
	delete(a.conns, c)
	a.mu.Unlock()
	a.wg.Done()
}

// relay copies between c and the session's agent until one of them ends.
func (a *agentRelay) relay(c *net.UnixConn) {
	conn, err := net.DialTimeout("unix", a.own, agentSocketTime)
	if err != nil || !a.keep(conn) {
		return
	}
	defer a.drop(conn)
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = io.Copy(conn, c)
		if u, ok := conn.(*net.UnixConn); ok {
			_ = u.CloseWrite()
		}
	}()
	_, _ = io.Copy(c, conn)
	_ = c.Close()
	<-done
}

// close ends the relay and what it relays, and lets Tidepool's agent remove
// the socket.
func (a *agentRelay) close() {
	if a == nil {
		return
	}
	a.mu.Lock()
	a.closed = true
	_ = a.ln.Close()
	_ = a.held.Close()
	for c := range a.conns {
		_ = c.Close()
	}
	a.mu.Unlock()
	a.wg.Wait()
}
