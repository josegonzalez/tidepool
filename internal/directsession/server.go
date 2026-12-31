package directsession

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"maps"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/gateway"
	"github.com/josegonzalez/tidepool/internal/pki"
)

// Limits of the agent's side.
const (
	// helloTimeout is how long a wrapper has to send its Hello.
	helloTimeout = 10 * time.Second
	// longHellos is how many Hellos longer than MaxFrame the agent reads at
	// once for an account; the others wait.
	longHellos = 4
	// MaxSessions is the most sessions the agent serves at once.
	MaxSessions = 256
	// MaxAgentSockets is the most sessions that have a socket for an SSH
	// agent at once. Each keeps a connection to the agent for it, which
	// counts here and not as a session.
	MaxAgentSockets = 256
	// maxLoginSessions is the most sessions an account on a registered host
	// has at once, and maxLoginConns the most connections to the agent, so
	// one keeps no place from the others.
	maxLoginSessions = 64
	maxLoginConns    = 128
	// maxTerm is the most bytes of a terminal type kept.
	maxTerm = 64
	// ackEvery is how much of a session the agent takes between saving
	// it and saying so (Ack), well within a wrapper's MaxBuffer.
	ackEvery = 256 << 10
	// checkpointEvery is how often a session with something unsaved is
	// saved anyway, so a quiet session's recording is sent.
	checkpointEvery = 30 * time.Second
	// helloBurst sessions may start at once for an account, and then one
	// each helloEvery: enough for tools that open many sessions at once,
	// such as VS Code's Remote-SSH or Ansible.
	helloBurst = 64
	helloEvery = 100 * time.Millisecond
	// maxStartWait is how long a session on a registered host waits for its
	// turn past that before it is refused. Several users may share an account
	// there, with tools that run one command after another.
	maxStartWait = 3 * time.Second
	// socketBurst agent sockets may be made at once for an account, and
	// then one each socketEvery.
	socketBurst = 32
	socketEvery = 500 * time.Millisecond
	// An account may resume as many sessions at once as it may have, and then
	// one each resumeEvery.
	resumeEvery = 100 * time.Millisecond
	// endIncomplete ends a session that can't be recorded any more, or whose
	// agent stopped and that can't be resumed: its recording is incomplete
	// (recording.EndRecordingFailed).
	endIncomplete = "recording_failed"
)

// Tapper opens a session's watch: a recording.Spool.
type Tapper interface {
	Open(ctx context.Context, info gateway.TapInfo) gateway.SessionTap
}

// Resumable is the watch of a session the agent can go on recording
// after it restarts.
type Resumable interface {
	// Resumable returns the session's id and the token that resumes it,
	// ok false when it can't be resumed.
	Resumable() (id, token string, ok bool)
	// Checkpoint saves the session's first n frames.
	Checkpoint(n uint64) error
	// Suspend saves the session's first n frames and leaves it open, for
	// the next agent to resume.
	Suspend(n uint64) error
}

// Resumer reopens the sessions an agent that stopped left open: the
// login's session id, with its token. It returns the session's watch and
// how many of its frames it holds.
type Resumer interface {
	// Holds reports whether a session with the id waits to be resumed.
	Holds(id string) bool
	Resume(ctx context.Context, id, token, login string) (gateway.SessionTap, uint64, error)
}

// Leased is the watch of a session that logged in with a lease.
type Leased interface{ Lease() string }

// Ending is a watch that can be told, before it is closed, that the last of
// what reached the session's program or user may not have come to it.
type Ending interface{ EndMissing() }

// endMissing tells t so, if it takes it.
func endMissing(t gateway.SessionTap) {
	if e, ok := t.(Ending); ok {
		e.EndMissing()
	}
}

// MsgLeaseEnded refuses or ends a direct session on a registered host whose
// user may no longer log in as they did.
const MsgLeaseEnded = "your access to this host was changed or taken away, so the session ended"

// Account is a Tidepool account on the server, which direct sessions log
// in to.
type Account struct {
	Login string
	UID   int
}

// ServerOptions configures a Server.
type ServerOptions struct {
	// Path is the socket's path; SocketPath when empty. Its folder is
	// made, owned by the agent, with mode 0755.
	Path string
	// Server is the server's id and name, which sessions are on.
	ServerID, ServerName func() string
	// Accounts returns the server's Tidepool accounts. A wrapper run by
	// any other user is refused.
	Accounts func() []Account
	// Taps opens each session's watch. Required.
	Taps Tapper
	// Lease, when set, is for a registered host's agent (§7.35.4), which
	// has no Accounts: it returns the account that the uid logged in to with
	// the lease, or why it can't have, in words for the user. Ended says
	// that the lease's sessions are to end, and LoginOf names the account of
	// a session that is resumed. Known says that the uid is of an account that
	// may have a session, before the agent reads what it sends.
	Lease   func(ctx context.Context, lease string, uid int) (Account, string)
	Ended   func(lease string) bool
	LoginOf func(ctx context.Context, uid int) string
	Known   func(ctx context.Context, uid int) bool
	// Notice, when set, returns a line written to the user of each
	// session that starts a shell or a command, "" for none, as a
	// temporary home's warning (§7.9.6). It isn't recorded.
	Notice func() string
	// AgentSocket makes a socket for a forwarded SSH agent in the
	// devcontainer of the account with the uid. What its error says reaches
	// the user. None is made when it is nil.
	AgentSocket func(ctx context.Context, uid int, r AgentRequest) (*AgentSocket, error)
	Logger      *slog.Logger
	Clock       clock.Clock
	// peer reads the user at the other end of a connection; peerUID
	// but in tests.
	peer func(*net.UnixConn) (int, error)
}

// Server serves the wrappers.
type Server struct {
	o   ServerOptions
	log *slog.Logger

	// writeBy, when set, is when what is written to a recorder now must
	// have been taken; writeTimeout from now but in tests.
	writeBy func() time.Time

	mu    sync.Mutex
	ln    *net.UnixListener
	conns map[*net.UnixConn]*live
	wg    sync.WaitGroup
	// starts is each account's bucket of sessions it may start.
	starts map[int]*bucket
	// sockets is each account's bucket of agent sockets it may have made.
	sockets map[int]*bucket
	// resumes is each account's bucket of sessions it may resume.
	resumes map[int]*bucket
}

// bucket is a token bucket of sessions an account may start.
type bucket struct {
	tokens float64
	at     time.Time
	// long holds a value for each long Hello being read.
	long chan struct{}
}

// allow takes a session from uid's bucket, waiting for its turn on a
// registered host, and reports whether it got one.
func (s *Server) allow(ctx context.Context, uid int) bool {
	longest := time.Duration(0)
	if s.o.Lease != nil {
		longest = maxStartWait
	}
	wait, ok := s.reserve(s.starts, uid, helloBurst, helloEvery, longest)
	if !ok || wait <= 0 {
		return ok
	}
	t := s.o.Clock.NewTimer(wait)
	defer t.Stop()
	select {
	case <-t.C():
		return true
	case <-ctx.Done():
		return false
	}
}

// take takes one from uid's bucket in buckets, which holds burst and gets
// one more each every, and reports whether there was one.
func (s *Server) take(buckets map[int]*bucket, uid int, burst float64, every time.Duration) bool {
	_, ok := s.reserve(buckets, uid, burst, every, 0)
	return ok
}

// reserve is take for one that may wait for up to longest until there is one,
// and says how long.
func (s *Server) reserve(buckets map[int]*bucket, uid int, burst float64, every, longest time.Duration) (time.Duration, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.o.Clock.Now()
	b := buckets[uid]
	if b == nil {
		b = &bucket{tokens: burst, at: now, long: make(chan struct{}, longHellos)}
		buckets[uid] = b
	}
	b.tokens = min(burst, b.tokens+float64(now.Sub(b.at))/float64(every))
	b.at = now
	wait := time.Duration(max(0, 1-b.tokens) * float64(every))
	if wait > longest {
		return 0, false
	}
	b.tokens--
	return wait, true
}

// NewServer returns a Server.
func NewServer(o ServerOptions) (*Server, error) {
	if o.Taps == nil || o.Accounts == nil || o.ServerID == nil {
		return nil, errors.New("directsession: Taps, Accounts and ServerID are required")
	}
	if o.Lease != nil && (o.Ended == nil || o.LoginOf == nil || o.Known == nil) {
		return nil, errors.New("directsession: Lease needs Ended, LoginOf and Known")
	}
	if o.Path == "" {
		o.Path = SocketPath
	}
	if o.ServerName == nil {
		o.ServerName = o.ServerID
	}
	if o.peer == nil {
		o.peer = peerUID
	}
	if o.Clock == nil {
		o.Clock = clock.New()
	}
	s := &Server{o: o, log: o.Logger, conns: map[*net.UnixConn]*live{}, starts: map[int]*bucket{},
		sockets: map[int]*bucket{}, resumes: map[int]*bucket{}}
	if s.log == nil {
		s.log = slog.Default()
	}
	return s, nil
}

// Listen makes the socket, mode 0666 so every user's wrapper reaches it,
// in a folder of mode 0755 that only the agent may write, replacing a
// socket an earlier agent left.
func (s *Server) Listen() error {
	dir := filepath.Dir(s.o.Path)
	// Every user's wrapper reaches the socket; only the agent writes the
	// folder.
	if err := os.MkdirAll(dir, 0o755); err != nil { //nolint:gosec // G301: see above
		return err
	}
	if err := os.Chmod(dir, 0o755); err != nil { //nolint:gosec // G302: see above
		return err
	}
	if err := os.Remove(s.o.Path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: s.o.Path, Net: "unix"})
	if err != nil {
		return err
	}
	ln.SetUnlinkOnClose(true)
	if err := os.Chmod(s.o.Path, 0o666); err != nil { //nolint:gosec // G302: the agent tells callers apart by SO_PEERCRED
		_ = ln.Close()
		return err
	}
	s.mu.Lock()
	s.ln = ln
	s.mu.Unlock()
	return nil
}

// Serve serves the socket Listen made until ctx ends, and then ends every
// session it serves, as Tidepool closing it.
func (s *Server) Serve(ctx context.Context) {
	s.mu.Lock()
	ln := s.ln
	s.mu.Unlock()
	if ln == nil {
		return
	}
	go func() {
		<-ctx.Done()
		_ = ln.Close()
		s.mu.Lock()
		for c := range s.conns {
			_ = c.Close()
		}
		s.mu.Unlock()
	}()
	for {
		c, err := ln.AcceptUnix()
		if err != nil {
			if ctx.Err() == nil {
				s.log.Error("agent: the direct session socket failed", slog.String("error", err.Error()))
			}
			break
		}
		uid, err := s.o.peer(c)
		if err != nil {
			s.log.Error("agent: reading who started a direct session", slog.String("error", err.Error()))
			s.refuse(c, "the agent can't tell who started this session")
			_ = c.Close()
			continue
		}
		s.mu.Lock()
		// What it is for shows once it sends something (place).
		if len(s.conns) >= MaxSessions+MaxAgentSockets || s.o.Lease != nil && s.connsOf(uid) >= maxLoginConns || ctx.Err() != nil {
			s.mu.Unlock()
			s.refuse(c, msgFull)
			_ = c.Close()
			continue
		}
		s.conns[c] = &live{peer: uid}
		s.wg.Add(1)
		s.mu.Unlock()
		go func() {
			defer s.wg.Done()
			s.serve(ctx, c, uid)
			s.mu.Lock()
			delete(s.conns, c)
			s.mu.Unlock()
			_ = c.Close()
		}()
	}
	s.wg.Wait()
}

// use is what a connection is for.
type use int

const (
	// useUnknown is a connection that hasn't said yet.
	useUnknown use = iota
	useSession
	useAgent
)

// connsOf is how many connections the uid has. mu is held.
func (s *Server) connsOf(uid int) int {
	n := 0
	for _, l := range s.conns {
		if l.peer == uid {
			n++
		}
	}
	return n
}

// loginSessions is how many sessions one account may have.
func (s *Server) loginSessions() int {
	if s.o.Lease != nil {
		return maxLoginSessions
	}
	return MaxSessions
}

// placeSession is place for a session, and says why there is no room, "" when
// there was.
func (s *Server) placeSession(c *net.UnixConn, uid int) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, l := range s.conns {
		if l.peer == uid && l.use == useSession {
			n++
		}
	}
	switch {
	case n >= s.loginSessions():
		return "this account has too many direct sessions open; try again later"
	case !s.placed(c, useSession, MaxSessions):
		return msgFull
	}
	return ""
}

// open reports whether the uid has a session that runs.
func (s *Server) open(uid int) bool {
	for _, l := range s.sessions() {
		if l.runs(uid) {
			return true
		}
	}
	return false
}

// place has c count as what it turned out to be for, and reports whether
// there was room among those.
func (s *Server) place(c *net.UnixConn, u use, limit int) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.placed(c, u, limit)
}

// placed is place. mu is held.
func (s *Server) placed(c *net.UnixConn, u use, limit int) bool {
	n := 0
	for _, l := range s.conns {
		if l.use == u {
			n++
		}
	}
	if n >= limit {
		return false
	}
	if l := s.conns[c]; l != nil {
		l.use = u
	}
	return true
}

// live is a session the Server serves, or another connection to it.
type live struct {
	// use is guarded by the Server's mu.
	use use
	// peer is the uid at the other end.
	peer int

	// mu orders what is written to the wrapper, and is held for as long
	// as a write takes, which the wrapper decides, up to writeTimeout. So
	// nothing takes it that a user's process mustn't hold up.
	mu sync.Mutex

	// state guards what follows, and is never held for a write.
	state sync.Mutex
	// uid is the caller's, from SO_PEERCRED, once its Hello came.
	uid int
	// lease is the one the session logged in with, "" on a server.
	lease   string
	ended   bool
	started bool
	// quiet is set for a file transfer's session, which takes no
	// notices.
	quiet bool
	// dropped is set for a session whose recorder didn't take what was
	// written to it in time, part of a frame perhaps: its connection is
	// closed, and the session ends as the client's.
	dropped bool
}

// start says that the session of uid is served from now on, with the
// lease it has.
func (l *live) start(uid int, lease string) {
	l.state.Lock()
	defer l.state.Unlock()
	l.uid, l.lease, l.started = uid, lease, true
}

// runs reports whether it is a session of the uid that runs.
func (l *live) runs(uid int) bool {
	l.state.Lock()
	defer l.state.Unlock()
	return l.started && !l.ended && l.uid == uid
}

// end takes a running session for ended when which says so, given its uid
// and lease, and reports whether it was one.
func (l *live) end(which func(uid int, lease string) bool) bool {
	l.state.Lock()
	defer l.state.Unlock()
	if !l.started || l.ended || !which(l.uid, l.lease) {
		return false
	}
	l.ended = true
	return true
}

// drop takes the session for one whose recorder doesn't read.
func (l *live) drop() {
	l.state.Lock()
	defer l.state.Unlock()
	l.dropped = true
}

// notified reports whether the session takes notices.
func (l *live) notified() bool {
	l.state.Lock()
	defer l.state.Unlock()
	return l.started && !l.ended && !l.quiet && !l.dropped
}

// why is why the agent closed the session's connection, "" when it
// didn't.
func (l *live) why() string {
	l.state.Lock()
	defer l.state.Unlock()
	switch {
	case l.ended:
		return EndedReason
	case l.dropped:
		return gateway.EndClient
	}
	return ""
}

// EndedReason is why a session End ended went: its owner's access was
// taken away (recording.EndAccessRevoked).
const EndedReason = "access_revoked"

const (
	// writeTimeout is how long a recorder has to take what the agent
	// writes to it, before its session is closed. A recorder waits for an
	// Ack once it has DefaultMaxBuffer unsaved, so the agent owes it a
	// handful of Acks of a few bytes at most, which a socket holds many
	// times over: a write waits only for a recorder that goes on sending
	// and doesn't read, never for one that is slow or stopped, however
	// long.
	writeTimeout = 5 * time.Second
	// endTimeout is how long a recorder has to take End's frame and close
	// its connection. There is room for the frame at once but in the socket
	// of a recorder that doesn't read, and a recorder that reads it closes
	// the connection at once.
	endTimeout = time.Second
)

// writeDeadline is when what is written now must have been taken. It is
// a socket's deadline, so it is in real time, not the server's clock's.
func (s *Server) writeDeadline() time.Time {
	if s.writeBy != nil {
		return s.writeBy()
	}
	return time.Now().Add(writeTimeout)
}

// send writes a frame to the recorder of a session, whose mu is held. One
// the recorder doesn't take in time may leave part of a frame behind, so
// it closes the session's connection. A write that fails otherwise, as
// one to a connection that is closed, is left for the next read to show.
func (s *Server) send(c *net.UnixConn, l *live, typ byte, v any) error {
	_ = c.SetWriteDeadline(s.writeDeadline())
	err := WriteJSON(c, typ, v)
	if errors.Is(err, os.ErrDeadlineExceeded) {
		s.log.Warn("agent: closed a direct session whose recorder doesn't read what the agent sends it")
		l.drop()
		_ = c.Close()
	}
	return err
}

// End ends the running sessions of uid, with msg for the user, as when
// the owner's key was deleted, the owner disabled or a forwarding
// permission taken away (§7.12). The caller is told apart by SO_PEERCRED,
// which the user can't forge. It returns how many it ended. What their
// recorders passed on by then is still recorded, after End returned: until
// a recorder closes its connection, which the agent does after endTimeout.
// So nothing a recorder does holds up End or the recording for longer.
func (s *Server) End(uid int, msg string) int {
	return s.end(func(u int, _ string) bool { return u == uid }, msg)
}

// EndLeases is End for the running sessions of a registered host whose lease
// ended says is over.
func (s *Server) EndLeases(ended func(lease string) bool, msg string) int {
	return s.end(func(_ int, lease string) bool { return lease != "" && ended(lease) }, msg)
}

func (s *Server) end(which func(uid int, lease string) bool, msg string) int {
	n := 0
	var wg sync.WaitGroup
	for c, l := range s.sessions() {
		if !l.end(which) {
			continue
		}
		n++
		wg.Go(func() {
			// Closing the connection also ends a write that is stuck,
			// which holds mu.
			s.o.Clock.AfterFunc(endTimeout, func() { _ = c.Close() })
			l.mu.Lock()
			defer l.mu.Unlock()
			_ = c.SetWriteDeadline(time.Time{})
			_ = WriteJSON(c, FrameEnd, Message{Message: msg})
		})
	}
	wg.Wait()
	return n
}

// sessions are the connections served now.
func (s *Server) sessions() map[*net.UnixConn]*live {
	s.mu.Lock()
	defer s.mu.Unlock()
	return maps.Clone(s.conns)
}

// Notify writes msg to the user of each running session, as a line on
// its terminal or stderr, as a warning before the server's idle or
// lifetime action (§7.22). It isn't recorded, and a file transfer's
// session gets none. It returns how many it wrote to. It writes to all
// of them at once, each write within writeTimeout, so a recorder that
// stops reading holds up neither the server nor the other sessions. Its
// session ends as the client's (client_closed).
func (s *Server) Notify(msg string) int {
	var n atomic.Int64
	var wg sync.WaitGroup
	for c, l := range s.sessions() {
		if !l.notified() {
			continue
		}
		wg.Go(func() {
			l.mu.Lock()
			defer l.mu.Unlock()
			// It may have ended while another write went on.
			if l.notified() && s.send(c, l, FrameNotice, Message{Message: msg}) == nil {
				n.Add(1)
			}
		})
	}
	wg.Wait()
	return int(n.Load())
}

// liveOf is the live session of c.
func (s *Server) liveOf(c *net.UnixConn) *live {
	s.mu.Lock()
	defer s.mu.Unlock()
	if l := s.conns[c]; l != nil {
		return l
	}
	return &live{}
}

// The payloads of SSH's session requests a tap reads (RFC 4254 §6).
type (
	ptyReq struct {
		Term          string
		Columns, Rows uint32
		Width, Height uint32
		Modes         string
	}
	windowChange struct {
		Columns, Rows uint32
		Width, Height uint32
	}
	execReq    struct{ Command string }
	exitStatus struct{ Status uint32 }
	exitSignal struct {
		Signal     string
		CoreDumped bool
		Error      string
		Lang       string
	}
)

// refuse answers a wrapper's Hello with a refusal.
func (s *Server) refuse(c net.Conn, msg string) {
	_ = c.SetWriteDeadline(s.writeDeadline())
	_ = WriteJSON(c, FrameRefuse, Message{Message: msg})
}

// account is the Tidepool account with the uid.
func (s *Server) account(uid int) (Account, bool) {
	for _, a := range s.o.Accounts() {
		if a.UID == uid {
			return a, true
		}
	}
	return Account{}, false
}

// msgFull refuses a session past MaxSessions.
const msgFull = "this server has too many direct sessions open; try again later"

// msgBadStart refuses a connection whose first message isn't a wrapper's.
const msgBadStart = "the session didn't start as Tidepool's wrapper starts it"

// hello reads the n bytes of uid's Hello, after allow. A long one waits
// until few enough others are read, so an account can't have the agent hold
// many. What it returns is cut to what the agent takes. msg is why it's
// refused, "" when it isn't.
func (s *Server) hello(ctx context.Context, c io.Reader, uid, n int) (h Hello, msg string) {
	if n > MaxFrame {
		s.mu.Lock()
		long := s.starts[uid].long
		s.mu.Unlock()
		select {
		case long <- struct{}{}:
			defer func() { <-long }()
		case <-ctx.Done():
			return Hello{}, "too many long commands started at once; try again in a moment"
		}
	}
	b, err := readPayload(c, n)
	if err != nil || json.Unmarshal(b, &h) != nil {
		return Hello{}, msgBadStart
	}
	if commandLen(h.Command) > MaxCommand {
		return Hello{}, msgTooLong
	}
	h.Request, h.Term = cutString(h.Request, 16), cutString(h.Term, maxTerm)
	h.ClientAddr, h.Key = cutString(h.ClientAddr, 64), cutString(h.Key, 128)
	return h, ""
}

// commandLen is how long a Hello's command was before JSON made each byte
// that isn't valid UTF-8 the three of U+FFFD.
func commandLen(s string) int {
	return len(s) - 2*strings.Count(s, "\uFFFD")
}

// serve serves one wrapper.
func (s *Server) serve(ctx context.Context, c *net.UnixConn, uid int) {
	acct, ok := s.account(uid)
	if s.o.Lease != nil {
		// Which login it is for, its lease says.
		acct = Account{UID: uid}
		if !s.o.Known(ctx, uid) && !s.open(uid) {
			s.refuse(c, "this account has no direct login through Tidepool, or the Tidepool agent doesn't know it yet; connect again")
			return
		}
	} else if !ok {
		s.log.Warn("agent: refused a direct session of a user with no Tidepool account", slog.Int("uid", uid))
		s.refuse(c, "this account has no direct access through Tidepool")
		return
	}
	by := time.Now().Add(helloTimeout)
	_ = c.SetReadDeadline(by)
	typ, n, err := readHeader(c, maxHello)
	if err == nil && typ != FrameAgent {
		if msg := s.placeSession(c, uid); msg != "" {
			s.refuse(c, msg)
			return
		}
	}
	if err == nil && typ == FrameResume {
		var b []byte
		if b, err = readPayload(c, n); err == nil {
			_ = c.SetReadDeadline(time.Time{})
			s.resume(ctx, c, acct, b)
			return
		}
	}
	if err == nil && typ == FrameAgent {
		if !s.place(c, useAgent, MaxAgentSockets) {
			s.refuse(c, "this server has too many sessions with a forwarded agent open")
			return
		}
		s.agentSocket(ctx, c, acct, n)
		return
	}
	if err != nil || typ != FrameHello {
		s.refuse(c, msgBadStart)
		return
	}
	// Before the rest is read, as a Hello may be long.
	if !s.allow(ctx, acct.UID) {
		s.log.Warn("agent: refused a direct session: too many started at once", slog.String("login", acct.Login))
		s.refuse(c, "too many direct sessions started at once; try again in a moment")
		return
	}
	// Its turn comes in half the time, so the wrapper, which waits as long,
	// still reads the refusal.
	hctx, cancel := context.WithDeadline(ctx, by.Add(-helloTimeout/2))
	h, msg := s.hello(hctx, c, acct.UID, n)
	cancel()
	if msg != "" {
		s.refuse(c, msg)
		return
	}
	_ = c.SetReadDeadline(time.Time{})
	kind := pki.KindVM
	if s.o.Lease != nil {
		kind = pki.KindHost
		if acct, msg = s.o.Lease(ctx, h.Lease, uid); msg != "" {
			s.log.Warn("agent: refused a direct session", slog.Int("uid", uid), slog.String("reason", msg))
			s.refuse(c, msg)
			return
		}
	} else {
		h.Lease = ""
	}
	info := gateway.TapInfo{User: auth.User{Username: acct.Login, UID: acct.UID},
		Target:   gateway.Target{Agent: pki.Identity{Kind: kind, ID: s.o.ServerID()}, Name: s.o.ServerName(), Login: acct.Login},
		ClientIP: h.ClientAddr, Mosh: h.Mosh, Key: h.Key, Lease: h.Lease}
	t := s.o.Taps.Open(ctx, info)
	if err := start(t, h); err != nil {
		s.refuse(c, refusalMessage(err))
		t.Close(gateway.EndTarget)
		return
	}
	if h.Request == RequestSubsystem {
		l := s.liveOf(c)
		l.state.Lock()
		l.quiet = true
		l.state.Unlock()
	}
	var acc Accepted
	if r, ok := t.(Resumable); ok {
		if id, token, ok := r.Resumable(); ok {
			acc.ID, acc.Token = id, token
		}
	}
	s.session(ctx, c, acct, h.Lease, t, acc, true)
}

// resume goes on recording a session an agent that stopped left open.
func (s *Server) resume(ctx context.Context, c *net.UnixConn, acct Account, b []byte) {
	var r Resume
	if !s.take(s.resumes, acct.UID, float64(s.loginSessions()), resumeEvery) {
		s.refuse(c, "too many direct sessions resumed at once")
		return
	}
	res, ok := s.o.Taps.(Resumer)
	// Looking up the account of one there isn't would start a process.
	if !ok || json.Unmarshal(b, &r) != nil || !res.Holds(r.ID) {
		s.refuse(c, "the session can't be resumed")
		return
	}
	if s.o.Lease != nil {
		acct.Login = s.o.LoginOf(ctx, acct.UID)
	}
	t, n, err := res.Resume(ctx, r.ID, r.Token, acct.Login)
	if err != nil {
		s.log.Warn("agent: a direct session couldn't be resumed", slog.String("login", acct.Login), slog.String("error", err.Error()))
		s.refuse(c, "the session can't be resumed")
		return
	}
	s.log.Info("agent: resumed a direct session", slog.String("session", r.ID))
	lease := ""
	if l, ok := t.(Leased); ok {
		lease = l.Lease()
	}
	s.session(ctx, c, acct, lease, t, Accepted{ID: r.ID, Token: r.Token, Frames: n}, false)
}

// session accepts a session and relays it until it ends. A new one
// (fresh) that isn't a file transfer's gets the Notice line, if any.
func (s *Server) session(ctx context.Context, c *net.UnixConn, acct Account, lease string, t gateway.SessionTap, acc Accepted, fresh bool) {
	l := s.liveOf(c)
	l.mu.Lock()
	l.start(acct.UID, lease)
	if lease != "" && s.o.Ended(lease) {
		// It ended after the session was let in, perhaps before EndLeases
		// could see the session.
		l.end(func(int, string) bool { return true })
		l.mu.Unlock()
		s.refuse(c, MsgLeaseEnded)
		if !fresh {
			// What its recorder held for the agent.
			endMissing(t)
		}
		t.Close(EndedReason)
		return
	}
	err := s.send(c, l, FrameAccept, acc)
	if err == nil && fresh && s.o.Notice != nil {
		if msg := s.o.Notice(); msg != "" && l.notified() {
			err = s.send(c, l, FrameNotice, Message{Message: msg})
		}
	}
	l.mu.Unlock()
	if err != nil {
		t.Close(cmp.Or(l.why(), gateway.EndClient))
		return
	}
	if reason := s.relay(ctx, c, l, t, acc.Frames); reason != "" {
		t.Close(reason)
	}
}

// start passes a Hello to the tap as the requests that start a session.
func start(t gateway.SessionTap, h Hello) error {
	if h.PTY {
		if err := t.Request(true, "pty-req", ssh.Marshal(ptyReq{Term: h.Term,
			Columns: dim(h.Cols), Rows: dim(h.Rows)})); err != nil {
			return err
		}
	}
	switch h.Request {
	case RequestShell:
		return t.Request(true, "shell", nil)
	case RequestExec, RequestSubsystem:
		return t.Request(true, h.Request, ssh.Marshal(execReq{Command: h.Command}))
	}
	return &gateway.Refusal{Code: "session_failed", Message: "the session asked for something the agent doesn't record"}
}

// relay passes a running session's frames to its tap until the session
// ends, and returns why it ended, "" for a session left open for the
// next agent. A tap that fails ends the session: the wrapper is told
// why. n is how many of the session's frames the tap holds; a resumable
// tap saves them every ackEvery, and the wrapper is told.
func (s *Server) relay(ctx context.Context, c *net.UnixConn, l *live, t gateway.SessionTap, n uint64) string {
	stderr, _ := t.(gateway.StderrTap)
	r, _ := t.(Resumable)
	if r != nil {
		if _, _, ok := r.Resumable(); !ok {
			r = nil
		}
	}
	since := 0
	// rmu guards n and since, which the timer below reads too.
	var rmu sync.Mutex
	// save checkpoints what isn't saved yet and tells the wrapper, but not
	// once the agent ended the session: its end is saved soon, and since
	// then limits what still comes. rmu is held.
	save := func() error {
		if l.why() != "" {
			return nil
		}
		if err := r.Checkpoint(n); err != nil {
			return err
		}
		since = 0
		l.mu.Lock()
		// A recorder that didn't take it has its connection closed, which
		// the next read shows.
		_ = s.send(c, l, FrameAck, Ack{Frames: n})
		l.mu.Unlock()
		return nil
	}
	if r != nil {
		// A quiet session is saved every checkpointEvery too, so what it
		// printed is sent. A save that fails here is tried again.
		tick := s.o.Clock.NewTicker(checkpointEvery)
		stop := make(chan struct{})
		defer func() { close(stop); tick.Stop() }()
		go func() {
			for {
				select {
				case <-stop:
					return
				case <-tick.C():
					rmu.Lock()
					if since > 0 {
						_ = save()
					}
					rmu.Unlock()
				}
			}
		}()
	}
	// step handles one frame, or the error reading it, and reports why
	// the session ended when it did. rmu is held.
	step := func(typ byte, b []byte, err error) (string, bool) {
		why := l.why()
		if err != nil {
			if why != "" {
				if errors.Is(err, net.ErrClosed) {
					// The agent closed it, not the recorder.
					endMissing(t)
				}
				return why, true
			}
			switch {
			case ctx.Err() != nil && r != nil && r.Suspend(n) == nil:
				// The agent is stopping: the next one resumes the
				// session.
				return "", true
			case ctx.Err() != nil:
				return endIncomplete, true
			}
			// The wrapper went away without saying how the session
			// ended: something on the server ended it.
			return gateway.EndTarget, true
		}
		if why != "" {
			// The agent ended the session: only what was passed on before
			// the recorder knew counts, and nothing changes the reason.
			switch typ {
			case FrameInput, FrameOutput, FrameStderr, FrameResize:
			case FrameExit:
				return "", false
			default:
				return why, true
			}
		}
		n++
		since += len(b)
		if why != "" && r != nil && since > DefaultMaxBuffer {
			// No recorder of Tidepool's sends as much without an Ack.
			endMissing(t)
			return why, true
		}
		var terr error
		switch typ {
		case FrameInput:
			terr = t.Input(b)
		case FrameOutput:
			terr = t.Output(b)
		case FrameStderr:
			if stderr != nil {
				terr = stderr.Stderr(b)
			} else {
				terr = t.Output(b)
			}
		case FrameResize:
			var sz Size
			if json.Unmarshal(b, &sz) == nil {
				terr = t.Request(true, "window-change", ssh.Marshal(windowChange{Columns: dim(sz.Cols), Rows: dim(sz.Rows)}))
			}
		case FrameExit:
			var x Exit
			if json.Unmarshal(b, &x) == nil {
				switch {
				case x.Status != nil && *x.Status >= 0:
					_ = t.Request(false, "exit-status", ssh.Marshal(exitStatus{Status: uint32(*x.Status)})) //nolint:gosec // checked not negative
				case x.Signal != "":
					_ = t.Request(false, "exit-signal", ssh.Marshal(exitSignal{Signal: cutString(x.Signal, 32)}))
				}
			}
		case FrameClose:
			var cl Close
			_ = json.Unmarshal(b, &cl)
			switch cl.Reason {
			case gateway.EndClient, gateway.EndTarget:
				return cl.Reason, true
			}
			return gateway.EndTarget, true
		default:
			return gateway.EndTarget, true
		}
		if terr == nil && r != nil && since >= ackEvery {
			terr = save()
		}
		if terr != nil && why != "" {
			endMissing(t)
			return why, true
		}
		if terr != nil {
			l.mu.Lock()
			_ = s.send(c, l, FrameEnd, Message{Message: refusalMessage(terr)})
			l.mu.Unlock()
			// Not gateway.EndGateway, which the control server takes for no
			// direct session: the end would be dropped.
			return endIncomplete, true
		}
		return "", false
	}
	for {
		typ, b, err := ReadFrame(c)
		rmu.Lock()
		reason, done := step(typ, b, err)
		rmu.Unlock()
		if done {
			return reason
		}
	}
}

// refusalMessage is what the user sees for a tap's error.
func refusalMessage(err error) string {
	var r *gateway.Refusal
	if errors.As(err, &r) {
		return r.Message
	}
	return "the session can't be recorded right now, and this server's template requires it; try again later"
}

// dim is a terminal dimension for a request.
func dim(n int) uint32 {
	if n < 0 {
		return 0
	}
	return uint32(min(n, 10000))
}

// cutString cuts s to n bytes, which don't keep the rest in memory.
func cutString(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return strings.Clone(s[:n])
}
