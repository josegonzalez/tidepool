package directsession

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"maps"
	"net"
	"os"
	"path/filepath"
	"sync"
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
	// MaxSessions is the most sessions the agent serves at once.
	MaxSessions = 256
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
	// endIncomplete ends a session whose agent stopped and that can't be
	// resumed: its recording is incomplete (recording.EndRecordingFailed).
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
	Resume(ctx context.Context, id, token, login string) (gateway.SessionTap, uint64, error)
}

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
	// Notice, when set, returns a line written to the user of each
	// session that starts a shell or a command, "" for none, as a
	// temporary home's warning (§7.9.6). It isn't recorded.
	Notice func() string
	Logger *slog.Logger
	Clock  clock.Clock
	// peer reads the user at the other end of a connection; peerUID
	// but in tests.
	peer func(*net.UnixConn) (int, error)
}

// Server serves the wrappers.
type Server struct {
	o   ServerOptions
	log *slog.Logger

	// noticeBy, when set, is when a notice written now must have been
	// taken; noticeWriteTimeout from now but in tests.
	noticeBy func() time.Time

	mu    sync.Mutex
	ln    *net.UnixListener
	conns map[*net.UnixConn]*live
	wg    sync.WaitGroup
	// starts is each account's bucket of sessions it may start.
	starts map[int]*bucket
}

// bucket is a token bucket of sessions an account may start.
type bucket struct {
	tokens float64
	at     time.Time
}

// allow takes a session from uid's bucket, and reports whether there was
// one.
func (s *Server) allow(uid int) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.o.Clock.Now()
	b := s.starts[uid]
	if b == nil {
		b = &bucket{tokens: helloBurst, at: now}
		s.starts[uid] = b
	}
	b.tokens = min(helloBurst, b.tokens+float64(now.Sub(b.at))/float64(helloEvery))
	b.at = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// NewServer returns a Server.
func NewServer(o ServerOptions) (*Server, error) {
	if o.Taps == nil || o.Accounts == nil || o.ServerID == nil {
		return nil, errors.New("directsession: Taps, Accounts and ServerID are required")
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
	s := &Server{o: o, log: o.Logger, conns: map[*net.UnixConn]*live{}, starts: map[int]*bucket{}}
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
		s.mu.Lock()
		if len(s.conns) >= MaxSessions || ctx.Err() != nil {
			s.mu.Unlock()
			_ = WriteJSON(c, FrameRefuse, Message{Message: "this server has too many direct sessions open; try again later"})
			_ = c.Close()
			continue
		}
		s.conns[c] = &live{}
		s.wg.Add(1)
		s.mu.Unlock()
		go func() {
			defer s.wg.Done()
			s.serve(ctx, c)
			s.mu.Lock()
			delete(s.conns, c)
			s.mu.Unlock()
			_ = c.Close()
		}()
	}
	s.wg.Wait()
}

// live is a session the Server serves.
type live struct {
	// mu orders what is written to the wrapper.
	mu sync.Mutex
	// uid is the caller's, from SO_PEERCRED, once its Hello came.
	uid     int
	ended   bool
	started bool
	// quiet is set for a file transfer's session, which takes no
	// notices.
	quiet bool
	// dropped is set for a session whose notice couldn't be written in
	// time, part of a frame perhaps: its connection is closed, and the
	// session ends as the client's.
	dropped bool
}

// EndedReason is why a session End ended went: its owner's access was
// taken away (recording.EndAccessRevoked).
const EndedReason = "access_revoked"

// End ends the running sessions of uid, with msg for the user, as when
// the owner's key was deleted, the owner disabled or a forwarding
// permission taken away (§7.12). The caller is told apart by SO_PEERCRED,
// which the user can't forge. It returns how many it ended.
func (s *Server) End(uid int, msg string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for c, l := range s.conns {
		l.mu.Lock()
		if l.started && l.uid == uid {
			l.ended = true
			_ = WriteJSON(c, FrameEnd, Message{Message: msg})
			_ = c.Close()
			n++
		}
		l.mu.Unlock()
	}
	return n
}

// Notify writes msg to the user of each running session, as a line on
// its terminal or stderr, as a warning before the server's idle or
// lifetime action (§7.22). It isn't recorded, and a file transfer's
// session gets none. It returns how many it wrote to. It writes outside
// the server's lock, each write within noticeWriteTimeout, so a recorder
// that stops reading holds up neither the server nor the other sessions
// for long. A write that fails may leave part of a frame behind, so it
// closes the session's connection, and the session ends as the client's
// (client_closed).
func (s *Server) Notify(msg string) int {
	s.mu.Lock()
	conns := maps.Clone(s.conns)
	s.mu.Unlock()
	n := 0
	for c, l := range conns {
		l.mu.Lock()
		if l.started && !l.ended && !l.quiet && !l.dropped {
			_ = c.SetWriteDeadline(s.noticeDeadline())
			if err := WriteJSON(c, FrameNotice, Message{Message: msg}); err != nil {
				l.dropped = true
				_ = c.Close()
			} else {
				n++
			}
			_ = c.SetWriteDeadline(time.Time{})
		}
		l.mu.Unlock()
	}
	return n
}

// noticeWriteTimeout bounds writing a notice to one session's recorder.
const noticeWriteTimeout = 5 * time.Second

// noticeDeadline is when a notice written now must have been taken. It
// is a socket's deadline, so it is in real time, not the server's clock's.
func (s *Server) noticeDeadline() time.Time {
	if s.noticeBy != nil {
		return s.noticeBy()
	}
	return time.Now().Add(noticeWriteTimeout)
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
func refuse(c net.Conn, msg string) {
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

// serve serves one wrapper.
func (s *Server) serve(ctx context.Context, c *net.UnixConn) {
	uid, err := s.o.peer(c)
	if err != nil {
		s.log.Error("agent: reading who started a direct session", slog.String("error", err.Error()))
		refuse(c, "the agent can't tell who started this session")
		return
	}
	acct, ok := s.account(uid)
	if !ok {
		s.log.Warn("agent: refused a direct session of a user with no Tidepool account", slog.Int("uid", uid))
		refuse(c, "this account has no direct access through Tidepool")
		return
	}
	_ = c.SetReadDeadline(time.Now().Add(helloTimeout))
	typ, b, err := ReadFrame(c)
	if err == nil && typ == FrameResume {
		_ = c.SetReadDeadline(time.Time{})
		s.resume(ctx, c, acct, b)
		return
	}
	var h Hello
	if err == nil && (typ != FrameHello || json.Unmarshal(b, &h) != nil) {
		err = ErrFrame
	}
	if err != nil {
		refuse(c, "the session didn't start as Tidepool's wrapper starts it")
		return
	}
	_ = c.SetReadDeadline(time.Time{})
	if !s.allow(acct.UID) {
		s.log.Warn("agent: refused a direct session: too many started at once", slog.String("login", acct.Login))
		refuse(c, "too many direct sessions started at once; try again in a moment")
		return
	}
	info := gateway.TapInfo{User: auth.User{Username: acct.Login, UID: acct.UID},
		Target:   gateway.Target{Agent: pki.Identity{Kind: pki.KindVM, ID: s.o.ServerID()}, Name: s.o.ServerName(), Login: acct.Login},
		ClientIP: cutString(h.ClientAddr, 64), Mosh: h.Mosh, Key: cutString(h.Key, 128)}
	t := s.o.Taps.Open(ctx, info)
	if err := start(t, h); err != nil {
		refuse(c, refusalMessage(err))
		t.Close(gateway.EndTarget)
		return
	}
	if h.Request == RequestSubsystem {
		l := s.liveOf(c)
		l.mu.Lock()
		l.quiet = true
		l.mu.Unlock()
	}
	var acc Accepted
	if r, ok := t.(Resumable); ok {
		if id, token, ok := r.Resumable(); ok {
			acc.ID, acc.Token = id, token
		}
	}
	s.session(ctx, c, acct, t, acc, true)
}

// resume goes on recording a session an agent that stopped left open.
func (s *Server) resume(ctx context.Context, c *net.UnixConn, acct Account, b []byte) {
	var r Resume
	res, ok := s.o.Taps.(Resumer)
	if !ok || json.Unmarshal(b, &r) != nil {
		refuse(c, "the session can't be resumed")
		return
	}
	t, n, err := res.Resume(ctx, r.ID, r.Token, acct.Login)
	if err != nil {
		s.log.Warn("agent: a direct session couldn't be resumed", slog.String("login", acct.Login), slog.String("error", err.Error()))
		refuse(c, "the session can't be resumed")
		return
	}
	s.log.Info("agent: resumed a direct session", slog.String("session", r.ID))
	s.session(ctx, c, acct, t, Accepted{ID: r.ID, Token: r.Token, Frames: n}, false)
}

// session accepts a session and relays it until it ends. A new one
// (fresh) that isn't a file transfer's gets the Notice line, if any.
func (s *Server) session(ctx context.Context, c *net.UnixConn, acct Account, t gateway.SessionTap, acc Accepted, fresh bool) {
	l := s.liveOf(c)
	l.mu.Lock()
	l.uid, l.started = acct.UID, true
	err := WriteJSON(c, FrameAccept, acc)
	if err == nil && fresh && !l.quiet && s.o.Notice != nil {
		if msg := s.o.Notice(); msg != "" {
			_ = c.SetWriteDeadline(s.noticeDeadline())
			err = WriteJSON(c, FrameNotice, Message{Message: msg})
			_ = c.SetWriteDeadline(time.Time{})
		}
	}
	l.mu.Unlock()
	if err != nil {
		t.Close(gateway.EndClient)
		return
	}
	if reason := s.relay(ctx, c, l, t, acc.Frames); reason != "" {
		t.Close(reason)
	}
}

// start passes a Hello to the tap as the requests that start a session.
func start(t gateway.SessionTap, h Hello) error {
	if h.PTY {
		if err := t.Request(true, "pty-req", ssh.Marshal(ptyReq{Term: cutString(h.Term, maxTerm),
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
	// save checkpoints what isn't saved yet and tells the wrapper. rmu is
	// held.
	save := func() error {
		if err := r.Checkpoint(n); err != nil {
			return err
		}
		since = 0
		l.mu.Lock()
		_ = WriteJSON(c, FrameAck, Ack{Frames: n})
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
		if err != nil {
			l.mu.Lock()
			closed, dropped := l.ended, l.dropped
			l.mu.Unlock()
			switch {
			case closed:
				return EndedReason, true
			case dropped:
				return gateway.EndClient, true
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
		n++
		since += len(b)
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
		if terr != nil {
			l.mu.Lock()
			_ = WriteJSON(c, FrameEnd, Message{Message: refusalMessage(terr)})
			l.mu.Unlock()
			return gateway.EndGateway, true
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

// cutString cuts s to n bytes.
func cutString(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}
