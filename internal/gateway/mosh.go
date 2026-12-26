package gateway

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"sync/atomic"

	"golang.org/x/crypto/ssh"

	"github.com/josegonzalez/tidepool/internal/auth"
)

// Mosh runs mosh sessions for the gateway (§7.13.2, internal/mosh). A
// mosh client starts with SSH: it runs mosh-server on the host it names
// and reads the UDP port and key mosh-server prints. Through the gateway
// that command is a session's exec request, which the gateway hands to
// Mosh instead of the server: mosh-server runs on the control server,
// and the mosh session's shell is a session of its own on the server,
// opened with MoshStart.Open.
type Mosh interface {
	// Match reports whether a session's command is a mosh client's run
	// of mosh-server.
	Match(command string) bool
	// Start starts mosh-server for the bootstrap r, and returns what the
	// bootstrap writes on its stdout before it exits with status 0, the
	// line the mosh client reads its port and key from. An error refuses
	// it: a *Refusal's message is written on its stderr, with exit status
	// 1. ctx is the bootstrap's; the mosh session outlives it. Once Start
	// returned without an error, the session is Mosh's to open with
	// r.Open or give up with r.Release.
	Start(ctx context.Context, r MoshStart) ([]byte, error)
}

// MoshStart is a mosh client's bootstrap: who ran mosh-server, on which
// connection, to which server.
type MoshStart struct {
	User     auth.User
	Target   Target
	ClientIP string
	// Command is the bootstrap's command line, which Match accepted.
	Command string
	// Open opens the mosh session's terminal on Target, at most once,
	// as an in-memory connection into the gateway like a web terminal's
	// (OpenWeb): it is routed to the same server, audited as
	// gateway.connect with "via": "mosh" and the bootstrap's key, hops
	// with a certificate, is recorded (TapInfo.Mosh), and is closed when
	// the user is disabled, their key deleted or the gateway stops. It
	// takes over the bootstrap's session slot, so it counts once against
	// the user's sessions, from when the bootstrap's channel opened, and
	// ends at its target's limits. The session ends when ctx ends. The
	// bootstrap's key must still be registered to its user, who must
	// still be allowed to connect. Open fails after Release, or when
	// Start refused the bootstrap.
	Open func(ctx context.Context, o MoshOpen) (MoshSession, error)
	// Release gives the session up when it was never opened, as when
	// the mosh client never reached mosh-server: the bootstrap's session
	// slot stops counting. It does nothing once Open was called.
	Release func()
}

// MoshSession is a mosh session's terminal on the server, a *WebSession:
// Read returns its output until it ends, Write sends the user's input,
// Exit is its exit status once Read returned io.EOF, and Close ends it
// as the user leaving.
type MoshSession interface {
	io.ReadWriteCloser
	Resize(cols, rows int) error
	Exit() (status int, ok bool)
}

// MoshOpen is the terminal a mosh session opens on the server.
type MoshOpen struct {
	// Term, Cols and Rows are the terminal's type and size.
	Term       string
	Cols, Rows int
	// Env are variables to set for the session, such as the client's
	// locale; a server that refuses one goes on without it.
	Env [][2]string
	// Command, when set, is run in place of the login shell.
	Command string
}

// CodeMoshFailed is a mosh bootstrap the gateway couldn't start.
const CodeMoshFailed = "mosh_failed"

// moshCommand returns the command of a request from the user that is a
// mosh client's bootstrap, which the gateway starts itself: an exec
// whose command Mosh matches, on a connection from an SSH client.
func (ss *session) moshCommand(typ string, payload []byte) (string, bool) {
	m := ss.srv.o.Mosh
	if m == nil || ss.c.via != "" || typ != "exec" {
		return "", false
	}
	var e struct{ Command string }
	if ssh.Unmarshal(payload, &e) != nil || !m.Match(e.Command) {
		return "", false
	}
	return e.Command, true
}

// startMosh runs the mosh bootstrap command on the user's channel ch,
// whose session held slot: Mosh's output and exit status 0 when it
// started, or the refusal on stderr and exit status 1. The caller closes
// ch.
func (ss *session) startMosh(ctx context.Context, t Target, slot *SessionSlot, command string, ch ssh.Channel) {
	s := ss.srv
	var handed *SessionSlot
	if slot != nil {
		handed = slot.handOff()
	}
	if handed == nil {
		// Every mosh session holds a counted slot, its bootstrap's: one
		// that has none to hand over starts nothing.
		ss.refuseMosh(ctx, t, command, ch, &Refusal{Code: CodeMoshFailed,
			Message: "mosh starts only as a session's first command; try again"})
		return
	}
	// taken is set once Open or Release took the slot.
	var taken atomic.Bool
	release := func() {
		if taken.CompareAndSwap(false, true) {
			handed.Close()
		}
	}
	r := MoshStart{User: ss.user, Target: t, ClientIP: ss.c.ip, Command: command, Release: release,
		Open: func(octx context.Context, o MoshOpen) (MoshSession, error) {
			if !taken.CompareAndSwap(false, true) {
				return nil, errors.New("gateway: a mosh session opens once, and not after it was released")
			}
			// The session goes where the bootstrap did: the server
			// itself when it asked for it (§7.20.3), or the same login
			// on a registered host.
			w, err := s.openMem(octx, memRequest{via: viaMosh, user: ss.user, ip: ss.c.ip, server: t.address(), keyID: ss.keyID,
				fp: ss.fp, slot: handed, term: o.Term, cols: o.Cols, rows: o.Rows, env: o.Env, command: o.Command})
			if err != nil {
				return nil, err
			}
			return w, nil
		}}
	out, err := s.o.Mosh.Start(ctx, r)
	if err != nil {
		release()
		ref := &Refusal{}
		if !errors.As(err, &ref) {
			s.log.Warn("gateway: starting a mosh session", slog.String("user", ss.user.Username),
				slog.String("server", t.Agent.String()), slog.String("error", err.Error()))
			ref = &Refusal{Code: CodeMoshFailed, Message: "the gateway couldn't start mosh; try again in a moment"}
		}
		ss.refuseMosh(ctx, t, command, ch, ref)
		return
	}
	s.log.Info("gateway: started mosh", slog.String("user", ss.user.Username), slog.String("server", t.Agent.String()),
		slog.String("client_ip", ss.c.ip))
	_, _ = ch.Write(out)
	_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0}))
}

// startRequests are the requests that start a session channel's shell,
// command or subsystem.
var startRequests = map[string]bool{"shell": true, "exec": true, "subsystem": true}

// moshRequest is bridge's view of a request from the user for mosh: a
// mosh bootstrap, as the channel's first start request, is answered and
// started here rather than sent to the server, whose side of the
// channel is then closed, and false is returned. The channel takes no
// other request from the user after it.
func (t *tapped) moshRequest(req *ssh.Request) bool {
	ct, ok := t.tap.(connTap)
	if !ok || t.started {
		return true
	}
	command, ok := ct.ss.moshCommand(req.Type, req.Payload)
	if !ok {
		return true
	}
	t.started, t.moshed = true, true
	t.quiet.Store(true)
	if req.WantReply {
		_ = req.Reply(true, nil)
	}
	ct.ss.startMosh(ct.ss.ctx, ct.ss.target, ct.slot, command, t.down)
	// The server's side never started anything; closing it ends the
	// session once the output above is passed on.
	_ = t.up.Close()
	return false
}

// refuseMosh refuses the mosh bootstrap command on ch for ref: audited,
// its message on stderr and exit status 1.
func (ss *session) refuseMosh(ctx context.Context, t Target, command string, ch ssh.Channel, ref *Refusal) {
	details := map[string]any{"login": t.Login, "key_fingerprint": ss.fp, "command": requested(command)}
	if len(command) > maxRequested {
		// Only its start is kept.
		details["command_bytes"] = len(command)
	}
	ss.srv.audit(ctx, ss.c, &ss.user, auditRefuse, t, ref.Code, details)
	_, _ = io.WriteString(ch.Stderr(), "tidepool: "+ref.Message+"\r\n")
	_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{1}))
}

// moshKeyValid checks, for a mosh session's connection c, which counts as
// its user's already, that the key its bootstrap authenticated with is
// still the user's and the user isn't disabled, as serveConn does for an
// SSH client's: the session opens once the mosh client reached
// mosh-server, after its bootstrap. It audits and returns the refusal
// otherwise.
func (s *Server) moshKeyValid(ctx context.Context, c *conn, r *memRequest) error {
	u, k, err := s.o.Users.UserByKey(ctx, r.fp)
	switch {
	case err != nil && ctx.Err() != nil:
		return ctx.Err()
	case err != nil && !errors.Is(err, auth.ErrNotFound):
		// The key couldn't be read: nothing says it is gone.
		s.log.Warn("gateway: reading a mosh session's key", slog.String("user", r.user.Username), slog.String("error", err.Error()))
		s.audit(ctx, c, &r.user, auditRefuse, Target{}, CodeMoshFailed, map[string]any{"key_fingerprint": r.fp,
			"error": "key unreadable"})
		return &Refusal{Code: CodeMoshFailed, Message: "the gateway couldn't check your key; try again in a moment"}
	case err != nil || u.ID != r.user.ID || k.ID != r.keyID:
		s.audit(ctx, c, &r.user, auditRefuse, Target{}, CodeAuthFailed, map[string]any{"key_fingerprint": r.fp})
		return &Refusal{Code: CodeAuthFailed, Message: "the key this mosh session started with was removed"}
	case u.Disabled():
		s.audit(ctx, c, &u, auditRefuse, Target{}, CodeUserDisabled, map[string]any{"key_fingerprint": r.fp})
		return &Refusal{Code: CodeUserDisabled, Message: "your account is disabled"}
	}
	r.user = u
	return nil
}
