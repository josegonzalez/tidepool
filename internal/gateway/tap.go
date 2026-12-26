package gateway

import (
	"context"
	"errors"
	"io"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/clock"
)

// Tap watches the session channels the gateway proxies, for session
// metadata and recording (§7.15, internal/recording).
type Tap interface {
	// Open is called when a session channel to t opens, before the
	// client asks for anything. The SessionTap it returns sees the
	// session until it ends.
	Open(ctx context.Context, info TapInfo) SessionTap
}

// TapInfo is who opened a session channel, and to what.
type TapInfo struct {
	User     auth.User
	Target   Target
	ClientIP string
	// Web is set for a web terminal's session (Server.OpenWeb, §7.14),
	// and Mosh for a mosh session's (Options.Mosh, §7.13.2).
	Web  bool
	Mosh bool
	// Job is set for a non-interactive job's sessions (Server.OpenJob,
	// §7.31): JobCommand for the session that runs the job's command,
	// and JobArtifacts for the one that reads its artifacts, whose
	// content is a file transfer's and never recorded.
	Job string
	// Forward is set for a forwarded channel (ForwardPort or
	// ForwardAgent), which is metadata only: Command names its
	// direction and address, and Input and Output count its bytes. Its
	// only request is the channel's open, with the channel type and no
	// payload, seen once before it is relayed; an error closes it.
	Forward string
	Command string
	// Key is the fingerprint of the key a direct session (§7.12) logged
	// in with, as its wrapper read it: best effort, since the user can
	// change it. Empty for the gateway's sessions.
	Key string
}

// SessionTap watches one session channel. Its methods are called from
// several goroutines.
type SessionTap interface {
	// Request sees a request on the session before it is passed on:
	// fromUser for one the user makes of the server (pty-req, shell,
	// exec, subsystem, window-change), and otherwise one the server
	// makes of the user (exit-status, exit-signal). An error refuses a
	// request from the user and ends the session (End); it is ignored
	// for the server's.
	Request(fromUser bool, typ string, payload []byte) error
	// Output sees the server's output (stdout and stderr) before it
	// reaches the user, and Input the user's before it reaches the
	// server. An error ends the session.
	Output(p []byte) error
	Input(p []byte) error
	// Close is called once, when the session has ended, with why:
	// EndClient when the user's side closed first, EndTarget when the
	// server's did, and EndGateway when the gateway closed the
	// connection, as it does when it shuts down or the user may no
	// longer connect.
	Close(reason string)
}

// StderrTap is a SessionTap that sees the server's stderr apart from its
// output: Stderr is called for it in place of Output.
type StderrTap interface {
	Stderr(p []byte) error
}

// The sessions of a job, for TapInfo.Job.
const (
	JobCommand   = "command"
	JobArtifacts = "artifacts"
)

// Why a session ended, for SessionTap.Close.
const (
	EndClient  = "client_closed"
	EndTarget  = "target_closed"
	EndGateway = "gateway_closed"
)

// noTap watches nothing.
type noTap struct{}

func (noTap) Request(bool, string, []byte) error { return nil }
func (noTap) Output([]byte) error                { return nil }
func (noTap) Input([]byte) error                 { return nil }
func (noTap) Close(string)                       {}

// openTap returns the watcher of a session channel of ss to t, which
// slot limits.
func (ss *session) openTap(ctx context.Context, t Target, slot *SessionSlot) SessionTap {
	var st SessionTap = noTap{}
	if ss.srv.o.Tap != nil {
		if o := ss.srv.o.Tap.Open(ctx, TapInfo{User: ss.user, Target: t, ClientIP: ss.c.ip,
			Web: ss.c.via == viaWeb, Mosh: ss.c.via == viaMosh, Job: ss.c.job}); o != nil {
			st = o
		}
	}
	return connTap{SessionTap: st, ss: ss, slot: slot}
}

// connTap is a session's watch with its connection, which tells close
// whether the user's connection ended first, and its session slot,
// which ends it at its limits (sessions.go).
type connTap struct {
	SessionTap
	ss   *session
	slot *SessionSlot
}

// Stderr passes the server's stderr to the watch's Stderr, or its Output
// when it doesn't tell them apart.
func (c connTap) Stderr(p []byte) error {
	if st, ok := c.SessionTap.(StderrTap); ok {
		if c.slot != nil {
			c.slot.output()
		}
		return st.Stderr(p)
	}
	return c.Output(p)
}

// Output notes the server's output for the server's idle timer.
func (c connTap) Output(p []byte) error {
	if c.slot != nil {
		c.slot.output()
	}
	return c.SessionTap.Output(p)
}

// tapped is a proxied session channel's watch: the user's channel, the
// server's, and how the session ended.
type tapped struct {
	tap      SessionTap
	down, up ssh.Channel
	ended    sync.Once
	// userGone is set once the user's channel is closed, before that
	// reaches the server; targetFirst when the server's side ended while
	// the user's was open (targetEnded); byTap when the watch ended the
	// session.
	userGone, targetFirst, byTap atomic.Bool
	// short is set once the cut-off of the connection dropped some of the
	// session's output or input, after which it has no exit status: the
	// command's would vouch for data that never arrived.
	short atomic.Bool
	// turn orders the requests and answers relayed on the user's
	// channel (bridge).
	turn sync.Mutex
	// started is set once the user asked to start a shell, command or
	// subsystem, and moshed once that was a mosh bootstrap the gateway
	// started itself, after which no request from the user goes on.
	// forward reads the user's requests in order, and alone sets them.
	started, moshed bool
	// quiet is set once the session is a file transfer's or a mosh
	// bootstrap's, which take no notices (notices.go); unbind stops the
	// notices to the session.
	quiet  atomic.Bool
	unbind func()
	// live is the session's live view once it started a shell or a
	// command with a terminal (live.go); pty, cols and rows are its
	// terminal as the user asked for it, which forward alone sets, and
	// carry is input filter gave back that didn't fit a read.
	live       atomic.Pointer[liveSession]
	pty        bool
	cols, rows int
	carry      []byte
	// eof is set once the end of the server's output was passed on,
	// under eofMu, after which no notice is written (notice).
	eofMu sync.Mutex
	eof   bool
	// told, once set, is closed when the user was told why the gateway cut
	// the connection's hop, before which their side isn't closed
	// (holdHostSessions).
	told atomic.Pointer[chan struct{}]
	// upEOF is set once the end of the user's input was passed on to the
	// server, under upMu, after which a joiner's input isn't
	// (liveSession.input).
	upMu  sync.Mutex
	upEOF bool
	// notices are the notices waiting to be written, in order, by one
	// goroutine at a time while noticing is set.
	noticeMu sync.Mutex
	notices  []queuedNotice
	noticing bool
}

// queuedNotice is a notice waiting to be written; done, when set, is
// closed once it was.
type queuedNotice struct {
	msg  string
	done chan struct{}
}

// notice writes msg on the user's stderr as `tidepool: <msg>`, after the
// notices before it, from a goroutine so a client that reads slowly
// holds up nothing; none is written once the server's output ended.
// The session's notices all go through it: its warnings, live view's
// and Notify's.
func (t *tapped) notice(msg string) { t.queueNotice(msg, nil) }

// noticeWait is notice, waiting until msg was written or dropped.
func (t *tapped) noticeWait(msg string) {
	done := make(chan struct{})
	t.queueNotice(msg, done)
	<-done
}

// waitTold waits, once the server's side ended because the gateway cut it
// off, until the user was told why or the connection closed.
func (t *tapped) waitTold() {
	if told := t.told.Load(); told != nil {
		<-*told
	}
}

func (t *tapped) queueNotice(msg string, done chan struct{}) {
	t.noticeMu.Lock()
	defer t.noticeMu.Unlock()
	t.notices = append(t.notices, queuedNotice{msg, done})
	if !t.noticing {
		t.noticing = true
		go t.writeNotices()
	}
}

// writeNotices writes the waiting notices in order until there are none.
func (t *tapped) writeNotices() {
	for {
		t.noticeMu.Lock()
		if len(t.notices) == 0 {
			t.noticing = false
			t.noticeMu.Unlock()
			return
		}
		n := t.notices[0]
		t.notices = t.notices[1:]
		t.noticeMu.Unlock()
		t.eofMu.Lock()
		if !t.eof {
			_, _ = io.WriteString(t.down.Stderr(), "tidepool: "+n.msg+"\r\n")
		}
		t.eofMu.Unlock()
		if n.done != nil {
			close(n.done)
		}
	}
}

// tapMessage is what the user sees when the watch ends a session for an
// error that isn't a Refusal.
const tapMessage = "the gateway couldn't record this session, so it ended"

// end ends the session for err, which the watch returned: its message on
// the user's stderr, exit status 1, and both channels closed. It waits
// for the turn, so the answer to a request the user is waiting on
// reaches them first.
func (t *tapped) end(err error) {
	t.ended.Do(func() {
		t.byTap.Store(true)
		t.turn.Lock()
		defer t.turn.Unlock()
		t.tell(err)
		t.finish()
	})
}

// limitEndWait is how long a session's limit, ending it, waits for the
// turn before ending it anyway.
const limitEndWait = 5 * time.Second

// endLimit ends the session for err, which its slot returned at a limit,
// as end does, but without waiting on the server: the message goes out
// and the server's side is closed first, so a request waiting on its
// answer fails rather than holding the turn, and a server that answers
// nothing gets limitEndWait.
func (t *tapped) endLimit(err error, clk clock.Clock) {
	t.ended.Do(func() {
		t.byTap.Store(true)
		t.tell(err)
		_ = t.up.Close()
		got := make(chan struct{})
		go func() {
			t.turn.Lock()
			close(got)
		}()
		timer := clk.NewTimer(limitEndWait)
		select {
		case <-got:
			timer.Stop()
			defer t.turn.Unlock()
		case <-timer.C():
			// The turn is let go of whenever it comes.
			go func() {
				<-got
				t.turn.Unlock()
			}()
		}
		t.finish()
	})
}

// tell writes why the session ended, err's message, on the user's
// stderr.
func (t *tapped) tell(err error) {
	msg := tapMessage
	if r := (&Refusal{}); errors.As(err, &r) {
		msg = r.Message
	}
	t.noticeWait(msg)
}

// cut reports whether the gateway cut the session's connection off.
func (t *tapped) cut() bool {
	ct, ok := t.tap.(connTap)
	return ok && ct.ss.c.cut.Load()
}

// finish sends exit status 1 and closes both channels.
func (t *tapped) finish() {
	_, _ = t.down.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{1}))
	_ = t.up.Close()
	_ = t.down.Close()
}

// output is the server's side as the user's channel is written to: what
// the watch sees, then the user.
type tapWriter struct {
	t   *tapped
	dst io.Writer
	see func([]byte) error
}

func (w tapWriter) Write(p []byte) (int, error) {
	if w.t.cut() {
		w.t.short.Store(true)
		return 0, io.EOF
	}
	if err := w.see(p); err != nil {
		w.t.end(err)
		return 0, err
	}
	if ls := w.t.live.Load(); ls != nil {
		ls.output(p)
	}
	n, err := w.dst.Write(p)
	if err != nil && w.t.cut() {
		w.t.short.Store(true)
	}
	return n, err
}

// tapReader is the user's channel as it is read: what the watch sees on
// the way to the server.
type tapReader struct {
	t   *tapped
	src io.Reader
}

func (r tapReader) Read(p []byte) (int, error) {
	t := r.t
	for {
		var n int
		var err error
		if len(t.carry) > 0 {
			n = copy(p, t.carry)
			t.carry = t.carry[n:]
		} else {
			n, err = r.src.Read(p)
			if ls := t.live.Load(); ls != nil && n > 0 {
				// An answer to a join request is taken out (live.go).
				q := ls.filter(p[:n])
				n = copy(p, q)
				t.carry = append(t.carry, q[n:]...)
			}
		}
		if t.cut() {
			if n > 0 {
				t.short.Store(true)
			}
			return 0, io.EOF
		}
		if n > 0 {
			if terr := t.tap.Input(p[:n]); terr != nil {
				t.end(terr)
				return 0, terr
			}
			return n, err
		}
		if err != nil || len(p) == 0 {
			return 0, err
		}
	}
}

// request is forward's view of a request for the watch: false refuses
// it.
func (t *tapped) request(fromUser bool) func(req *ssh.Request) bool {
	return func(req *ssh.Request) bool {
		if fromUser {
			if t.moshed || t.cut() || t.started && startRequests[req.Type] {
				// The channel was a mosh bootstrap's, which is over, or
				// the connection is cut off: nothing else starts on it.
				// Nor does anything after another start, also one the
				// server refused, whose name the watch has the session
				// under.
				if req.WantReply {
					_ = req.Reply(false, nil)
				}
				return false
			}
			if !t.moshRequest(req) || !t.agentAllowed(req) {
				return false
			}
			if !t.started && early(req) {
				if req.WantReply {
					_ = req.Reply(false, nil)
				}
				return false
			}
			if startRequests[req.Type] {
				t.started = true
				if ct, ok := t.tap.(connTap); req.Type == "subsystem" || (ok && ct.ss.c.job != "") {
					// A job's output is its command's alone.
					t.quiet.Store(true)
				}
			}
		} else if t.cut() && (!isExit(req.Type) || t.short.Load()) {
			// Only how a session ended that passed in full still goes on.
			if req.WantReply {
				_ = req.Reply(false, nil)
			}
			return false
		}
		if err := t.tap.Request(fromUser, req.Type, req.Payload); err != nil && fromUser {
			// The request isn't passed on; the user reads why on
			// stderr, with exit status 1, as for a refused connection.
			if req.WantReply {
				_ = req.Reply(true, nil)
			}
			t.end(err)
			return false
		}
		if fromUser {
			t.sized(req)
		}
		if fromUser && startRequests[req.Type] && !t.quiet.Load() {
			t.startNotice()
			if t.pty {
				t.goLive(t.cols, t.rows)
			}
		}
		return true
	}
}

// early reports whether a request is refused before the session starts, as
// readSetup does: nothing takes it by then, but sshd writes a signal's name
// that it doesn't know to its log, and a channel on which nothing starts
// has no recording.
func early(req *ssh.Request) bool {
	switch req.Type {
	case "signal", "break":
		return true
	case "window-change":
		return len(req.Payload) != winchBytes
	}
	return false
}

// connOpen reports whether nobody closed the user's connection yet.
func (t *tapped) connOpen() bool {
	ct, ok := t.tap.(connTap)
	return !ok || ct.ss.c.closedBy.Load() == 0
}

// inputEnded reports whether the end of the user's input was passed on.
func (t *tapped) inputEnded() bool {
	t.upMu.Lock()
	defer t.upMu.Unlock()
	return t.upEOF
}

// endOutput passes the end of the server's output on, once. It reports
// whether that was sent, and whether this call did it.
func (t *tapped) endOutput() (sent, now bool) {
	t.eofMu.Lock()
	defer t.eofMu.Unlock()
	if t.eof {
		return false, false
	}
	t.eof = true
	return t.down.CloseWrite() == nil, true
}

// targetEnded notes that the server's side ended, its command or its
// channel, and whether the first thing the user was sent of it was sent. A
// user who closes their channel ends the server's side too, by the end of
// their input, which arrives like that of one who only has no more to
// type; but their channel takes nothing more from then on, so what can't
// be sent says that they closed it first.
func (t *tapped) targetEnded(sent bool) {
	if sent {
		t.targetFirst.Store(true)
	} else {
		t.userGone.Store(true)
	}
}

// close tells the watch the session ended, naming the side that closed
// first: the server's, when it ended while the rest was open; the
// connection's, when it was closed, since closing it ends both sides of
// the channel in either order; otherwise the user's.
func (t *tapped) close() {
	if t.unbind != nil {
		t.unbind()
	}
	// Watchers leave before the session's end is recorded.
	t.endLive()
	reason := EndTarget
	if t.userGone.Load() && !t.byTap.Load() && !t.targetFirst.Load() {
		reason = EndClient
	}
	if ct, ok := t.tap.(connTap); ok && !t.targetFirst.Load() {
		switch ct.ss.c.closedBy.Load() {
		case byGateway:
			reason = EndGateway
		case byServer:
			reason = EndTarget
		case byUser:
			reason = EndClient
		}
	}
	t.tap.Close(reason)
}
