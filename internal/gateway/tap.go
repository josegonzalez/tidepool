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
	// Answer is set for a user's request for a remote forward (-R), which
	// has a watch under break-glass alone: AnswerNotWanted, or
	// AnswerUnrecorded until its SessionTap, when that is a ForwardTap,
	// learns more. The watch ends with the request, not with the forward.
	Answer string
	// Key is the fingerprint of the key a direct session (§7.12) logged
	// in with, as its wrapper read it: best effort, since the user can
	// change it. Empty for the gateway's sessions.
	Key string
	// Lease is the lease that a direct session on a registered host logged
	// in with (§7.35.4), "" for any other.
	Lease string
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

// What became of a request for a remote forward.
const (
	AnswerGranted = "granted"
	AnswerRefused = "refused"
	// AnswerNone is a request that the gateway received no answer to before
	// the connection ended. The server may have sent one.
	AnswerNone = "no_answer"
	// AnswerNotWanted is a client that asked for no answer, so nobody knows
	// it. That is known from the start.
	AnswerNotWanted = "not_wanted"
	// AnswerUnrecorded is how a request that wants an answer starts, and all
	// that is known when the answer couldn't be kept.
	AnswerUnrecorded = "unrecorded"
)

// ForwardTap is a SessionTap that is told, before its Close, what became of
// a request for a remote forward (TapInfo.Answer). port is the one that the
// server listens on, 0 for a socket and when it isn't known. It must not
// wait for anything: the user hears the answer after it.
type ForwardTap interface {
	Answered(answer string, port uint32)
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
// slot limits. used is called once the session ended.
func (ss *session) openTap(ctx context.Context, t Target, slot *SessionSlot, used func()) SessionTap {
	var st SessionTap = noTap{}
	if ss.srv.o.Tap != nil {
		if o := ss.srv.o.Tap.Open(ctx, TapInfo{User: ss.user, Target: t, ClientIP: ss.c.ip,
			Web: ss.c.via == viaWeb, Mosh: ss.c.via == viaMosh, Job: ss.c.job}); o != nil {
			st = o
		}
	}
	return connTap{SessionTap: st, ss: ss, slot: slot, used: used}
}

// connTap is a session's watch with its connection, which tells close
// whether the user's connection ended first, and its session slot,
// which ends it at its limits (sessions.go).
type connTap struct {
	SessionTap
	ss   *session
	slot *SessionSlot
	// used, when set, stops counting the session as open on its
	// connection (conn.use).
	used func()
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

// userChannel is a session's channel to its user whose stderr takes one
// write at a time: the server's stderr and the gateway's notices both go
// there, and concurrent writes to one stream would share a packet's buffer
// in golang.org/x/crypto/ssh.
type userChannel struct {
	ssh.Channel
	stderr *stderrOnce
}

func newUserChannel(ch ssh.Channel) userChannel {
	return userChannel{ch, &stderrOnce{ReadWriter: ch.Stderr()}}
}

func (c userChannel) Stderr() io.ReadWriter { return c.stderr }

type stderrOnce struct {
	io.ReadWriter
	mu sync.Mutex
}

func (s *stderrOnce) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.ReadWriter.Write(p)
}

// tapped is a proxied session channel's watch: the user's channel, the
// server's, and how the session ended.
type tapped struct {
	tap      SessionTap
	down, up ssh.Channel
	clk      clock.Clock
	ended    sync.Once
	// relayed is closed once both channels ended and nothing uses them any
	// more, and letGo when end stops waiting for that. over is set once the
	// session ended, after which its watch sees nothing. It is set under
	// endMu, which goLive holds, so that no session goes live after.
	relayed, letGo chan struct{}
	over           atomic.Bool
	endMu          sync.Mutex
	// exit is how the command ended, which waits for the output before it;
	// the watch sees it when the session ends before that. Whoever takes it,
	// under endMu, has the watch see it. seeing is held while the relay does,
	// so that it is recorded before the session's end is.
	exit   *ssh.Request
	seeing sync.Mutex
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
	// terminal as the user asked for it, which forward alone sets.
	live       atomic.Pointer[liveSession]
	pty        bool
	cols, rows int
	// eof is set once the end of the server's output was passed on,
	// under eofMu, after which no notice is written (notice).
	eofMu sync.Mutex
	eof   bool
	// told, once set, is closed when the user was told why the gateway cut
	// the connection's hop, before which their side isn't closed
	// (holdHostSessions).
	told atomic.Pointer[chan struct{}]
	// input is the turn of whoever writes to the server (send), and upErr is why
	// a write failed, after which there are no more. upEOF is set once the
	// user's input ended, after which a joiner's isn't passed on. The server
	// is told a little later, after the requests before it (relay).
	input inputTurn
	upErr error
	upEOF atomic.Bool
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
// off or the watch ended the session, until the user was told why, the
// connection closed or an end gave up on telling them.
func (t *tapped) waitTold() {
	if t.byTap.Load() {
		t.ended.Do(func() {})
	}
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

// limitEndWait is how long the end of a session waits for its user to be
// told why and for the server to let go of it, before the session ends
// without them.
const limitEndWait = 5 * time.Second

// end ends the session for err, which the watch returned or its slot did at
// a limit. The server's side closes first and nothing more goes there, so
// a client that doesn't read what it is sent gets no more time on the
// server. Then the user gets err's message on their stderr, the answer to a
// request they are waiting on, exit status 1 and the end of their channel.
// A client that doesn't take those within limitEndWait, or a server that
// doesn't let go of the session, is left behind (letGo): the session and
// its recording end without them.
func (t *tapped) end(err error) {
	t.ended.Do(func() {
		t.byTap.Store(true)
		timer := t.clk.NewTimer(limitEndWait)
		// Not waited for: a tunnel that takes nothing holds it up.
		go func() { _ = t.up.Close() }()
		told := make(chan struct{})
		go func() {
			defer close(told)
			t.tell(err)
			// Closing the server's side fails a request that waits on its
			// answer, so the turn comes, unless the server doesn't answer
			// the close either. It is let go of whenever it comes.
			t.turn.Lock()
			defer t.turn.Unlock()
			t.finish()
		}()
		select {
		case <-told:
			go func() {
				defer timer.Stop()
				select {
				case <-t.relayed:
				case <-timer.C():
					t.leave()
				}
			}()
		case <-timer.C():
			t.leave()
			go t.finish()
		}
	})
}

// leave has bridge end the session without waiting for its channels.
func (t *tapped) leave() {
	if t.letGo != nil {
		close(t.letGo)
	}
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
	if w.t.over.Load() {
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
	switch {
	case err == nil:
	case w.t.cut():
		w.t.short.Store(true)
	case !w.t.byTap.Load():
		// The user closed their channel. What the server still sends is seen
		// until the session is over.
		return len(p), nil
	}
	return n, err
}

// userInput is the server's side as the user's input is written to it. An
// answer to a join request is taken out first (live.go), without waiting for
// the server.
type userInput struct{ t *tapped }

func (w userInput) Write(p []byte) (int, error) {
	t, in := w.t, p
	if ls := t.live.Load(); ls != nil {
		in = ls.filter(p)
	}
	if len(in) == 0 {
		return len(p), nil
	}
	if err := t.send(context.Background(), in, nil); err != nil {
		if t.cut() {
			t.short.Store(true)
		}
		return 0, err
	}
	return len(p), nil
}

// inputTurn is a lock whose wait can be given up.
type inputTurn struct {
	once sync.Once
	held chan struct{}
}

func (i *inputTurn) lock() chan struct{} {
	i.once.Do(func() { i.held = make(chan struct{}, 1) })
	return i.held
}

// take waits for the turn, and reports whether it has it: a or b, when closed,
// ends the wait.
func (i *inputTurn) take(a, b <-chan struct{}) bool {
	select {
	case i.lock() <- struct{}{}:
		return true
	case <-a:
	case <-b:
	}
	return false
}

func (i *inputTurn) give() { <-i.lock() }

// send passes input to the server, the user's or that of the joiner w, once the
// watch saw it. One is sent at a time, whole: golang.org/x/crypto/ssh keeps one
// packet for all writes to a channel, and what is recorded is in the order
// in which it is sent. A server that doesn't read holds up the others' input,
// which it doesn't read either, but nothing else: no more may wait for a turn
// without a limit. Input isn't sent (io.ErrClosedPipe) once the session is
// ending or over or the connection is cut off, also when that comes while it
// waits for its turn.
//
// A joiner's isn't either once they are gone: ctx ended, as their page or
// connection did, or they left or lost their access, or the user's input
// ended. The first two end the wait too. Whether they are gone is decided once,
// when their turn has come and before anything is recorded: what is recorded
// is then sent, though they leave meanwhile.
func (t *tapped) send(ctx context.Context, p []byte, w *Watcher) error {
	var left <-chan struct{}
	if w != nil {
		left = w.gone
	}
	refused := func() bool {
		return t.byTap.Load() || t.over.Load() || t.cut() || w != nil && (ctx.Err() != nil || w.left() || t.upEOF.Load())
	}
	if refused() {
		return io.ErrClosedPipe
	}
	// It is typed now, whenever its turn comes.
	if ct, ok := t.tap.(connTap); ok && ct.slot != nil {
		ct.slot.Input()
	}
	if !t.input.take(ctx.Done(), left) {
		return io.ErrClosedPipe
	}
	if t.upErr != nil || refused() {
		err := t.upErr
		t.input.give()
		if err == nil {
			err = io.ErrClosedPipe
		}
		return err
	}
	err := t.tap.Input(p)
	if err != nil {
		t.input.give()
		t.end(err)
		return err
	}
	if t.over.Load() {
		// It ended while the input was recorded.
		t.input.give()
		return io.ErrClosedPipe
	}
	_, err = t.up.Write(p)
	t.upErr = err
	t.input.give()
	return err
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

// takeExit returns how the command ended, once, for the watch to see: nil when
// that was taken, the watch ended the session, so that it isn't how the session
// did, or some of the output was dropped. endMu is held.
func (t *tapped) takeExit() *ssh.Request {
	req := t.exit
	t.exit = nil
	if t.byTap.Load() || t.cut() && t.short.Load() {
		return nil
	}
	return req
}

// sawExit has the watch see how the command ended, unless the session's end
// does. It reports whether the user may be told.
func (t *tapped) sawExit() bool {
	t.endMu.Lock()
	req := t.takeExit()
	if req == nil {
		t.endMu.Unlock()
		return false
	}
	// Nobody else holds it: close waits for it only once it is over.
	t.seeing.Lock()
	defer t.seeing.Unlock()
	t.endMu.Unlock()
	return t.request(false)(req)
}

// connOpen reports whether nobody closed the user's connection yet.
func (t *tapped) connOpen() bool {
	ct, ok := t.tap.(connTap)
	return !ok || ct.ss.c.closedBy.Load() == 0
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

// close ends the session. First, under endMu, all about its end is decided:
// that it is over, why, and how its command ended. Then it stops counting. Only
// then comes what can wait for a slow watch: its watchers leave, and how the
// command ended is recorded. The recording's close is last. Nothing that
// happens meanwhile changes how the session ended.
func (t *tapped) close() {
	t.endMu.Lock()
	t.over.Store(true)
	reason, exit := t.endReason(), t.takeExit()
	t.endMu.Unlock()
	if ct, ok := t.tap.(connTap); ok {
		ct.release()
	}
	if t.unbind != nil {
		t.unbind()
	}
	t.endLive()
	// The relay may have taken it before the end, and the watch still look at it.
	t.seeing.Lock()
	defer t.seeing.Unlock()
	if exit != nil {
		_ = t.tap.Request(false, exit.Type, exit.Payload)
	}
	t.tap.Close(reason)
}

// endReason is the side that closed first: the server's, when it ended while
// the rest was open; the connection's, when it was closed, since closing it
// ends both sides of the channel in either order; otherwise the user's.
func (t *tapped) endReason() string {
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
	return reason
}
