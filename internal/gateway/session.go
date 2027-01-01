package gateway

import (
	"context"
	"errors"
	"fmt"
	"io"
	"iter"
	"log/slog"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/clock"
)

// session is an authenticated connection: its routing, hop and
// channels.
type session struct {
	srv   *Server
	c     *conn
	sconn *ssh.ServerConn
	chans <-chan ssh.NewChannel
	user  auth.User
	keyID string
	fp    string
	// first is the first session, when the route's connect flow ran on
	// it.
	first *first
	// globals holds the connection's global requests until the hop
	// opens (forward.go).
	globals *globals
	// ctx, target and policy are the connection's once it is routed:
	// the target's session policy times its forwarded channels, which
	// forwards counts (forward.go).
	ctx      context.Context
	target   Target
	policy   SessionPolicy
	forwards atomic.Int32
	// remote counts the remote forwards asked for and not refused or
	// canceled, and agent the agent forwarding requests: while one is 0,
	// the server's forwarded or agent channels are refused.
	remote, agent atomic.Int32
	// held are the remote forwards the server granted and that weren't
	// canceled, which keep the server active (§7.7.1).
	held heldForwards
	// jumpTo is the host a ProxyJump's channel named, for its nested
	// connection, which is routed to it rather than by its user name
	// (jump.go).
	jumpTo string
	// routeKnown is closed once the connection's address was routed, and
	// addressed is set then when it names a server or host
	// (setOnTarget). An in-memory connection, which never
	// jumps, has none.
	routeOnce  sync.Once
	routeKnown chan struct{}
	addressed  bool
	// pending is the channel waitJump or awaitFirst read, for the refusal
	// or the hop.
	pending ssh.NewChannel
	// deadline, when set, is when a refused connection closes: waitJump
	// set it, and refuse keeps it.
	deadline time.Time
	// hopFailed is set once the route found a server whose hop failed:
	// its queued forwards are refused as forwards, not as ProxyJumps.
	hopFailed atomic.Bool
}

// toServer are the session requests a user may make of the server. X11
// forwarding is left out; agent forwarding goes on only for a user who
// may forward their agent (tapped.agentAllowed).
var toServer = map[string]bool{
	"pty-req": true, "env": true, "shell": true, "exec": true, "subsystem": true, "window-change": true,
	"signal": true, "break": true, "keepalive@openssh.com": true, reqAgent: true,
}

// toUser are the session requests the server may make of the user.
var toUser = map[string]bool{
	"exit-status": true, "exit-signal": true, "eow@openssh.com": true, "keepalive@openssh.com": true,
}

// forwardingRefused is why channels other than sessions are refused
// before the hop opens, and channelRefused why channels the gateway
// doesn't proxy are refused.
const (
	forwardingRefused = "port forwarding through the Tidepool gateway is not allowed before the server is connected"
	cutRefused        = "the Tidepool gateway is closing this connection"
	channelRefused    = "the Tidepool gateway doesn't proxy this kind of channel"
)

// run routes the connection, opens the hop and proxies channels until
// either side ends.
func (ss *session) run(ctx context.Context) {
	s := ss.srv
	// A start or create on connect is the user's, from their address.
	ctx = audit.WithActor(ctx, audit.Actor{Kind: audit.KindUser, ID: ss.user.ID, Name: ss.user.Username})
	ctx = audit.WithRequest(ctx, audit.Request{ClientIP: ss.c.ip, Pattern: ss.c.pattern()})
	if id, write, ok := parseJoin(ss.sconn.User()); ok && ss.jumpTo == "" && ss.c.via == "" {
		// A join makes no hop (join.go).
		ss.setOnTarget(false)
		ss.join(ctx, id, write)
		return
	}
	r, err := ss.resolve(ctx)
	t := r.Target
	ss.setOnTarget(err == nil && t.Agent.ID != "" && (ss.jumpTo != "" || ss.sconn.User() != ss.user.Username))
	// ProxyJump sends the user name (ssh-config) or the local one, whose
	// route the client may never use: what it does first decides (jump.go).
	jumpOnly := false
	switch {
	case err != nil:
		jumpOnly = errors.As(err, new(*Refusal)) && ss.waitJump(ctx)
	case r.Connect == nil && ss.jumpTo == "" && ss.sconn.User() == ss.user.Username:
		jumpOnly = ss.awaitFirst(ctx)
	}
	if jumpOnly {
		ss.jumpOnly(ctx)
		return
	}
	if err == nil && r.Connect != nil {
		t, err = ss.connect(ctx, r)
		if errors.Is(err, errJumpOnly) {
			ss.jumpOnly(ctx)
			return
		}
		if ss.first != nil {
			// However the session ends, it stops counting against the
			// user's sessions.
			defer ss.first.done()
		}
	}
	if err != nil {
		ss.fail(ctx, t, err, "the gateway couldn't look up the server; try again in a moment")
		return
	}
	ss.routed(ctx, t)
	client, cert, err := s.hop(ctx, ss.c, ss.user, t)
	if err != nil {
		ss.hopFailed.Store(true)
		ss.fail(ctx, t, err, fmt.Sprintf("the gateway couldn't connect to %s %q; try again in a moment", t.kind(), t.Name))
		return
	}
	// A hop that opened just as the connection closed is closed here at
	// once.
	ss.c.onClose(func() { _ = client.Close() })
	if ss.c.setHop(client) {
		s.apart(ss.c, ss.c.cutHost)
	}
	ss.c.hopped.Store(true)
	serial := strconv.FormatUint(cert.Serial, 10)
	details := map[string]any{"login": t.Login, "key_id": ss.keyID, "key_fingerprint": ss.fp, "cert_serial": serial}
	if t.Action != "" {
		details["connect"] = t.Action
	}
	if t.Guest {
		// A server shared with the user (§7.17.1), named with its owner.
		details["shared"], details["owner"] = true, t.Owner
	}
	if h, ok := ss.c.hostOf(); ok && h.own {
		// The user's own account, which the host's agent made (§7.35.3).
		details["own_account"], details["sudo"] = true, h.sudo
	}
	// Let in, or given sudo, by a grant rather than standing access
	// (§7.35.6).
	details = ss.c.connectGrants().details(details)
	if t.Host {
		// The server itself, not its devcontainer (§7.20.3).
		details["host"] = true
	}
	s.audit(ctx, ss.c, &ss.user, auditConnect, t, "", details)
	s.log.Info("gateway: connected", slog.String("user", ss.user.Username), slog.String("server", t.Agent.String()),
		slog.String("login", t.Login), slog.String("client_ip", ss.c.ip), slog.String("cert_serial", serial))
	// The server's side ending, such as its tunnel closing or its
	// agent's certificate being revoked, ends the user's too.
	go func() {
		_ = client.Wait()
		if !ss.c.cut.Load() {
			ss.c.closeBy(byServer)
		}
	}()
	var wg sync.WaitGroup
	ss.serverForwards(ctx, t, &wg)
	ss.globals.serve(func(req *ssh.Request) { ss.globalRequest(ctx, client, t, req) })
	if ss.first != nil {
		wg.Go(func() {
			slot, err := ss.openSlot(ctx, t, ss.first.opened)
			if err != nil {
				if r := (&Refusal{}); errors.As(err, &r) {
					ss.c.refusal.CompareAndSwap(nil, r)
				}
				ss.first.refuse(slotMessage(err))
				return
			}
			defer slot.Close()
			used := ss.c.use()
			defer used()
			ss.first.proxy(client, ss.openTap(ctx, t, slot, used))
		})
	}
	for {
		nc, ok := ss.nextChannel()
		if !ok {
			break
		}
		if why := ss.c.refusesNew(); why != "" {
			_ = nc.Reject(ssh.Prohibited, why)
			continue
		}
		if ss.forwardChannel(ctx, client, t, nc, &wg) {
			continue
		}
		if nc.ChannelType() != "session" {
			_ = nc.Reject(ssh.Prohibited, channelRefused)
			continue
		}
		if !ss.claimChannel(nc) {
			continue
		}
		opened, done := s.clock.Now(), ss.c.use()
		wg.Go(func() {
			defer done()
			defer ss.releaseChannel()
			// Every session counts against its user's session limit
			// and ends at its target's longest session (sessions.go).
			slot, err := ss.openSlot(ctx, t, opened)
			if err != nil {
				if r := (&Refusal{}); errors.As(err, &r) {
					ss.c.refusal.CompareAndSwap(nil, r)
				}
				_ = nc.Reject(ssh.ResourceShortage, slotMessage(err))
				return
			}
			defer slot.Close()
			proxySession(client, nc, ss.openTap(ctx, t, slot, done), ss.srv.clock)
		})
	}
	ss.c.closeBy(byUser)
	wg.Wait()
	ss.held.end(s, t)
	s.log.Info("gateway: disconnected", slog.String("user", ss.user.Username), slog.String("server", t.Agent.String()),
		slog.String("client_ip", ss.c.ip))
}

// fail refuses the connection for err, which routing or the hop
// returned, or audits it as closed when it closed meanwhile, which
// canceled them. A Refusal of their own is kept.
func (ss *session) fail(ctx context.Context, t Target, err error, msg string) {
	r := &Refusal{}
	if !errors.As(err, &r) && ctx.Err() != nil {
		if !errors.Is(err, context.Canceled) {
			// A failure of its own that came as the connection closed,
			// such as a host key that doesn't match.
			ss.srv.log.Warn("gateway: "+msg, slog.String("user", ss.user.Username), slog.String("server", t.Agent.String()),
				slog.String("error", err.Error()))
		}
		ss.closed(ctx, t)
		return
	}
	ss.refuse(ctx, t, ss.refusal(t, err, msg))
}

// closed audits the session's connection as closed before its hop
// opened.
func (ss *session) closed(ctx context.Context, t Target) {
	if ss.pending != nil {
		_ = ss.pending.Reject(ssh.ConnectionFailed, "the connection closed")
		ss.pending = nil
	}
	ss.srv.auditClosed(ctx, ss.c, &ss.user, t, ss.address(), ss.fp)
}

// resolve finds the connection's route: the host a ProxyJump named for
// its nested connection, and otherwise the server its user name names.
func (ss *session) resolve(ctx context.Context) (Route, error) {
	if ss.jumpTo == "" {
		r, err := ss.srv.o.Resolve(ctx, ss.user, ss.sconn.User())
		if ss.c.hostID != "" {
			return onlyHost(ss.c.hostID, r, err)
		}
		return r, err
	}
	r, found, err := ss.srv.o.Jump(ctx, ss.user, ss.jumpTo)
	if err == nil && !found {
		// It is gone since its channel opened.
		err = &Refusal{Code: CodeNoServer, Message: jumpNoServer(ss.jumpTo)}
	}
	if login := ss.sconn.User(); slices.Contains(r.logins, login) {
		// `ssh -J gateway deploy@db-1`: the SSH user name is one of the
		// user's logins on the registered host. Any other may be the local
		// user name, which ssh sends by itself.
		r = Route{Target: r.Target}
		r.Target.Login = login
	}
	return r, err
}

// address is the server name the connection asked for, for the audit
// log.
func (ss *session) address() string {
	if ss.jumpTo != "" {
		return ss.jumpTo
	}
	return ss.sconn.User()
}

// refusal is err as a Refusal: its own, or one saying what failed, whose
// cause is logged.
func (ss *session) refusal(t Target, err error, msg string) *Refusal {
	r := &Refusal{}
	if errors.As(err, &r) {
		return r
	}
	ss.srv.log.Warn("gateway: "+msg, slog.String("user", ss.user.Username), slog.String("server", t.Agent.String()),
		slog.String("error", err.Error()))
	return &Refusal{Code: CodeHopFailed, Message: msg}
}

// refuse audits r and tells the user: on the first session channel, the
// message on stderr and exit status 1, once the client asks for a shell,
// a command or a subsystem; other channels are refused with it. The
// connection ends when the client ends it after reading the refusal, so
// the client doesn't see the socket reset under its own close, or after
// RefusalTimeout.
func (ss *session) refuse(ctx context.Context, t Target, r *Refusal) {
	s := ss.srv
	ss.setOnTarget(false)
	ss.c.refusal.CompareAndSwap(nil, r)
	if ss.globals != nil {
		ss.globals.serve(refuseGlobal)
	}
	s.audit(ctx, ss.c, &ss.user, auditRefuse, t, r.Code, map[string]any{"requested": requested(ss.address()),
		"key_fingerprint": ss.fp})
	s.log.Info("gateway: refused", slog.String("user", ss.user.Username), slog.String("code", r.Code),
		slog.String("client_ip", ss.c.ip))
	// A connection that carries ProxyJumps stays open for them once its
	// own route is refused.
	defer func() {
		if ss.hasJumped() {
			ss.jumpOnly(ctx)
		}
	}()
	if r.Code == CodeNoSession {
		// It waited RefusalTimeout for a session already.
		return
	}
	wait := s.lim.RefusalTimeout
	if !ss.deadline.IsZero() {
		// waitJump waited part of it already.
		wait = ss.deadline.Sub(s.clock.Now())
		if wait <= 0 && ss.pending == nil {
			return
		}
	}
	timer := s.clock.AfterFunc(wait, func() {
		if !ss.hasJumped() {
			ss.c.close()
		}
	})
	defer timer.Stop()
	told := false
	if ss.first != nil {
		// The first session is open already: the refusal goes there.
		ss.first.refuse(r.Message)
		told = true
	}
channels:
	for {
		nc, ok := ss.nextChannel()
		if !ok {
			return
		}
		if told || nc.ChannelType() != "session" {
			ss.rejectPreHop(ctx, nc, r.Message)
			continue
		}
		ch, reqs, err := nc.Accept()
		if err != nil {
			return
		}
		for req := range reqs {
			switch req.Type {
			case "shell", "exec", "subsystem":
				_ = req.Reply(true, nil)
				_, _ = io.WriteString(ch.Stderr(), "tidepool: "+r.Message+"\r\n")
				_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{1}))
				_ = ch.Close()
				go ssh.DiscardRequests(reqs)
				// Wait for the client to end the connection.
				told = true
				continue channels
			default:
				_ = req.Reply(req.Type == "pty-req" || req.Type == "env" || req.Type == "window-change", nil)
			}
		}
		return
	}
}

// maxRequested is the most bytes of a requested server name audited.
const maxRequested = 128

// requested is the server name a client asked for, cut to maxRequested
// bytes for the audit log.
func requested(name string) string {
	if len(name) <= maxRequested {
		return name
	}
	return strings.ToValidUTF8(name[:maxRequested], "")
}

// proxySession proxies one session channel to a session of its own on
// the server: data both ways, the server's stderr, and the requests
// toServer and toUser allow, with tap seeing all of it.
func proxySession(client *ssh.Client, nc ssh.NewChannel, tap SessionTap, clk clock.Clock) {
	up, upReqs, err := client.OpenChannel("session", nc.ExtraData())
	if err != nil {
		reason, msg := ssh.ConnectionFailed, "the server refused the session"
		var oe *ssh.OpenChannelError
		if errors.As(err, &oe) {
			reason, msg = oe.Reason, oe.Message
		}
		_ = nc.Reject(reason, msg)
		return
	}
	down, downReqs, err := nc.Accept()
	if err != nil {
		_ = up.Close()
		return
	}
	bridge(up, upReqs, down, downReqs, tap, clk, false, nil)
}

// bridge relays an open session between the server's channel (up) and
// the user's (down), with tap seeing all of it; started is set when the
// session's shell, command or subsystem already started, and live when
// that was a shell or a command with a terminal, which goes live. The
// watch is told that the session ended once both channels did, when an end
// stops waiting for them (tapped.end), or limitEndWait after the user's closed:
// a server may not answer that for as long as the command runs. bridge returns
// only once they did, at the latest as their connections close: until then the
// channel counts against the user's. The user is given notes first.
func bridge(up ssh.Channel, upReqs <-chan *ssh.Request, down ssh.Channel, downReqs <-chan *ssh.Request, tap SessionTap, clk clock.Clock,
	started bool, live *liveStart, notes ...string) {
	t := &tapped{tap: tap, down: newUserChannel(down), up: up, clk: clk, started: started, relayed: make(chan struct{}), letGo: make(chan struct{})}
	t.bind()
	for _, n := range notes {
		t.notice(n)
	}
	if live != nil {
		t.pty, t.cols, t.rows = true, live.cols, live.rows
		t.goLive(live.cols, live.rows)
	}
	fromUser := readRequests(downReqs)
	go func() {
		defer close(t.relayed)
		t.relay(upReqs, fromUser)
	}()
	select {
	case <-t.relayed:
	case <-t.letGo:
	case <-fromUser.gone:
		if !holdEither(t.relayed, t.letGo, limitEndWait, clk) {
			t.userGone.Store(true)
			// The server is told even while a request waits for its answer. Not
			// waited for: a tunnel that takes nothing holds it up.
			go func() { _ = up.Close() }()
		}
	}
	t.close()
	<-t.relayed
}

// relay relays the session until both of its channels ended.
func (t *tapped) relay(upReqs <-chan *ssh.Request, downReqs *requests) {
	up, down, tap, clk := t.up, t.down, t.tap, t.clk
	var data sync.WaitGroup
	data.Go(func() { _, _ = io.Copy(tapWriter{t, down, tap.Output}, up) })
	stderr := tap.Output
	if st, ok := tap.(StderrTap); ok {
		stderr = st.Stderr
	}
	data.Go(func() { _, _ = io.Copy(tapWriter{t, down.Stderr(), stderr}, up.Stderr()) })
	// The end of the server's output is passed on once both of its
	// streams have ended; the channel's EOF can't race a write. It waits
	// for the exit status, which usually follows: a client whose input
	// ended too, as one on a shared connection, closes its channel at the
	// end of the output, and nothing can be sent on it after. When the
	// input is over by then, that wait starts once the server was told: its
	// command may not exit before. That takes inputWait at most for the
	// requests before it, and gets as long to be written.
	exited, held := make(chan struct{}), make(chan struct{})
	exit := sync.OnceFunc(func() { close(exited) })
	// inputOver is closed once the user's input ended, and inputEnded once
	// that was passed on.
	inputOver, inputEnded := downReqs.over, make(chan struct{})
	go func() {
		data.Wait()
		holdEither(exited, inputOver, exitWait, clk)
		select {
		case <-inputOver:
			holdEither(exited, inputEnded, 2*inputWait, clk)
			holdEnd(exited, exitWait, clk)
		default:
		}
		close(held)
		t.waitTold()
		_, _ = t.endOutput()
	}()
	// The user's input, its end above all, waits until the server started
	// the shell, command or subsystem, or the user's requests ended: sshd
	// ignores what comes before, and a command whose input ends at once
	// would wait for the end for good.
	begun := make(chan struct{})
	begin := sync.OnceFunc(func() { close(begun) })
	if t.started {
		begin()
	}
	// Requests come apart from the input, so its end waits for those the
	// user sent before it: a command that ends with its input would never
	// get them, such as a signal.
	sent := make(chan struct{})
	passed := sync.OnceFunc(func() { close(sent) })
	go func() {
		defer close(inputEnded)
		<-begun
		_, _ = io.Copy(userInput{t}, down)
		t.upEOF.Store(true)
		close(inputOver)
		holdEnd(sent, inputWait, clk)
		// The end can't race a joiner's input: it comes after what is being
		// written, and nothing is written after it.
		t.input.take(nil, nil)
		ending := t.byTap.Load()
		t.input.give()
		if !ending {
			_ = up.CloseWrite()
		}
	}()
	// A request from the user holds turn from when it arrives until it
	// is answered, so an answer the server gave is relayed before the
	// exit status that followed it, and before the channel closes.
	fromUser := t.request(true)
	go func() {
		t.forward(requestsOf(downReqs.next, passed), up, toServer, nil, func(req *ssh.Request) bool {
			if t.byTap.Load() {
				// The session is ending: nothing more starts in it.
				if req.WantReply {
					_ = req.Reply(false, nil)
				}
				return false
			}
			return fromUser(req)
		}, func(req *ssh.Request, granted bool) {
			t.answered(req, granted)
			if granted && startRequests[req.Type] {
				begin()
			}
		}, true)
		t.userGone.Store(true)
		select {
		case <-begun:
			// What the user sent before they closed the channel is
			// still the command's to read.
			holdEnd(inputEnded, inputWait, clk)
		default:
		}
		_ = up.Close()
		begin()
	}()
	// The exit status follows the output that came before it. A request
	// from the server that waits for the user's answer, such as a
	// keepalive, doesn't hold turn: the user's own requests, queued
	// ahead of that answer, must keep moving for it to arrive.
	open := false
	fromServer := t.request(false)
	t.forward(requestsOf(upReqs, func() {}), down, toUser, func(req *ssh.Request) {
		t.endMu.Lock()
		// Once the session is over, nobody takes it any more.
		t.exit = req
		t.endMu.Unlock()
		data.Wait()
		open = t.connOpen()
	}, func(req *ssh.Request) bool {
		if !isExit(req.Type) {
			return fromServer(req)
		}
		return t.sawExit()
	}, func(req *ssh.Request, sent bool) {
		if isExit(req.Type) {
			if open {
				t.targetEnded(sent)
			}
			exit()
		}
	}, false)
	// The server's side closed: no status follows.
	undecided := false
	if t.connOpen() && !t.targetFirst.Load() && !t.userGone.Load() {
		if t.upEOF.Load() {
			data.Wait()
			t.waitTold()
			sent, now := t.endOutput()
			if undecided = !now; now {
				t.targetEnded(sent)
			}
		} else {
			// Nothing of the user's ended it.
			t.targetEnded(true)
		}
	}
	exit()
	<-held
	t.waitTold()
	// An end under way finishes first, its exit status included, and
	// none starts after.
	t.ended.Do(func() {})
	t.turn.Lock()
	err := down.Close()
	t.turn.Unlock()
	if undecided {
		t.targetEnded(err == nil)
	}
}

// exitWait is how long the end of a session's output waits for the exit
// status, from when the end of the input was passed on if the input was over
// by then. The user of a command that closes its output and runs on sees
// the end of the output that much later: at most exitWait until the input
// ends, 2*inputWait until that was passed on, and exitWait again.
const exitWait = time.Second

// inputWait is how long the close of the user's channel waits for the
// input before it to reach the server, whose command may not read it, and
// the end of the input for the requests before it, which the server may not
// answer.
const inputWait = time.Second

// holdEnd waits until done is closed, for limit at most.
func holdEnd(done <-chan struct{}, limit time.Duration, clk clock.Clock) {
	holdEither(done, nil, limit, clk)
}

// holdEither waits until a or b is closed, for limit at most, and reports
// whether one was.
func holdEither(a, b <-chan struct{}, limit time.Duration, clk clock.Clock) bool {
	timer := clk.NewTimer(limit)
	defer timer.Stop()
	select {
	case <-a:
	case <-b:
	case <-timer.C():
		return false
	}
	return true
}

// isExit reports whether a request from the server says how the session's
// command ended.
func isExit(typ string) bool { return typ == "exit-status" || typ == "exit-signal" }

// forward sends the requests allowed names from reqs to dst, with dst's
// answers, and refuses the rest, each holding turn; one that wants an
// answer holds it only when holdAnswers is set. before, when set, runs
// before an exit status or signal is sent on; see sees each allowed
// request first, and false drops it (see answers it); answered, when
// set, learns whether dst granted it (one that wants no answer is taken
// as granted once sent). Once the session is over, none is seen or sent: it can
// end while one waits for the output, its turn or the watch.
func (t *tapped) forward(reqs iter.Seq[*ssh.Request], dst ssh.Channel, allowed map[string]bool, before func(*ssh.Request), see func(*ssh.Request) bool,
	answered func(*ssh.Request, bool), holdAnswers bool) {
	for req := range reqs {
		if !allowed[req.Type] {
			if req.WantReply {
				_ = req.Reply(false, nil)
			}
			continue
		}
		if before != nil && isExit(req.Type) {
			before(req)
		}
		if !t.over.Load() && !see(req) {
			continue
		}
		hold := holdAnswers || !req.WantReply
		if hold {
			t.turn.Lock()
		}
		if t.over.Load() {
			if req.WantReply {
				_ = req.Reply(false, nil)
			}
			if hold {
				t.turn.Unlock()
			}
			continue
		}
		if ct, ok := t.tap.(connTap); ok && req.Type == reqAgent {
			// It counts as asked for from here until the server refuses it:
			// the server may open its channel before its answer is read.
			ct.ss.agent.Add(1)
		}
		ok, err := dst.SendRequest(req.Type, req.WantReply, req.Payload)
		if req.WantReply {
			_ = req.Reply(ok && err == nil, nil)
		}
		if answered != nil {
			answered(req, err == nil && (ok || !req.WantReply))
		}
		if hold {
			t.turn.Unlock()
		}
	}
}
