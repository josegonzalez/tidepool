package gateway

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/josegonzalez/tidepool/internal/clock"
)

// What a first session's requests may hold while its flow runs: at most
// maxSetup env requests of at most maxEnvBytes in all, one pty-req of
// at most maxPTYBytes, and a window-change of the size RFC 4254 gives
// it. Anything past them is answered false, so a client can't make the
// gateway hold its requests' payloads, each up to SSH's packet size,
// through a long menu or wait.
const (
	maxSetup      = 64
	maxEnvBytes   = 16 << 10
	maxPTYBytes   = 2 << 10
	winchBytes    = 16
	maxQueuedOpen = 4
)

// first is the client's first session channel, held while a route's
// connect flow runs on it (Route.Connect): its requests up to its shell,
// command or subsystem are kept and sent to the server once the hop
// opens, and what the user typed that the flow didn't read goes after.
type first struct {
	ss    *session
	ch    ssh.Channel
	reqs  <-chan *ssh.Request
	extra []byte
	// opened is when the channel opened: its session's longest time
	// counts from it, the menu and the wait for the server included.
	opened time.Time
	// setup are its pty-req and env requests, in order, and start its
	// shell, exec or subsystem request.
	setup []*ssh.Request
	start *ssh.Request
	// winch is the last window-change, written by watch.
	winch []byte
	pty   bool
	term  string
	// envBytes is how many bytes the kept env requests hold.
	envBytes int
	in       *input
	t        *Term

	stop      chan struct{}
	watchDone chan struct{}
	pauseOnce sync.Once
	doneOnce  sync.Once
}

// awaitSession waits for the client's first session channel and its
// shell, exec or subsystem request, within RefusalTimeout. It rejects
// other channels as the proxy does.
func (ss *session) awaitSession(ctx context.Context) (*first, error) {
	s := ss.srv
	timer := s.clock.NewTimer(s.lim.RefusalTimeout)
	defer timer.Stop()
	for {
		var nc ssh.NewChannel
		select {
		case nc = <-ss.chans:
		case <-timer.C():
			return nil, noSession()
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-ss.c.jumpedC():
			// The client opened a ProxyJump first: the connection
			// carries those, and its own route needs nothing more.
			return nil, errJumpOnly
		}
		if nc == nil {
			// The connection closed.
			return nil, context.Canceled
		}
		if nc.ChannelType() != "session" {
			ss.rejectPreHop(ctx, nc, forwardingRefused)
			continue
		}
		if !ss.claimChannel(nc) {
			continue
		}
		ch, reqs, err := nc.Accept()
		if err != nil {
			ss.releaseChannel()
			return nil, err
		}
		f := &first{ss: ss, ch: ch, reqs: reqs, extra: nc.ExtraData(), opened: s.clock.Now(), stop: make(chan struct{}),
			watchDone: make(chan struct{})}
		if err := f.readSetup(ctx, timer); err != nil {
			close(f.watchDone)
			f.done()
			_ = ch.Close()
			return nil, err
		}
		w := ch.Stderr()
		if f.pty {
			// On a terminal stderr shows like stdout, and the flow reads
			// the user's answers.
			w = ch
			f.in = startInput(ch)
		}
		f.t = newTerm(w, f.in, f.pty, f.term, s.clock, s.lim.IdleTimeout)
		go f.watch()
		return f, nil
	}
}

// noSession is the refusal of a connection that opened no session.
func noSession() *Refusal {
	return &Refusal{Code: CodeNoSession, Message: "connect with a shell, a command or a subsystem"}
}

// ptyReq is a pty-req request's payload (RFC 4254 §6.2).
type ptyReq struct {
	Term          string
	Columns, Rows uint32
	Width, Height uint32
	Modes         string
}

// readSetup reads the session's requests up to its shell, exec or
// subsystem request, keeping what the server needs, before timer fires.
func (f *first) readSetup(ctx context.Context, timer clock.Timer) error {
	for {
		var req *ssh.Request
		select {
		case req = <-f.reqs:
		case <-timer.C():
			return noSession()
		case <-ctx.Done():
			return ctx.Err()
		}
		if req == nil {
			return noSession()
		}
		switch req.Type {
		case "pty-req", "env":
			ok := f.keep(req)
			if ok {
				f.setup = append(f.setup, req)
			}
			_ = req.Reply(ok, nil)
		case "window-change":
			ok := len(req.Payload) == winchBytes
			if ok {
				f.winch = req.Payload
			}
			_ = req.Reply(ok, nil)
		case "shell", "exec", "subsystem":
			f.start = req
			_ = req.Reply(true, nil)
			return nil
		default:
			_ = req.Reply(false, nil)
		}
	}
}

// keep reports whether a pty-req or env request may be kept for the
// server, within the bounds above, and notes a pty-req's terminal.
func (f *first) keep(req *ssh.Request) bool {
	if req.Type == "pty-req" {
		var p ptyReq
		if f.pty || len(req.Payload) > maxPTYBytes || ssh.Unmarshal(req.Payload, &p) != nil {
			return false
		}
		f.pty, f.term = true, p.Term
		return true
	}
	n := 0
	for _, r := range f.setup {
		if r.Type == "env" {
			n++
		}
	}
	if n >= maxSetup || f.envBytes+len(req.Payload) > maxEnvBytes {
		return false
	}
	f.envBytes += len(req.Payload)
	return true
}

// watch answers the session's requests while the flow runs, keeping the
// last window size for the server, until pause.
func (f *first) watch() {
	defer close(f.watchDone)
	for {
		select {
		case req, ok := <-f.reqs:
			if !ok {
				return
			}
			kept := req.Type == "window-change" && len(req.Payload) == winchBytes
			if kept {
				f.winch = req.Payload
			}
			_ = req.Reply(kept, nil)
		case <-f.stop:
			return
		}
	}
}

// pause stops watch, so the session's requests go to the server.
func (f *first) pause() {
	f.pauseOnce.Do(func() { close(f.stop) })
	<-f.watchDone
}

// done stops reading the user's input and stops counting the channel.
func (f *first) done() {
	f.doneOnce.Do(func() {
		if f.in != nil {
			f.in.close()
		}
		f.ss.releaseChannel()
	})
}

// refuse tells the user why the session ends: the message on stderr and
// exit status 1.
func (f *first) refuse(msg string) {
	f.pause()
	// A refusal that came with no code of its own, as a server that
	// refused the session, is the hop's.
	f.ss.c.refusal.CompareAndSwap(nil, &Refusal{Code: CodeHopFailed, Message: msg})
	_, _ = io.WriteString(f.ch.Stderr(), "tidepool: "+msg+"\r\n")
	_, _ = f.ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{1}))
	_ = f.ch.Close()
	f.done()
}

// proxy opens the session on the server with the requests the client
// made so far, and proxies it as proxySession does. tap sees those
// requests before the server does, as forward would have shown them,
// and one it refuses ends the session with its message.
func (f *first) proxy(client *ssh.Client, tap SessionTap) {
	f.pause()
	if command, ok := f.ss.moshCommand(f.start.Type, f.start.Payload); ok {
		// A mosh bootstrap starts here, with nothing sent to the server
		// (mosh.go). The user's requests from now on are refused, so
		// none waits on an answer while mosh-server starts.
		go ssh.DiscardRequests(f.reqs)
		var slot *SessionSlot
		if ct, ok := tap.(connTap); ok {
			slot = ct.slot
		}
		f.ss.startMosh(f.ss.ctx, f.ss.target, slot, command, f.ch)
		_ = f.ch.Close()
		f.done()
		tap.Close(EndTarget)
		return
	}
	up, upReqs, err := client.OpenChannel("session", f.extra)
	if err != nil {
		f.refuse("the server refused the session")
		return
	}
	seen := func(typ string, payload []byte) bool {
		err := tap.Request(true, typ, payload)
		if err == nil {
			return true
		}
		_ = up.Close()
		msg := tapMessage
		if r := (&Refusal{}); errors.As(err, &r) {
			msg = r.Message
		}
		tap.Close(EndTarget)
		f.refuse(msg)
		return false
	}
	granted, noPTY := false, false
	for _, r := range f.setup {
		if !seen(r.Type, r.Payload) {
			return
		}
		// The gateway answered these itself; a terminal the server
		// refuses is told, as the session goes on without one.
		ok, err := up.SendRequest(r.Type, r.Type == "pty-req" || r.WantReply, r.Payload)
		if r.Type == "pty-req" && err == nil && !ok {
			noPTY = true
		}
		if r.Type == "pty-req" && err == nil && ok {
			ptyGranted(tap)
			granted = true
		}
	}
	if f.winch != nil {
		if !seen("window-change", f.winch) {
			return
		}
		_, _ = up.SendRequest("window-change", false, f.winch)
	}
	if !seen(f.start.Type, f.start.Payload) {
		return
	}
	if ok, err := up.SendRequest(f.start.Type, true, f.start.Payload); err != nil || !ok {
		_ = up.Close()
		tap.Close(EndTarget)
		f.refuse("the server refused the session")
		return
	}
	defer f.done()
	down := f.ch
	if f.in != nil {
		down = inputChannel{Channel: f.ch, in: f.in}
	}
	var notes []string
	if noPTY {
		notes = append(notes, "the server refused a terminal; the session goes on without one")
	}
	bridge(up, upReqs, down, f.reqs, tap, f.ss.srv.clock, true, f.liveStart(granted), notes...)
}

// inputChannel is a session channel whose input was read for the menu:
// what the menu didn't read comes first.
type inputChannel struct {
	ssh.Channel
	in *input
}

func (c inputChannel) Read(p []byte) (int, error) { return c.in.Read(p) }

// connect waits for the client's first session and runs the route's
// connect flow on it, returning the target to hop to.
func (ss *session) connect(ctx context.Context, r Route) (Target, error) {
	f, err := ss.awaitSession(ctx)
	if err != nil {
		return r.Target, err
	}
	ss.first = f
	flowDone := make(chan struct{})
	defer close(flowDone)
	ss.chans = ss.hold(ctx, ss.chans, flowDone)
	t, err := r.Connect(ctx, f.t)
	if err != nil && t.Agent.ID == "" {
		t = r.Target
	}
	return t, err
}

// hold reads the connection's channels while the connect flow runs, so
// the client's opens don't stall the connection: other channels are
// rejected as the proxy does, and up to maxQueuedOpen sessions wait for
// the server, past which they're rejected. Once flowDone is closed the
// channels it returns are the connection's, in order.
func (ss *session) hold(ctx context.Context, in <-chan ssh.NewChannel, flowDone <-chan struct{}) <-chan ssh.NewChannel {
	out := make(chan ssh.NewChannel, maxQueuedOpen)
	gone := make(chan struct{})
	ss.c.onClose(func() { close(gone) })
	go func() {
		defer close(out)
		for nc := range in {
			select {
			case <-flowDone:
				select {
				case out <- nc:
				case <-gone:
					_ = nc.Reject(ssh.ConnectionFailed, "the connection closed")
				}
				continue
			default:
			}
			if nc.ChannelType() != "session" {
				ss.rejectPreHop(ctx, nc, forwardingRefused)
				continue
			}
			select {
			case out <- nc:
			default:
				_ = nc.Reject(ssh.ResourceShortage, "the gateway is still connecting your first session; open more once it's connected")
			}
		}
	}()
	return out
}

// claimChannel counts a session channel against MaxChannels and
// MaxChannelsPerUser, or rejects it.
func (ss *session) claimChannel(nc ssh.NewChannel) bool {
	s := ss.srv
	if int(ss.c.channels.Add(1)) > s.lim.MaxChannels {
		ss.c.channels.Add(-1)
		_ = nc.Reject(ssh.ResourceShortage, fmt.Sprintf("at most %d sessions are allowed on one connection", s.lim.MaxChannels))
		return false
	}
	if !s.openChannel(ss.c) {
		ss.c.channels.Add(-1)
		_ = nc.Reject(ssh.ResourceShortage, fmt.Sprintf("at most %d sessions are allowed at once over all your connections",
			s.lim.MaxChannelsPerUser))
		return false
	}
	return true
}

// releaseChannel stops counting a channel claimChannel counted.
func (ss *session) releaseChannel() {
	ss.c.channels.Add(-1)
	ss.srv.closeChannel(ss.c)
}

// liveStart is the session as it goes live (live.go): a shell or a
// command with a terminal the server granted, at the size the user
// last asked for; nil for any other.
func (f *first) liveStart(granted bool) *liveStart {
	if !granted || f.start.Type == "subsystem" {
		return nil
	}
	ls := &liveStart{}
	for _, r := range f.setup {
		var p ptyReq
		if r.Type == "pty-req" && ssh.Unmarshal(r.Payload, &p) == nil {
			ls.cols, ls.rows = int(p.Columns), int(p.Rows)
		}
	}
	var w winchReq
	if f.winch != nil && ssh.Unmarshal(f.winch, &w) == nil {
		ls.cols, ls.rows = int(w.Columns), int(w.Rows)
	}
	ls.cols, ls.rows = termSize(ls.cols), termSize(ls.rows)
	return ls
}
