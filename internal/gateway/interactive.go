package gateway

import (
	"context"
	"fmt"
	"io"
	"sync"

	"golang.org/x/crypto/ssh"

	"github.com/josegonzalez/tidepool/internal/clock"
)

// maxSetup is the most pty-req and env requests kept from a first
// session for its server.
const maxSetup = 64

// first is the client's first session channel, held while a route's
// connect flow runs on it (Route.Connect): its requests up to its shell,
// command or subsystem are kept and sent to the server once the hop
// opens, and what the user typed that the flow didn't read goes after.
type first struct {
	ss    *session
	ch    ssh.Channel
	reqs  <-chan *ssh.Request
	extra []byte
	// setup are its pty-req and env requests, in order, and start its
	// shell, exec or subsystem request.
	setup []*ssh.Request
	start *ssh.Request
	// winch is the last window-change, written by watch.
	winch []byte
	pty   bool
	term  string
	in    *input
	t     *Term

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
		}
		if nc == nil {
			// The connection closed.
			return nil, context.Canceled
		}
		if nc.ChannelType() != "session" {
			_ = nc.Reject(ssh.Prohibited, forwardingRefused)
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
		f := &first{ss: ss, ch: ch, reqs: reqs, extra: nc.ExtraData(), stop: make(chan struct{}), watchDone: make(chan struct{})}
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
			ok := len(f.setup) < maxSetup
			if req.Type == "pty-req" {
				var p ptyReq
				if ssh.Unmarshal(req.Payload, &p) == nil {
					f.pty, f.term = true, p.Term
				} else {
					ok = false
				}
			}
			if ok {
				f.setup = append(f.setup, req)
			}
			_ = req.Reply(ok, nil)
		case "window-change":
			f.winch = req.Payload
			_ = req.Reply(true, nil)
		case "shell", "exec", "subsystem":
			f.start = req
			_ = req.Reply(true, nil)
			return nil
		default:
			_ = req.Reply(false, nil)
		}
	}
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
			if req.Type == "window-change" {
				f.winch = req.Payload
			}
			_ = req.Reply(req.Type == "window-change", nil)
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
	_, _ = io.WriteString(f.ch.Stderr(), "tidepool: "+msg+"\r\n")
	_, _ = f.ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{1}))
	_ = f.ch.Close()
	f.done()
}

// proxy opens the session on the server with the requests the client
// made so far, and proxies it as proxySession does.
func (f *first) proxy(client *ssh.Client) {
	f.pause()
	up, upReqs, err := client.OpenChannel("session", f.extra)
	if err != nil {
		f.refuse("the server refused the session")
		return
	}
	for _, r := range f.setup {
		_, _ = up.SendRequest(r.Type, r.WantReply, r.Payload)
	}
	if f.winch != nil {
		_, _ = up.SendRequest("window-change", false, f.winch)
	}
	if ok, err := up.SendRequest(f.start.Type, true, f.start.Payload); err != nil || !ok {
		_ = up.Close()
		f.refuse("the server refused the session")
		return
	}
	defer f.done()
	down := f.ch
	if f.in != nil {
		down = inputChannel{Channel: f.ch, in: f.in}
	}
	bridge(up, upReqs, down, f.reqs)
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
	t, err := r.Connect(ctx, f.t)
	if err != nil && t.Agent.ID == "" {
		t = r.Target
	}
	return t, err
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
