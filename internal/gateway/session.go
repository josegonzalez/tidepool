package gateway

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"golang.org/x/crypto/ssh"

	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/auth"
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
	// serverLeft is set when the server's connection ended, and
	// userLeft when the user's ended before it, so a session that ends
	// with them names the side that left (tap.go).
	serverLeft, userLeft atomic.Bool
}

// toServer are the session requests a user may make of the server. X11
// and agent forwarding are left out: the user's agent never reaches the
// server.
var toServer = map[string]bool{
	"pty-req": true, "env": true, "shell": true, "exec": true, "subsystem": true, "window-change": true,
	"signal": true, "break": true, "keepalive@openssh.com": true,
}

// toUser are the session requests the server may make of the user.
var toUser = map[string]bool{
	"exit-status": true, "exit-signal": true, "eow@openssh.com": true, "keepalive@openssh.com": true,
}

// forwardingRefused is why channels other than sessions are refused.
// M6.6 allows port forwarding per permission set (§7.11.4).
const forwardingRefused = "port forwarding through the Tidepool gateway is not allowed"

// run routes the connection, opens the hop and proxies channels until
// either side ends.
func (ss *session) run(ctx context.Context) {
	s := ss.srv
	// A start or create on connect is the user's, from their address.
	ctx = audit.WithActor(ctx, audit.Actor{Kind: audit.KindUser, ID: ss.user.ID, Name: ss.user.Username})
	ctx = audit.WithRequest(ctx, audit.Request{ClientIP: ss.c.ip, Pattern: "ssh"})
	r, err := s.o.Resolve(ctx, ss.user, ss.sconn.User())
	t := r.Target
	if err == nil && r.Connect != nil {
		t, err = ss.connect(ctx, r)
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
	client, cert, err := s.hop(ctx, ss.c, ss.user, t)
	if err != nil {
		ss.fail(ctx, t, err, fmt.Sprintf("the gateway couldn't connect to server %q; try again in a moment", t.Name))
		return
	}
	// A hop that opened just as the connection closed is closed here at
	// once.
	ss.c.onClose(func() { _ = client.Close() })
	serial := strconv.FormatUint(cert.Serial, 10)
	details := map[string]any{"login": t.Login, "key_id": ss.keyID, "key_fingerprint": ss.fp, "cert_serial": serial}
	if t.Action != "" {
		details["connect"] = t.Action
	}
	s.audit(ctx, ss.c, &ss.user, auditConnect, t, "", details)
	s.log.Info("gateway: connected", slog.String("user", ss.user.Username), slog.String("server", t.Agent.String()),
		slog.String("login", t.Login), slog.String("client_ip", ss.c.ip), slog.String("cert_serial", serial))
	// The server's side ending, such as its tunnel closing or its
	// agent's certificate being revoked, ends the user's too.
	go func() {
		_ = client.Wait()
		ss.serverLeft.Store(true)
		ss.c.close()
	}()
	var wg sync.WaitGroup
	if ss.first != nil {
		wg.Go(func() { ss.first.proxy(client, ss.openTap(ctx, t)) })
	}
	for nc := range ss.chans {
		if nc.ChannelType() != "session" {
			_ = nc.Reject(ssh.Prohibited, forwardingRefused)
			continue
		}
		if !ss.claimChannel(nc) {
			continue
		}
		wg.Go(func() {
			defer ss.releaseChannel()
			proxySession(client, nc, ss.openTap(ctx, t))
		})
	}
	if !ss.serverLeft.Load() {
		ss.userLeft.Store(true)
	}
	ss.c.close()
	wg.Wait()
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
	ss.srv.auditClosed(ctx, ss.c, &ss.user, t, ss.sconn.User(), ss.fp)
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
	s.audit(ctx, ss.c, &ss.user, auditRefuse, t, r.Code, map[string]any{"requested": requested(ss.sconn.User()),
		"key_fingerprint": ss.fp})
	s.log.Info("gateway: refused", slog.String("user", ss.user.Username), slog.String("code", r.Code),
		slog.String("client_ip", ss.c.ip))
	if r.Code == CodeNoSession {
		// It waited RefusalTimeout for a session already.
		return
	}
	timer := s.clock.AfterFunc(s.lim.RefusalTimeout, ss.c.close)
	defer timer.Stop()
	told := false
	if ss.first != nil {
		// The first session is open already: the refusal goes there.
		ss.first.refuse(r.Message)
		told = true
	}
channels:
	for nc := range ss.chans {
		if told || nc.ChannelType() != "session" {
			_ = nc.Reject(ssh.Prohibited, r.Message)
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
func proxySession(client *ssh.Client, nc ssh.NewChannel, tap SessionTap) {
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
	bridge(up, upReqs, down, downReqs, tap)
}

// bridge relays an open session between the server's channel (up) and
// the user's (down), with tap seeing all of it.
func bridge(up ssh.Channel, upReqs <-chan *ssh.Request, down ssh.Channel, downReqs <-chan *ssh.Request, tap SessionTap) {
	t := &tapped{tap: tap, down: down, up: up}
	defer t.close()
	var data sync.WaitGroup
	data.Go(func() { _, _ = io.Copy(tapWriter{t, down, tap.Output}, up) })
	data.Go(func() { _, _ = io.Copy(tapWriter{t, down.Stderr(), tap.Output}, up.Stderr()) })
	// The end of the server's output is passed on once both of its
	// streams have ended; the channel's EOF can't race a write.
	go func() {
		data.Wait()
		_ = down.CloseWrite()
	}()
	go func() {
		_, _ = io.Copy(up, tapReader{t, down})
		_ = up.CloseWrite()
	}()
	// A request from the user holds turn from when it arrives until it
	// is answered, so an answer the server gave is relayed before the
	// exit status that followed it, and before the channel closes.
	var turn sync.Mutex
	go func() {
		forward(downReqs, up, toServer, nil, t.request(true), &turn, true)
		t.first.CompareAndSwap(0, 1)
		_ = up.Close()
	}()
	// The exit status follows the output that came before it. A request
	// from the server that waits for the user's answer, such as a
	// keepalive, doesn't hold turn: the user's own requests, queued
	// ahead of that answer, must keep moving for it to arrive.
	forward(upReqs, down, toUser, data.Wait, t.request(false), &turn, false)
	t.first.CompareAndSwap(0, 2)
	data.Wait()
	turn.Lock()
	_ = down.Close()
	turn.Unlock()
}

// forward sends the requests allowed names from reqs to dst, with dst's
// answers, and refuses the rest, each holding turn; one that wants an
// answer holds it only when holdAnswers is set. before, when set, runs
// before an exit status or signal is sent on; see sees each allowed
// request first, and false drops it (see answers it).
func forward(reqs <-chan *ssh.Request, dst ssh.Channel, allowed map[string]bool, before func(), see func(*ssh.Request) bool,
	turn *sync.Mutex, holdAnswers bool) {
	for req := range reqs {
		if !allowed[req.Type] {
			if req.WantReply {
				_ = req.Reply(false, nil)
			}
			continue
		}
		if before != nil && (req.Type == "exit-status" || req.Type == "exit-signal") {
			before()
		}
		if !see(req) {
			continue
		}
		hold := holdAnswers || !req.WantReply
		if hold {
			turn.Lock()
		}
		ok, err := dst.SendRequest(req.Type, req.WantReply, req.Payload)
		if req.WantReply {
			_ = req.Reply(ok && err == nil, nil)
		}
		if hold {
			turn.Unlock()
		}
	}
}
