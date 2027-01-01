package gateway

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strconv"
	"sync"
	"sync/atomic"

	"golang.org/x/crypto/ssh"

	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/devcontainer"
	"github.com/josegonzalez/tidepool/internal/tunnel"
)

// Port and agent forwarding (PRD §7.11.4): allowed per permission set,
// port_forwarding for -L, -R and their Unix socket forms, and
// agent_forwarding for -A; admins have both. The hop's certificate
// permits only what the user may do, so the server's sshd refuses the
// rest too. Each forwarded channel is reported to the Tap as metadata
// (its direction, address and bytes), ends at its target's longest
// session, and counts against Limits.MaxForwards rather than the session
// limits.

// DefaultMaxForwards is the most forwarded channels a connection has open at
// once, both ways and agent channels included.
const DefaultMaxForwards = 64

// maxQueuedGlobal is the most forwarding requests (-R) held while the
// hop opens; past them they're answered false.
const maxQueuedGlobal = 16

// forwardPerms is what a connection may forward.
type forwardPerms struct {
	port, agent bool
}

// Kinds of forwarded channel, for TapInfo.Forward.
const (
	ForwardPort  = "forward"
	ForwardAgent = "agent"
)

// CodeForwardingNotAllowed is a forward the user's permissions don't
// allow.
const CodeForwardingNotAllowed = "forwarding_not_allowed"

// The channels and requests of forwarding (RFC 4254 §7, OpenSSH's
// PROTOCOL).
const (
	chanDirectTCPIP     = "direct-tcpip"
	chanDirectStream    = "direct-streamlocal@openssh.com"
	chanForwardedTCPIP  = "forwarded-tcpip"
	chanForwardedStream = "forwarded-streamlocal@openssh.com"
	chanAgent           = "auth-agent@openssh.com"
	reqAgent            = "auth-agent-req@openssh.com"
	reqTCPIPForward     = "tcpip-forward"
	reqTCPIPCancel      = "cancel-tcpip-forward"
	reqStreamForward    = "streamlocal-forward@openssh.com"
	reqStreamCancel     = "cancel-streamlocal-forward@openssh.com"
)

// portRefused and agentRefused are why a forward the user may not make
// is refused.
const (
	portRefused  = "port forwarding through the Tidepool gateway needs the port_forwarding permission; ask an admin for it"
	agentRefused = "agent forwarding through the Tidepool gateway needs the agent_forwarding permission; ask an admin for it"
)

// forwarding works out what the user may forward: everything for an
// admin, and what their permission sets allow otherwise. On a server
// shared with them (guest is its id, §7.17.1) it is what their grants
// there allow and nothing of their own sets: ports when a granted set
// has port_forwarding, and never their agent. A failure to read them
// allows nothing.
func (s *Server) forwarding(ctx context.Context, u auth.User, guest string) forwardPerms {
	if u.Role == auth.RoleAdmin {
		return forwardPerms{port: true, agent: true}
	}
	if guest != "" {
		if s.o.Sharing == nil {
			return forwardPerms{}
		}
		acc, err := s.o.Sharing.ServerAccess(ctx, u.ID, guest)
		if err != nil {
			if ctx.Err() == nil {
				s.log.Error("gateway: reading a shared server's access; refusing forwarding", slog.String("user", u.Username),
					slog.String("server", guest), slog.String("error", err.Error()))
			}
			return forwardPerms{}
		}
		return forwardPerms{port: acc.Shared && acc.Permissions.PortForwarding}
	}
	if s.o.Permissions == nil {
		return forwardPerms{}
	}
	p, err := s.o.Permissions(ctx, u.ID)
	if err != nil {
		if ctx.Err() == nil {
			s.log.Error("gateway: reading a user's permissions; refusing forwarding", slog.String("user", u.Username),
				slog.String("error", err.Error()))
		}
		return forwardPerms{}
	}
	return forwardPerms{port: p.PortForwarding, agent: p.AgentForwarding}
}

// routed notes the connection's target, what its user may forward and
// the target's session policy for its forwarded channels, before the
// hop opens. A policy that can't be read is the defaults'; sessions
// read it again and are refused when it still can't be.
func (ss *session) routed(ctx context.Context, t Target) {
	ss.ctx, ss.target = ctx, t
	if t.Guest {
		// Noted before the permissions are read, so a change to the
		// grants from here on is checked against them (AccessChanged).
		ss.c.setGuest(t.Agent.ID)
	}
	ss.routeForwarding(ctx)
	p, err := ss.srv.sessionPolicy(ctx, t)
	if err != nil {
		p = DefaultSessionPolicy()
	}
	ss.policy = p
}

// maxForwardingReads is how often routeForwarding reads a user's
// permissions while their access keeps changing, before it allows
// nothing.
const maxForwardingReads = 3

// routeForwarding notes what the connection's user may forward: nothing
// through the web terminal or mosh, which can't forward, and otherwise what
// forwarding reads, for the user as they are now: they may have been
// demoted since they signed in, as while their server started. An
// access change (AccessChanged) while it reads makes it read again, so
// a permission taken away meanwhile isn't kept.
func (ss *session) routeForwarding(ctx context.Context) {
	c := ss.c
	if c.via != "" {
		c.setPerms(ss.user, forwardPerms{})
		return
	}
	guest := ""
	if ss.target.Guest {
		guest = ss.target.Agent.ID
	}
	for range maxForwardingReads {
		gen := c.accessGen()
		if c.setPermsIf(gen, ss.user, ss.srv.currentForwarding(ctx, ss.user, guest)) {
			return
		}
	}
	c.setPerms(ss.user, forwardPerms{})
}

// certExtensions are the hop certificate's extensions for c: a PTY, and
// the forwarding its user may do. A guest on a shared server (§7.17.1)
// never forwards their agent, an admin included: the server's owner,
// as root there, could use it.
func certExtensions(c *conn, t Target) map[string]string {
	ext := map[string]string{"permit-pty": ""}
	if c.perms().port {
		ext["permit-port-forwarding"] = ""
	}
	if t.Host {
		// The server itself, not its devcontainer (§7.20.3).
		ext[devcontainer.HostExtension] = ""
	}
	if c.perms().agent && !t.Guest {
		ext["permit-agent-forwarding"] = ""
	}
	return ext
}

// refuseForward audits a forward the user may not make, within their
// refusal budget.
func (ss *session) refuseForward(ctx context.Context, t Target, kind string) {
	ss.srv.audit(ctx, ss.c, &ss.user, auditRefuse, t, CodeForwardingNotAllowed, map[string]any{"forward": kind,
		"key_fingerprint": ss.fp})
}

// globals holds a connection's global requests until the hop opens, as
// -R asks for its forwards right after authenticating, then hands them
// to the handler serve gives. Requests other than forwarding, and
// forwards past maxQueuedGlobal, are answered false. The client matches
// answers to its requests in order, so once one is held every request
// waiting for an answer is held behind it, to be answered in its turn.
type globals struct {
	start chan func(*ssh.Request)
	// refuse answers a request false (refuseGlobal).
	refuse func(*ssh.Request)
	// held is closed once a forwarding request is held for the hop.
	held     chan struct{}
	heldOnce sync.Once
}

// maxHeldGlobal is the most global requests held, refused ones included;
// past them the connection's requests aren't read until the hop opens.
const maxHeldGlobal = 256

// heldGlobal is a held global request, which refuse answers false
// rather than handing it on.
type heldGlobal struct {
	req    *ssh.Request
	refuse bool
}

// newGlobals reads reqs until the connection closes.
func newGlobals(reqs <-chan *ssh.Request) *globals {
	g := &globals{start: make(chan func(*ssh.Request), 1), refuse: refuseGlobal, held: make(chan struct{})}
	go g.run(reqs)
	return g
}

func (g *globals) run(reqs <-chan *ssh.Request) {
	var handle func(*ssh.Request)
	var held []heldGlobal
	forwards := 0
	in, start := reqs, g.start
	for {
		select {
		case req, ok := <-in:
			if !ok {
				return
			}
			switch {
			case handle != nil:
				handle(req)
			case isForwardRequest(req.Type) && forwards < maxQueuedGlobal:
				forwards++
				held = append(held, heldGlobal{req: req})
				if g.held != nil {
					g.heldOnce.Do(func() { close(g.held) })
				}
			case !req.WantReply:
				// Nothing waits for its answer.
			case len(held) == 0:
				g.refuse(req)
			default:
				// Its answer waits for those of the requests before it;
				// its payload isn't needed for a refusal.
				req.Payload = nil
				held = append(held, heldGlobal{req: req, refuse: true})
			}
			if len(held) >= maxHeldGlobal {
				in = nil
			}
		case handle = <-start:
			start, in = nil, reqs
			for _, h := range held {
				if h.refuse {
					g.refuse(h.req)
				} else {
					handle(h.req)
				}
			}
			held = nil
		}
	}
}

// serve hands the connection's global requests, held ones first, to
// handle; only the first call counts.
func (g *globals) serve(handle func(*ssh.Request)) {
	select {
	case g.start <- handle:
	default:
	}
}

// refuseGlobal answers a global request false.
func refuseGlobal(req *ssh.Request) {
	if req.WantReply {
		_ = req.Reply(false, nil)
	}
}

// isForwardRequest reports whether a global request asks for a remote
// forward or cancels one.
func isForwardRequest(typ string) bool {
	switch typ {
	case reqTCPIPForward, reqTCPIPCancel, reqStreamForward, reqStreamCancel:
		return true
	}
	return false
}

// globalRequest passes a forwarding request to the server when the user
// may forward ports, and answers others false.
func (ss *session) globalRequest(ctx context.Context, client *ssh.Client, t Target, req *ssh.Request) {
	if !isForwardRequest(req.Type) {
		refuseGlobal(req)
		return
	}
	if ss.c.refusesNew() != "" {
		refuseGlobal(req)
		return
	}
	if !ss.c.perms().port {
		if req.Type == reqTCPIPForward || req.Type == reqStreamForward {
			ss.refuseForward(ctx, t, req.Type)
		}
		refuseGlobal(req)
		return
	}
	asks := req.Type == reqTCPIPForward || req.Type == reqStreamForward
	var tap SessionTap
	if asks && ss.c.onGlass() {
		// Its channels have rows of their own, once they are relayed. This one
		// ends with the handling of the request, and has its answer.
		answer := AnswerUnrecorded
		if !req.WantReply {
			answer = AnswerNotWanted
		}
		if tap = ss.noteForward(ctx, t, req.Type, req.Payload, answer); tap == nil {
			refuseGlobal(req)
			return
		}
		defer tap.Close(EndTarget)
	}
	if asks {
		// It counts as asked for until the server refuses it: the server
		// may open the forward's first channel before its answer is read.
		ss.remote.Add(1)
	}
	ok, payload, err := client.SendRequest(req.Type, req.WantReply, req.Payload)
	granted := err == nil && (ok || !req.WantReply)
	if ft, is := tap.(ForwardTap); is && req.WantReply {
		ft.Answered(forwardAnswer(req.Type, req.Payload, ok, payload, err))
	}
	// The idle timer counts only a forward the server said it granted,
	// before the user hears so.
	switch {
	case asks && !granted:
		ss.remote.Add(-1)
	case asks:
		if ok && err == nil {
			ss.held.add(ss.srv, t)
		}
	case granted:
		release(&ss.remote)
		ss.held.remove(ss.srv, t)
	}
	if req.WantReply {
		_ = ss.srv.reply(req, ok && err == nil, payload)
	}
}

// maxPort is the highest port there is; the protocol has room for more.
const maxPort = 1<<16 - 1

// forwardAnswer is what the server answered to a request for a remote
// forward, and the port that it granted, 0 for a socket and when neither the
// request nor the reply has one that can be.
func forwardAnswer(typ string, asked []byte, ok bool, reply []byte, err error) (string, uint32) {
	switch {
	case err != nil:
		return AnswerNone, 0
	case !ok:
		return AnswerRefused, 0
	case typ != reqTCPIPForward:
		return AnswerGranted, 0
	}
	var want struct {
		Addr string
		Port uint32
	}
	_ = ssh.Unmarshal(asked, &want)
	if want.Port == 0 {
		// It asked for any, and only then the reply names one.
		var got struct{ Port uint32 }
		if ssh.Unmarshal(reply, &got) == nil {
			want.Port = got.Port
		}
	}
	if want.Port > maxPort {
		return AnswerGranted, 0
	}
	return AnswerGranted, want.Port
}

// heldForwards counts a connection's remote forwards the server granted,
// telling Activity of each as a session that opens when it is granted
// and closes when it is canceled or the connection ends.
type heldForwards struct {
	mu   sync.Mutex
	n    int
	done bool
}

// add tells Activity of a granted forward, unless the connection ended.
func (h *heldForwards) add(s *Server, t Target) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.done {
		return
	}
	h.n++
	s.activityOpened(t)
}

// remove tells Activity a forward was canceled, when one is held.
func (h *heldForwards) remove(s *Server, t Target) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.n == 0 {
		return
	}
	h.n--
	s.activityClosed(t)
}

// end tells Activity every held forward closed, as the connection ended.
func (h *heldForwards) end(s *Server, t Target) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.done = true
	for ; h.n > 0; h.n-- {
		s.activityClosed(t)
	}
}

// release takes one off n, unless it is 0.
func release(n *atomic.Int32) {
	for {
		v := n.Load()
		if v <= 0 || n.CompareAndSwap(v, v-1) {
			return
		}
	}
}

// forwardChannel handles a channel the user opened when it is a
// forward, and reports whether it was one: a port forward (-L) goes to
// the server's sshd when the user may forward ports, and is refused
// otherwise.
func (ss *session) forwardChannel(ctx context.Context, client *ssh.Client, t Target, nc ssh.NewChannel, wg *sync.WaitGroup) bool {
	typ := nc.ChannelType()
	if typ != chanDirectTCPIP && typ != chanDirectStream {
		return false
	}
	if !ss.c.perms().port {
		ss.refuseForward(ctx, t, typ)
		_ = nc.Reject(ssh.Prohibited, portRefused)
		return true
	}
	sshd := func() (ssh.Channel, <-chan *ssh.Request, error) { return client.OpenChannel(typ, nc.ExtraData()) }
	open := sshd
	if host, port, ok := ss.containerAddr(t, typ, nc.ExtraData()); ok {
		open = func() (ssh.Channel, <-chan *ssh.Request, error) {
			ch, reqs, err := ss.openContainer(ctx, t, host, port)
			if errors.Is(err, tunnel.ErrNoContainer) {
				return sshd()
			}
			return ch, reqs, err
		}
	}
	wg.Go(func() {
		ss.proxyForward(ctx, t, nc, ForwardPort, forwardCommand(typ, nc.ExtraData()), true, open)
	})
	return true
}

// divertForwards takes the channels the server opens for forwarding
// off the hop's chans, for serverForwards, and passes the rest on to the
// hop's client, which refuses them. ssh.NewClient keeps the forwarded
// channel types for its own Listen, so they must be taken before it.
func divertForwards(c *conn, chans <-chan ssh.NewChannel) <-chan ssh.NewChannel {
	rest := make(chan ssh.NewChannel)
	fwd := make(chan ssh.NewChannel, maxQueuedGlobal)
	c.serverChans = fwd
	go func() {
		defer close(rest)
		defer close(fwd)
		for nc := range chans {
			switch nc.ChannelType() {
			case chanForwardedTCPIP, chanForwardedStream, chanAgent:
				fwd <- nc
			default:
				rest <- nc
			}
		}
	}()
	return rest
}

// serverForwards relays the forwarded channels the server opens toward
// the user, for the remote forwards (-R) and agent (-A) the user may
// have and asked for, until the hop closes, and refuses the rest.
func (ss *session) serverForwards(ctx context.Context, t Target, wg *sync.WaitGroup) {
	in := ss.c.serverChans
	if in == nil {
		return
	}
	wg.Go(func() {
		for nc := range in {
			if why := ss.c.refusesNew(); why != "" {
				_ = nc.Reject(ssh.Prohibited, why)
				continue
			}
			typ := nc.ChannelType()
			kind, ok := ForwardPort, ss.c.perms().port && ss.remote.Load() > 0
			if typ == chanAgent {
				kind, ok = ForwardAgent, ss.c.perms().agent && ss.agent.Load() > 0
			}
			if !ok {
				_ = nc.Reject(ssh.Prohibited, "nothing asked for this channel")
				continue
			}
			wg.Go(func() {
				ss.proxyForward(ctx, t, nc, kind, forwardCommand(typ, nc.ExtraData()), false,
					func() (ssh.Channel, <-chan *ssh.Request, error) {
						return ss.sconn.OpenChannel(typ, nc.ExtraData())
					})
			})
		}
	})
}

// forwardCommand is a forwarded channel's command, for the Tap: its type
// and the address it names, when it names one.
func forwardCommand(typ string, extra []byte) string {
	if addr := forwardAddr(typ, extra); addr != "" {
		return typ + " " + addr
	}
	return typ
}

// forwardAddr is the address a forwarded channel, or a request for a remote
// forward, names: the host and port, or the socket path, it connects to or
// asks the server to listen on.
func forwardAddr(typ string, extra []byte) string {
	switch typ {
	case chanDirectTCPIP, chanForwardedTCPIP:
		var m struct {
			Addr     string
			Port     uint32
			OrigAddr string
			OrigPort uint32
		}
		if ssh.Unmarshal(extra, &m) == nil {
			return net.JoinHostPort(m.Addr, strconv.FormatUint(uint64(m.Port), 10))
		}
	case reqTCPIPForward:
		var m struct {
			Addr string
			Port uint32
		}
		if ssh.Unmarshal(extra, &m) == nil {
			return net.JoinHostPort(m.Addr, strconv.FormatUint(uint64(m.Port), 10))
		}
	case chanDirectStream, chanForwardedStream, reqStreamForward:
		var m struct {
			Path string
			Rest []byte `ssh:"rest"`
		}
		if ssh.Unmarshal(extra, &m) == nil {
			return m.Path
		}
	case chanAgent:
		return ""
	}
	return "?"
}

// forwardUnrecorded is why a forward is refused that noteForward refuses.
const forwardUnrecorded = "this forward can't be recorded, and your access needs it recorded"

// maxNoted is the longest command that noteForward takes. It is more than
// any host name or socket path needs, and less than a session's row keeps.
const maxNoted = 1 << 10

// noteForward has the watch see a forward that the user asks for, by its
// channel's type or its global request's, before sshd gets it: sshd writes
// the addresses of one that it refuses to its log, where a later session
// could run them. It is for break-glass. A nil tap is a refusal, for one
// that the watch can't record, or whose addresses the gateway can't read
// or are too long to be any. answer is TapInfo's.
func (ss *session) noteForward(ctx context.Context, t Target, typ string, payload []byte, answer string) SessionTap {
	command, from := forwardCommand(typ, payload), forwardOrigin(typ, payload)
	// sshd may read what the gateway can't, as it ignores what follows.
	unread := forwardAddr(typ, payload) == "?" || from == "?"
	if from != "" {
		command += " from " + from
	}
	if unread || len(command) > maxNoted {
		ss.refuseForward(ctx, t, typ)
		return nil
	}
	tap := ss.forwardTap(ctx, t, ForwardPort, command, answer)
	if err := tap.Request(true, typ, nil); err != nil {
		tap.Close(EndGateway)
		return nil
	}
	return tap
}

// forwardOrigin is where a channel that the user opens for a forward says
// that its connection came from, "" for others.
func forwardOrigin(typ string, extra []byte) string {
	var addr string
	var port uint32
	switch typ {
	case chanDirectTCPIP:
		var m struct {
			Addr     string
			Port     uint32
			OrigAddr string
			OrigPort uint32
		}
		if ssh.Unmarshal(extra, &m) != nil {
			return "?"
		}
		addr, port = m.OrigAddr, m.OrigPort
	case chanDirectStream:
		var m struct {
			Path     string
			OrigAddr string
			OrigPort uint32
		}
		if ssh.Unmarshal(extra, &m) != nil {
			return "?"
		}
		addr, port = m.OrigAddr, m.OrigPort
	}
	if addr == "" {
		return ""
	}
	return net.JoinHostPort(addr, strconv.FormatUint(uint64(port), 10))
}

// proxyForward relays one forwarded channel: nc, opened by the user when
// fromUser is set and by the server otherwise, to the channel open opens
// on the other side. It counts against Limits.MaxForwards, is reported to the
// Tap as kind with command, and ends at its target's longest session.
func (ss *session) proxyForward(ctx context.Context, t Target, nc ssh.NewChannel, kind, command string, fromUser bool,
	open func() (ssh.Channel, <-chan *ssh.Request, error)) {
	if int(ss.forwards.Add(1)) > ss.srv.lim.MaxForwards {
		ss.forwards.Add(-1)
		_ = nc.Reject(ssh.ResourceShortage, fmt.Sprintf("at most %d forwarded connections are allowed at once on one connection",
			ss.srv.lim.MaxForwards))
		return
	}
	defer ss.forwards.Add(-1)
	used := sync.OnceFunc(ss.c.forwarding())
	defer used()
	var tap SessionTap
	if fromUser && ss.c.onGlass() {
		if tap = ss.noteForward(ctx, t, nc.ChannelType(), nc.ExtraData(), ""); tap == nil {
			_ = nc.Reject(ssh.Prohibited, forwardUnrecorded)
			return
		}
	}
	dst, dstReqs, err := open()
	if err != nil {
		if tap != nil {
			tap.Close(EndTarget)
		}
		reason, msg := ssh.ConnectionFailed, "the other side refused the connection"
		var oe *ssh.OpenChannelError
		if errors.As(err, &oe) {
			reason, msg = oe.Reason, oe.Message
		}
		_ = nc.Reject(reason, msg)
		return
	}
	src, srcReqs, err := nc.Accept()
	if err != nil {
		_ = dst.Close()
		if tap != nil {
			tap.Close(EndClient)
		}
		return
	}
	go ssh.DiscardRequests(dstReqs)
	go ssh.DiscardRequests(srcReqs)
	user, server := src, dst
	if !fromUser {
		user, server = dst, src
	}
	seen := tap != nil
	if !seen {
		tap = ss.forwardTap(ctx, t, kind, command, "")
	}
	f := &forwarded{user: user, server: server, tap: tap, cut: &ss.c.cut, closed: make(chan struct{})}
	if !seen {
		if err := tap.Request(fromUser, nc.ChannelType(), nil); err != nil {
			// The watch can't see it, so it isn't relayed.
			f.close()
			tap.Close(EndGateway)
			return
		}
	}
	slot := ss.forwardSlot(t)
	f.slot = slot
	slot.Start(func(string) {}, func(*Refusal) { f.close() })
	relayed := f.relay(ss.srv.clock)
	reason := f.reason()
	switch ss.c.closedBy.Load() {
	case byGateway:
		reason = EndGateway
	case byServer:
		reason = EndTarget
	case byUser:
		reason = EndClient
	}
	if r := slot.Reason(); r != "" {
		reason = r
	}
	slot.Close()
	tap.Close(reason)
	used()
	// One left behind counts until its channels end.
	<-relayed
}

// forwardSlot is a forwarded channel's timer: the connection's session
// policy, without counting against the user's sessions.
func (ss *session) forwardSlot(t Target) *SessionSlot {
	slot := &SessionSlot{s: ss.srv, p: ss.policy, uncounted: true}
	// A forwarded channel keeps the server active while it is open.
	if ss.srv.activityOpened(t) {
		slot.vm = t.Agent.ID
	}
	return slot
}

// forwardTap is the Tap's watch of a forwarded channel, or of a request for a
// remote forward when answer is set.
func (ss *session) forwardTap(ctx context.Context, t Target, kind, command, answer string) SessionTap {
	if ss.srv.o.Tap == nil {
		return noTap{}
	}
	st := ss.srv.o.Tap.Open(ctx, TapInfo{User: ss.user, Target: t, ClientIP: ss.c.ip, Forward: kind, Command: command, Answer: answer})
	if st == nil {
		return noTap{}
	}
	return st
}

// forwarded is a forwarded channel being relayed.
type forwarded struct {
	user, server ssh.Channel
	tap          SessionTap
	// cut is the connection's: once set, no data passes.
	cut *atomic.Bool
	// slot, when set, is told of the data each way, for the server's
	// idle timer.
	slot *SessionSlot
	once sync.Once
	// closed is closed as close begins.
	closed chan struct{}
	mu     sync.Mutex
	// first is the side whose data ended first, or the gateway's when
	// it closed the channel.
	first string
}

// relay copies data both ways until both end, or for limitEndWait after the
// channel is closed: a side that doesn't read what it was sent, or doesn't
// answer the close, holds it up no longer. The channel it returns is closed
// once neither side is used any more.
func (f *forwarded) relay(clk clock.Clock) <-chan struct{} {
	in, out := f.tap.Input, f.tap.Output
	if f.slot != nil {
		in = func(p []byte) error { f.slot.Input(); return f.tap.Input(p) }
		out = func(p []byte) error { f.slot.output(); return f.tap.Output(p) }
	}
	in, out = f.unlessCut(in), f.unlessCut(out)
	var wg sync.WaitGroup
	wg.Go(func() {
		_, err := io.Copy(f.server, seenReader{f.user, in})
		f.ended(EndClient, err)
		_ = f.server.CloseWrite()
	})
	wg.Go(func() {
		_, err := io.Copy(f.user, seenReader{f.server, out})
		f.ended(EndTarget, err)
		_ = f.user.CloseWrite()
	})
	relayed := make(chan struct{})
	go func() {
		defer close(relayed)
		wg.Wait()
		f.close()
	}()
	select {
	case <-relayed:
		return relayed
	case <-f.closed:
	}
	holdEnd(relayed, limitEndWait, clk)
	return relayed
}

// unlessCut is see, refusing the data once the gateway cut the connection
// off.
func (f *forwarded) unlessCut(see func([]byte) error) func([]byte) error {
	return func(p []byte) error {
		if f.cut.Load() {
			return errTapped
		}
		return see(p)
	}
}

// ended notes the side whose data ended first; a watch's error closes
// the channel.
func (f *forwarded) ended(side string, err error) {
	f.mu.Lock()
	if f.first == "" {
		f.first = side
	}
	f.mu.Unlock()
	if errors.Is(err, errTapped) {
		f.close()
	}
}

func (f *forwarded) reason() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.first
}

// close closes both sides, each apart from the other: a tunnel or a
// connection that takes nothing holds up its own.
func (f *forwarded) close() {
	f.once.Do(func() {
		close(f.closed)
		go func() { _ = f.server.Close() }()
		_ = f.user.Close()
	})
}

// errTapped is a forwarded channel's watch refusing its data.
var errTapped = errors.New("gateway: the watch refused the data")

// seenReader is a forwarded channel's side as it is read: what the
// watch sees on the way to the other side.
type seenReader struct {
	src io.Reader
	see func([]byte) error
}

func (r seenReader) Read(p []byte) (int, error) {
	n, err := r.src.Read(p)
	if n > 0 {
		if terr := r.see(p[:n]); terr != nil {
			return 0, errTapped
		}
	}
	return n, err
}
