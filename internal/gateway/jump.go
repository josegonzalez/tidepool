package gateway

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/josegonzalez/tidepool/internal/auth"
)

// ProxyJump (PRD §7.11.2, §7.11.4): `ssh -J gateway brave-otter` opens a
// direct-tcpip channel to brave-otter:22 on its connection to the
// gateway. A direct-tcpip channel to port 22 of a host that is the name
// or id of one of the user's own servers is a gateway connection, not a
// port forward: the gateway runs an SSH server of its own inside the
// channel, with its own host key, where the key the outer connection
// authenticated with must authenticate again, and serves that nested
// connection as any other, routed to the server the channel names. So it
// needs no port_forwarding, and it counts against the user's connections
// and sessions, follows the connect modes, and is audited and recorded
// like a direct connection. Every other direct-tcpip channel is a port
// forward (forward.go).

// JumpResolver finds the route to the user's server a ProxyJump names.
// found is false when host names none of the user's servers that aren't
// terminated; the channel is then a port forward, and err a lookup that
// failed. A route found may come with a *Refusal, as a Resolver's may.
type JumpResolver func(ctx context.Context, u auth.User, host string) (r Route, found bool, err error)

// CodeJumpKey is a ProxyJump whose nested connection didn't authenticate
// with the key of the connection it came through.
const CodeJumpKey = "jump_key_mismatch"

// jumpDetail marks the audit entries of a nested connection.
const jumpDetail = "proxy_jump"

// jumpOnlyRefused is why a connection that carries ProxyJump connections
// refuses its own channels, and lookupFailed why a ProxyJump is refused
// when its server can't be looked up.
const (
	jumpOnlyRefused = "this connection to the Tidepool gateway carries ProxyJump connections only"
	lookupFailed    = "the gateway couldn't look up the server; try again in a moment"
)

// errJumpOnly ends a connection's own route: its client opened a
// ProxyJump before anything that needed the route.
var errJumpOnly = errors.New("gateway: the connection carries ProxyJump connections only")

// jumpNoServer tells the user a ProxyJump names none of their servers.
func jumpNoServer(host string) string {
	return "you have no server named " + shown(host) + " to jump to; ProxyJump through the Tidepool gateway reaches your own servers by name or id"
}

// directTCPIP is a direct-tcpip channel's extra data (RFC 4254 §7.2).
type directTCPIP struct {
	Addr     string
	Port     uint32
	OrigAddr string
	OrigPort uint32
}

// jumpHost is the host a channel would ProxyJump to: a direct-tcpip
// channel to port 22.
func jumpHost(nc ssh.NewChannel) (string, bool) {
	if nc.ChannelType() != chanDirectTCPIP {
		return "", false
	}
	var m directTCPIP
	if ssh.Unmarshal(nc.ExtraData(), &m) != nil || m.Port != SSHPort {
		return "", false
	}
	return m.Addr, true
}

// jumpsOn reports whether the session's connection may carry ProxyJump
// connections: not an in-memory one, a web terminal's or a mosh
// session's, which never opens one.
func (ss *session) jumpsOn() bool {
	return ss.srv.o.Jump != nil && ss.c.via == ""
}

// jumps takes the ProxyJump channels off in, serving each as a nested
// connection, and returns the rest, in order. It reads in until the
// connection closes.
func (ss *session) jumps(ctx context.Context, in <-chan ssh.NewChannel) <-chan ssh.NewChannel {
	if !ss.jumpsOn() {
		return in
	}
	out := make(chan ssh.NewChannel)
	gone := make(chan struct{})
	ss.c.onClose(func() { close(gone) })
	go func() {
		defer close(out)
		for nc := range in {
			if ss.c.cut.Load() {
				_ = nc.Reject(ssh.Prohibited, cutRefused)
				continue
			}
			if host, ok := jumpHost(nc); ok && ss.jump(ctx, nc, host) {
				continue
			}
			select {
			case out <- nc:
			case <-gone:
				_ = nc.Reject(ssh.ConnectionFailed, "the connection closed")
			}
		}
	}()
	return out
}

// setOnTarget says whether the connection's address routed it to a server
// or host by itself, once that is known, for onTarget.
func (ss *session) setOnTarget(on bool) {
	ss.routeOnce.Do(func() {
		ss.addressed = on
		if ss.routeKnown != nil {
			close(ss.routeKnown)
		}
	})
}

// onTarget reports whether the connection is, or will be, on a server or
// host, waiting until its route is known. One routed by the caller's
// username, which ssh -J may send by itself, is once it hops.
func (ss *session) onTarget(ctx context.Context) bool {
	select {
	case <-ss.routeKnown:
		return ss.addressed || ss.c.hopped.Load()
	case <-ctx.Done():
		return false
	}
}

// jump handles a direct-tcpip channel to host:22 when it is a ProxyJump,
// and reports whether it was handled: one to the user's server is served
// as a nested connection, and so is one to a registered host, unless the
// connection is on a server already and the channel names no login. Any other is left to the connection: a port
// forward once its hop is open, and before, where it can't be one, a
// ProxyJump that names no server (rejectPreHop).
func (ss *session) jump(ctx context.Context, nc ssh.NewChannel, host string) bool {
	r, found, err := ss.srv.o.Jump(ctx, ss.user, host)
	switch {
	case err != nil && !found:
		if ctx.Err() == nil {
			ss.srv.log.Error("gateway: looking up a ProxyJump's server", slog.String("user", ss.user.Username),
				slog.String("error", err.Error()))
		}
		if ss.c.hopped.Load() {
			// It may well be a port forward.
			return false
		}
		_ = nc.Reject(ssh.ConnectionFailed, lookupFailed)
		return true
	case !found:
		return false
	case r.Target.registered() && !strings.Contains(host, "+") && ss.onTarget(ctx):
		// `ssh -L 2222:db-1:22 web@gateway`: db-1 is what web calls it.
		return false
	}
	ss.c.markJumped()
	ss.srv.startJump(ctx, ss, nc, host)
	return true
}

// rejectPreHop refuses a channel the connection can't serve, as it has no
// hop: port 22 of a host that isn't one of the user's servers, when the
// route found no server to hop to, as a ProxyJump naming no server,
// audited as such, and any other with msg.
func (ss *session) rejectPreHop(ctx context.Context, nc ssh.NewChannel, msg string) {
	host, ok := jumpHost(nc)
	if !ok || !ss.jumpsOn() || ss.hopFailed.Load() {
		_ = nc.Reject(ssh.Prohibited, msg)
		return
	}
	ss.srv.audit(ctx, ss.c, &ss.user, auditRefuse, Target{}, CodeNoServer, map[string]any{"requested": requested(host),
		"key_fingerprint": ss.fp, "via": jumpDetail})
	_ = nc.Reject(ssh.Prohibited, jumpNoServer(host))
}

// startJump admits the nested connection of a ProxyJump to host and
// serves it, or refuses the channel.
func (s *Server) startJump(ctx context.Context, outer *session, nc ssh.NewChannel, host string) {
	raw := &chanConn{local: outer.c.raw.LocalAddr(), remote: outer.c.raw.RemoteAddr()}
	c, r := s.admitJump(outer.c, raw)
	if r != nil {
		s.audit(ctx, outer.c, &outer.user, auditRefuse, Target{}, r.Code, map[string]any{"requested": requested(host),
			"key_fingerprint": outer.fp, "via": jumpDetail})
		_ = nc.Reject(ssh.ResourceShortage, r.Message)
		return
	}
	ch, reqs, err := nc.Accept()
	if err != nil {
		s.forget(c)
		s.wg.Done()
		return
	}
	// The channel is fully closed once the client answered its close, or
	// the outer connection closed: its requests end then.
	released := make(chan struct{})
	go func() {
		ssh.DiscardRequests(reqs)
		close(released)
	}()
	// A connection the gateway closed meanwhile closes the channel.
	raw.set(ch)
	go func() {
		s.serveJump(ctx, outer, c, host)
		s.releaseJump(outer, c, released)
	}()
}

// releaseJump stops counting a nested connection that closed, once its
// channel is fully closed, so what a client that doesn't answer the close
// leaves behind stays within its user's MaxPerUser. A close the client
// doesn't answer within RefusalTimeout closes the outer connection.
func (s *Server) releaseJump(outer *session, c *conn, released <-chan struct{}) {
	defer s.wg.Done()
	defer s.forget(c)
	t := s.clock.AfterFunc(s.lim.RefusalTimeout, func() {
		s.log.Warn("gateway: a ProxyJump's client didn't close its channel; closing its connection",
			slog.String("user", outer.user.Username), slog.String("client_ip", outer.c.ip))
		s.closeSoon(outer.c)
	})
	defer t.Stop()
	<-released
}

// admitJump counts a nested connection as its user's, and its goroutine
// in s.wg, or refuses it: like any connection it counts against
// MaxConns and the user's MaxPerUser, from before it authenticates.
func (s *Server) admitJump(outer *conn, raw net.Conn) (*conn, *Refusal) {
	c := &conn{srv: s, raw: raw, ip: outer.ip, key: outer.key, net: outer.net, stallNet: outer.stallNet, block: outer.block,
		jump: true, outer: outer, closers: []func(){}}
	s.mu.Lock()
	defer s.mu.Unlock()
	switch {
	case s.closed, outer.gone:
		return nil, &Refusal{Code: CodeUnavailable, Message: "the gateway is closing the connection"}
	case len(s.conns) >= s.lim.MaxConns:
		return nil, &Refusal{Code: CodeTooMany, Message: "the gateway has too many connections; try again in a moment"}
	case len(s.byUser[outer.userID]) >= s.lim.MaxPerUser:
		return nil, &Refusal{Code: CodeTooMany, Message: s.tooManyMessage()}
	}
	s.conns[c] = struct{}{}
	if s.byUser[outer.userID] == nil {
		s.byUser[outer.userID] = map[*conn]struct{}{}
	}
	s.byUser[outer.userID][c] = struct{}{}
	c.userID, c.keyID = outer.userID, outer.keyID
	s.wg.Add(1)
	return c, nil
}

// serveJump runs a ProxyJump's nested connection from handshake to
// close: the key outer authenticated with must authenticate again, and
// the connection is then served as any other, routed to host. Closing
// outer closes it.
func (s *Server) serveJump(ctx context.Context, outer *session, c *conn, host string) {
	defer c.close()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	c.cancelOnClose(cancel)
	// ctx is outer's: it ends when outer closes, by whoever closed it.
	stop := context.AfterFunc(ctx, func() {
		who := outer.c.closedBy.Load()
		if who == 0 {
			who = byGateway
		}
		c.closeBy(who)
	})
	defer stop()

	timer := s.startHandshakeTimer(c)
	st := &authState{}
	sconn, chans, reqs, err := ssh.NewServerConn(userConn{c.raw, c}, s.jumpConfig(outer, st, timer.kex))
	timer.stop()
	if err != nil {
		st.mu.Lock()
		offered := st.offered
		st.mu.Unlock()
		if offered && ctx.Err() == nil && !timer.timedOut.Load() {
			s.audit(ctx, c, &outer.user, auditRefuse, Target{}, CodeJumpKey, map[string]any{"requested": requested(host),
				"key_fingerprint": outer.fp})
		}
		s.log.Info("gateway: a ProxyJump didn't authenticate", slog.String("user", outer.user.Username),
			slog.String("client_ip", c.ip), slog.String("error", err.Error()))
		return
	}
	c.onClose(func() { _ = sconn.Close() })
	globals := newGlobals(reqs)
	go func() {
		_ = sconn.Wait()
		c.closeBy(byUser)
	}()
	s.serveAuthenticated(ctx, c, sconn, chans, globals, outer.fp, outer.user.ID, false, host)
}

// jumpConfig is the ssh.ServerConfig of a nested connection: the
// gateway's host key, so a client that trusts the gateway trusts it
// (HostKeyAlias), and only the key outer authenticated with, which is
// already known to be the user's, so no other key is asked to sign.
func (s *Server) jumpConfig(outer *session, st *authState, kexDone func()) *ssh.ServerConfig {
	cfg := &ssh.ServerConfig{
		MaxAuthTries:  s.lim.MaxAuthTries,
		ServerVersion: s.o.Version,
		//nolint:gosec // G408: the key is accepted only once the client proved it holds it, in VerifiedPublicKeyCallback
		PublicKeyCallback: func(_ ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			st.mu.Lock()
			st.offered = true
			st.mu.Unlock()
			if _, ok := key.(*ssh.Certificate); ok || ssh.FingerprintSHA256(key) != outer.fp {
				return nil, errors.New("not the key the jump connection authenticated with")
			}
			return &ssh.Permissions{}, nil
		},
		VerifiedPublicKeyCallback: func(ssh.ConnMetadata, ssh.PublicKey, *ssh.Permissions, string) (*ssh.Permissions, error) {
			return &ssh.Permissions{}, nil
		},
	}
	cfg.AddHostKey(s.hostKey(kexDone))
	return cfg
}

// jumpOnly serves a connection whose client opened a ProxyJump before
// anything that needed its own route: it carries ProxyJump connections
// until the client closes it, and refuses its own channels and requests.
func (ss *session) jumpOnly(ctx context.Context) {
	ss.globals.serve(refuseGlobal)
	ss.srv.log.Info("gateway: the connection carries ProxyJump connections only", slog.String("user", ss.user.Username),
		slog.String("client_ip", ss.c.ip))
	for {
		nc, ok := ss.nextChannel()
		if !ok {
			return
		}
		ss.rejectPreHop(ctx, nc, jumpOnlyRefused)
	}
}

// hasJumped reports whether the connection's client opened a ProxyJump.
func (ss *session) hasJumped() bool {
	select {
	case <-ss.c.jumpedC():
		return true
	default:
		return false
	}
}

// waitJump waits, for a connection whose route was refused, for what its
// client does first: a ProxyJump, when it reports true, so the refusal
// isn't the client's to see; or its first other channel, kept for the
// refusal, or nothing until the refusal's deadline, RefusalTimeout from
// now, which refuse keeps. ProxyJumps naming no server are refused
// meanwhile, and so are its global requests, as they are either way.
func (ss *session) waitJump(ctx context.Context) bool {
	if !ss.jumpsOn() {
		return false
	}
	ss.globals.serve(refuseGlobal)
	ss.deadline = ss.srv.clock.Now().Add(ss.srv.lim.RefusalTimeout)
	timer := ss.srv.clock.NewTimer(ss.srv.lim.RefusalTimeout)
	defer timer.Stop()
	for {
		select {
		case <-ss.c.jumpedC():
			return true
		case nc, ok := <-ss.chans:
			if !ok {
				return false
			}
			if _, isJump := jumpHost(nc); isJump {
				ss.rejectPreHop(ctx, nc, "")
				continue
			}
			ss.pending = nc
			return false
		case <-timer.C():
			return false
		case <-ctx.Done():
			return false
		}
	}
}

// awaitFirst waits, for a connection routed by its user name to a server
// of that name, as a ProxyJump's may be, for what its client does first
// before the hop opens: a ProxyJump, when it reports true, so the hop
// isn't made for nothing; or its first other channel, kept for after the
// hop, a remote forward held for it, or nothing within RefusalTimeout.
func (ss *session) awaitFirst(ctx context.Context) bool {
	if !ss.jumpsOn() {
		return false
	}
	timer := ss.srv.clock.NewTimer(ss.srv.lim.RefusalTimeout)
	defer timer.Stop()
	select {
	case <-ss.c.jumpedC():
		return true
	case nc, ok := <-ss.chans:
		if ok {
			ss.pending = nc
		}
	case <-ss.globals.held:
	case <-timer.C():
	case <-ctx.Done():
	}
	return false
}

// nextChannel is the connection's next channel: the one waitJump kept,
// then the rest.
func (ss *session) nextChannel() (ssh.NewChannel, bool) {
	if nc := ss.pending; nc != nil {
		ss.pending = nil
		return nc, true
	}
	nc, ok := <-ss.chans
	return nc, ok
}

// jumpDetails are an entry's details for a nested connection.
func jumpDetails(details map[string]any) map[string]any {
	out := map[string]any{"via": jumpDetail}
	for k, v := range details {
		out[k] = v
	}
	return out
}

// chanConn is a ProxyJump's channel as the nested connection reads it.
// Its channel is set once accepted; closing it before closes the channel
// as it is set.
type chanConn struct {
	local, remote net.Addr

	mu     sync.Mutex
	ch     ssh.Channel
	closed bool
}

func (c *chanConn) set(ch ssh.Channel) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		_ = ch.Close()
	}
	c.ch = ch
}

func (c *chanConn) channel() ssh.Channel {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.ch
}

func (c *chanConn) Read(p []byte) (int, error)  { return c.channel().Read(p) }
func (c *chanConn) Write(p []byte) (int, error) { return c.channel().Write(p) }

func (c *chanConn) Close() error {
	c.mu.Lock()
	c.closed = true
	ch := c.ch
	c.mu.Unlock()
	if ch == nil {
		return nil
	}
	return ch.Close()
}

func (c *chanConn) LocalAddr() net.Addr              { return c.local }
func (c *chanConn) RemoteAddr() net.Addr             { return c.remote }
func (c *chanConn) SetDeadline(time.Time) error      { return nil }
func (c *chanConn) SetReadDeadline(time.Time) error  { return nil }
func (c *chanConn) SetWriteDeadline(time.Time) error { return nil }
