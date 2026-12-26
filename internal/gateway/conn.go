package gateway

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strconv"
	"sync"
	"sync/atomic"

	"golang.org/x/crypto/ssh"

	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/hostkeys"
	"github.com/josegonzalez/tidepool/internal/hosts"
	"github.com/josegonzalez/tidepool/internal/pki"
	"github.com/josegonzalez/tidepool/internal/vms"
)

// extFingerprint carries the verified key's fingerprint from
// authentication to the connection, in ssh.Permissions.Extensions.
const (
	extFingerprint = "tidepool-key-fingerprint"
	extUserID      = "tidepool-user-id"
	extKeyID       = "tidepool-key-id"
)

// conn is one connection to the gateway.
type conn struct {
	srv *Server
	raw net.Conn
	ip  string
	// key is the address as the limiter counts it, net its network (an
	// IPv4 /24 or IPv6 /48), stallNet the network its stalls count
	// against (its IPv6 /48, or none for IPv4) and block its IPv6 /32.
	key      string
	net      string
	stallNet string
	block    string
	// short is set when the connection was admitted under pressure: it
	// has KexTimeout for its whole handshake and authentication.
	short bool
	// via is how an in-memory connection came: viaWeb for a web
	// terminal's (OpenWeb), which the user's web sign-in authenticated,
	// and viaMosh for a mosh session's (mosh.go), which its bootstrap's
	// SSH connection did. It is empty for an SSH client's.
	via string
	// hostID is the only registered host a web terminal's connection may
	// be routed to, when it asked for one (onlyHost).
	hostID string
	// job is which of a job's sessions an in-memory connection that came
	// viaJob carries: JobCommand or JobArtifacts.
	job string
	// webCtx is an in-memory connection's context: once it ended, any
	// close is the gateway's, as the web terminal or mosh closing its
	// side then is.
	webCtx context.Context
	// jump is set for a ProxyJump's nested connection (jump.go), which
	// came through a channel of another connection of its user's.
	jump bool
	// outer is the connection a ProxyJump came through, and cutTimer
	// closes it when the client holds up the close of this one (release).
	// cutTimer is guarded by mu.
	outer    *conn
	cutTimer clock.Timer
	// hopped is set once the connection's hop opened.
	hopped atomic.Bool
	// refusal is why the gateway refused the connection or its first
	// session, once it did (noteRefusal): what an in-memory connection's
	// opener reads apart from the message on the session's stderr.
	refusal atomic.Pointer[Refusal]
	// jumped is closed once the connection's client opened a ProxyJump.
	jumpInit, jumpMark sync.Once
	jumped             chan struct{}
	// hop is the client of the hop to a registered host, guarded by mu, and
	// cut is set once the gateway decided to close the connection
	// (cutOff): nothing more opens or passes on it, however long closing
	// its hop takes. closing is set once closeSoon closes it.
	hop          *ssh.Client
	cut, closing atomic.Bool
	// cancel ends what the connection waits for, such as its hop. Guarded
	// by mu.
	cancel func()
	// hostSessions are the open sessions to a registered host, to tell why
	// the connection closes (tellHost). Guarded by mu.
	hostSessions map[*tapped]struct{}
	// slot is the session slot a mosh session took over from its
	// bootstrap, for its first session (takeSlot). Guarded by mu.
	slot *SessionSlot
	// preAuth, userID, keyID and gone are guarded by srv.mu. gone is
	// set once the connection stopped counting against the limits.
	preAuth bool
	userID  string
	keyID   string
	gone    bool

	// closedBy is who closed the connection first: one of the
	// closedBy constants, set before close so a session ending with the
	// connection names the side that left (tap.go).
	closedBy atomic.Int32

	// fwd is what the connection's user may forward, set once it is
	// routed, before the hop opens, with the user it was worked out for
	// (forward.go). Both are guarded by mu.
	fwd     forwardPerms
	fwdUser auth.User
	// gen counts the access changes of the connection's user
	// (AccessChanged), guarded by mu.
	gen uint64
	// guest is the id of the server the connection is routed to when it
	// is one shared with its user and not their own, guarded by mu.
	guest string
	// reg is the registered host the connection hops to (reghost.go), and
	// regGen counts the changes to its access. Both are guarded by mu.
	reg    *hostConn
	regGen uint64
	// uses counts what is open on the connection (use), guarded by mu.
	uses int
	// forwards is how many of them are forwards and ProxyJumps, guarded
	// by mu.
	forwards int
	// host is set once the connection hopped to the server itself
	// rather than its devcontainer (§7.20.3).
	host bool
	// serverChans are the forwarded channels the hop's server opens
	// (divertForwards).
	serverChans <-chan ssh.NewChannel

	closeOnce sync.Once
	mu        sync.Mutex
	closers   []func()
	channels  atomic.Int32
}

// onClose adds fn to what close runs, or runs it at once when c is
// closed.
func (c *conn) onClose(fn func()) {
	c.mu.Lock()
	if c.closers == nil {
		c.mu.Unlock()
		fn()
		return
	}
	c.closers = append(c.closers, fn)
	c.mu.Unlock()
}

// takeSlot returns the session slot a mosh session's bootstrap handed
// over, once.
func (c *conn) takeSlot() *SessionSlot {
	c.mu.Lock()
	defer c.mu.Unlock()
	slot := c.slot
	c.slot = nil
	return slot
}

// setHost notes that the connection reaches the server itself, and
// isHost reports it.
func (c *conn) setHost() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.host = true
}

func (c *conn) isHost() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.host
}

// setGuest notes the server shared with its user that the connection is
// routed to, and guestOf returns it, "" for the user's own.
func (c *conn) setGuest(vmID string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.guest = vmID
}

func (c *conn) guestOf() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.guest
}

// setPerms notes what u, the connection's user, may forward.
func (c *conn) setPerms(u auth.User, p forwardPerms) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.fwd, c.fwdUser = p, u
}

// accessGen is how many access changes of its user the connection saw.
func (c *conn) accessGen() uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.gen
}

// setPermsIf notes what u may forward, read when the connection had seen
// gen access changes, and reports whether it was noted: not when another
// came since.
func (c *conn) setPermsIf(gen uint64, u auth.User, p forwardPerms) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.gen != gen {
		return false
	}
	c.fwd, c.fwdUser = p, u
	return true
}

// accessChanged counts an access change of the connection's user, and
// returns what it may forward and for whom.
func (c *conn) accessChanged() (forwardPerms, auth.User) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.gen++
	return c.fwd, c.fwdUser
}

// perms is what the connection's user may forward.
func (c *conn) perms() forwardPerms {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.fwd
}

// jumpedC is closed once the connection's client opened a ProxyJump.
func (c *conn) jumpedC() <-chan struct{} {
	c.jumpInit.Do(func() { c.jumped = make(chan struct{}) })
	return c.jumped
}

// markJumped notes that the connection's client opened a ProxyJump.
func (c *conn) markJumped() {
	c.jumpedC()
	c.jumpMark.Do(func() { close(c.jumped) })
}

// Who closed a connection first, for conn.closedBy.
const (
	byUser int32 = iota + 1
	byServer
	byGateway
)

// How an in-memory connection came, for conn.via.
const (
	viaWeb  = "web"
	viaMosh = "mosh"
	// viaJob is a non-interactive job's session (job.go, §7.31).
	viaJob = "job"
)

// pattern is how the audit log names where the connection came from:
// "web" for a web terminal's, "mosh" for a mosh session's, "job" for a
// job's and "ssh" for an SSH client's.
func (c *conn) pattern() string { return pattern(c.via) }

// pattern is the audit log's name for a connection that came via.
func pattern(via string) string {
	if via == "" {
		return "ssh"
	}
	return via
}

// closeBy closes the connection, naming who closed it unless someone
// already did.
func (c *conn) closeBy(who int32) {
	c.setClosedBy(who)
	c.close()
}

// cutOff cuts the connection off, as the gateway's doing, and reports
// whether this was the first time: from now on nothing passes on it, and
// what closes it may take its time.
func (c *conn) cutOff() bool {
	c.setClosedBy(byGateway)
	if !c.cut.CompareAndSwap(false, true) {
		return false
	}
	c.release()
	return true
}

// release starts, once, the time a ProxyJump's client has to let go of a
// connection that closes: when its channel isn't fully closed after
// RefusalTimeout, as the client reads nothing or doesn't answer the close,
// the connection it came through is closed. Only the client is waited
// for: a machine that takes long to close its side is no reason to end the
// client's other ProxyJumps. That connection may be a ProxyJump itself,
// whose client gets the same time.
func (c *conn) release() {
	ch, ok := c.raw.(*chanConn)
	if !ok {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cutTimer != nil {
		return
	}
	c.cutTimer = c.srv.clock.AfterFunc(c.srv.lim.RefusalTimeout, func() {
		select {
		case <-ch.released:
		default:
			c.srv.log.Warn("gateway: a ProxyJump's client didn't close its channel; closing its connection",
				slog.String("user_id", c.userID), slog.String("client_ip", c.ip))
			c.srv.closeSoon(c.outer)
		}
	})
}

// stopCutTimer stops what release started, as the connection is gone.
func (c *conn) stopCutTimer() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cutTimer != nil {
		c.cutTimer.Stop()
	}
}

// closeSoon cuts the connection off and closes it, without waiting for
// that: closing the hop to a machine whose agent reads nothing takes
// until its tunnel's write times out, and must hold up neither the
// caller nor another connection's close. The hop closes on its own, as
// closing the user's side takes as long as a ProxyJump's client reads
// nothing.
func (s *Server) closeSoon(c *conn) {
	c.cutOff()
	c.mu.Lock()
	cancel := c.cancel
	c.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if c.closing.CompareAndSwap(false, true) {
		s.apart(c, c.cutHost)
		s.apart(c, c.close)
	}
}

// cancelOnClose makes cancel end what the connection waits for once it
// closes, or closeSoon is about to close it.
func (c *conn) cancelOnClose(cancel func()) {
	c.mu.Lock()
	c.cancel = cancel
	c.mu.Unlock()
	c.onClose(cancel)
}

// apart runs fn, which closes something of c's, in a goroutine that Serve
// waits for, unless c closed already, and reports whether it does.
func (s *Server) apart(c *conn, fn func()) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	// One that isn't gone still counts in wg, so Serve can't have stopped
	// waiting.
	if c.gone {
		return false
	}
	s.wg.Go(fn)
	return true
}

// setClosedBy names who closed the connection unless someone did
// before. Once a web terminal's context ended, the user's side closing
// is the web terminal closing it for the gateway.
func (c *conn) setClosedBy(who int32) {
	if who == byUser && c.webCtx != nil && c.webCtx.Err() != nil {
		who = byGateway
	}
	c.closedBy.CompareAndSwap(0, who)
}

// userConn is the user's connection as the SSH server reads it. A read
// that fails is the first sign that it ended, before its channels are
// torn down, so it names the user as having closed it unless someone
// closed it before.
type userConn struct {
	net.Conn
	c *conn
}

func (u userConn) Read(p []byte) (int, error) {
	n, err := u.Conn.Read(p)
	if err != nil {
		u.c.setClosedBy(byUser)
	}
	return n, err
}

// close closes the connection and what was added with onClose.
func (c *conn) close() {
	c.closeOnce.Do(func() {
		c.mu.Lock()
		closers := c.closers
		c.closers = nil
		c.mu.Unlock()
		c.release()
		_ = c.raw.Close()
		for _, fn := range closers {
			fn()
		}
	})
}

// authState is what the handshake learned about a connection.
type authState struct {
	mu sync.Mutex
	// offered is set once the client offered a public key.
	offered bool
	// refused is the user whose verified key was refused, and why.
	refused     *auth.User
	refusedCode string
	// full is set when the user was refused for having MaxPerUser
	// connections open; the connection then ends at its next request.
	full bool
	// failedKey is set once a key the client signed with failed.
	failedKey bool
	// closed is set when a key's lookup was cut short by the
	// connection closing; the key isn't held against anyone.
	closed bool
}

// failKey counts a key that the client signed with and that failed.
func (s *Server) failKey(c *conn, st *authState, fp string) {
	s.limiter.FailKey(c.key, fp, s.clock.Now())
	st.mu.Lock()
	st.failedKey = true
	st.mu.Unlock()
}

// kexSigner is the host key, telling when a key exchange used it.
type kexSigner struct {
	ssh.AlgorithmSigner
	signed func()
}

func (k kexSigner) Sign(r io.Reader, data []byte) (*ssh.Signature, error) {
	k.signed()
	return k.AlgorithmSigner.Sign(r, data)
}

func (k kexSigner) SignWithAlgorithm(r io.Reader, data []byte, algorithm string) (*ssh.Signature, error) {
	k.signed()
	return k.AlgorithmSigner.SignWithAlgorithm(r, data, algorithm)
}

// kexMultiSigner is a kexSigner that keeps the algorithms its host key
// is restricted to.
type kexMultiSigner struct {
	kexSigner
	algorithms []string
}

func (k kexMultiSigner) Algorithms() []string { return k.algorithms }

// hostKey is the host key for one connection, calling signed when a key
// exchange uses it.
func (s *Server) hostKey(signed func()) ssh.Signer {
	as, _ := s.o.HostKey.(ssh.AlgorithmSigner)
	k := kexSigner{AlgorithmSigner: as, signed: signed}
	if ms, ok := s.o.HostKey.(ssh.MultiAlgorithmSigner); ok {
		return kexMultiSigner{kexSigner: k, algorithms: ms.Algorithms()}
	}
	return k
}

// serverConfig is the ssh.ServerConfig for one connection; kexDone runs
// when a key exchange signs with the host key.
func (s *Server) serverConfig(ctx context.Context, c *conn, st *authState, kexDone func()) *ssh.ServerConfig {
	cfg := &ssh.ServerConfig{
		MaxAuthTries:  s.lim.MaxAuthTries,
		ServerVersion: s.o.Version,
		// Every key but a certificate may be tried, registered or not,
		// so the answer tells nothing about which keys are registered.
		// Who the user is is decided only once the client proves it
		// holds the key (VerifiedPublicKeyCallback).
		//nolint:gosec // G408: the user is taken only from VerifiedPublicKeyCallback, for the key the client proved it holds
		PublicKeyCallback: func(_ ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			st.mu.Lock()
			st.offered = true
			full := st.full
			st.mu.Unlock()
			if full {
				// The refusal was shown; the client went on trying.
				c.close()
				return nil, errors.New("the user has too many connections")
			}
			if _, ok := key.(*ssh.Certificate); ok {
				return nil, errors.New("certificates aren't accepted")
			}
			if s.limiter.KeyWait(c.key, ssh.FingerprintSHA256(key), s.clock.Now()) > 0 {
				return nil, errors.New("the key failed too often")
			}
			return &ssh.Permissions{}, nil
		},
		VerifiedPublicKeyCallback: func(_ ssh.ConnMetadata, key ssh.PublicKey, _ *ssh.Permissions, _ string) (*ssh.Permissions, error) {
			fp := ssh.FingerprintSHA256(key)
			u, k, err := s.o.Users.UserByKey(ctx, fp)
			if err != nil && ctx.Err() != nil {
				// The connection closed, as its handshake ran out of
				// time, while the key was looked up.
				st.mu.Lock()
				st.closed = true
				st.mu.Unlock()
				return nil, errors.New("the connection closed")
			}
			if err != nil {
				s.failKey(c, st, fp)
				return nil, errors.New("unknown key")
			}
			if u.Disabled() {
				s.failKey(c, st, fp)
				st.mu.Lock()
				st.refused, st.refusedCode = &u, CodeUserDisabled
				st.mu.Unlock()
				return nil, errors.New("the user is disabled")
			}
			if s.userFull(u.ID) {
				st.mu.Lock()
				st.full = true
				st.mu.Unlock()
				s.audit(ctx, c, &u, auditRefuse, Target{}, CodeTooMany, map[string]any{"key_fingerprint": fp})
				return nil, &ssh.BannerError{Err: errors.New("the user has too many connections"),
					Message: "tidepool: " + s.tooManyMessage() + "\r\n"}
			}
			return &ssh.Permissions{Extensions: map[string]string{extFingerprint: fp, extUserID: u.ID, extKeyID: k.ID}}, nil
		},
	}
	cfg.AddHostKey(s.hostKey(kexDone))
	return cfg
}

// tooManyMessage tells a user they have MaxPerUser connections open.
func (s *Server) tooManyMessage() string {
	return fmt.Sprintf("you have %d connections open through the gateway, the most allowed", s.lim.MaxPerUser)
}

// handshakeTimer closes a connection whose key exchange doesn't finish
// within KexTimeout of accepting it, or whose authentication doesn't
// finish within LoginGraceTime of the key exchange.
type handshakeTimer struct {
	s *Server
	c *conn
	// timedOut is set when the timer closed the connection, and
	// kexDone once the key exchange signed with the host key.
	timedOut atomic.Bool
	kexDone  atomic.Bool
	mu       sync.Mutex
	t        clock.Timer
	stopped  bool
}

func (s *Server) startHandshakeTimer(c *conn) *handshakeTimer {
	h := &handshakeTimer{s: s, c: c}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.t = s.clock.AfterFunc(s.lim.KexTimeout, h.expire)
	return h
}

func (h *handshakeTimer) expire() {
	h.timedOut.Store(true)
	h.c.close()
}

// kex gives the connection LoginGraceTime to authenticate once its first
// key exchange signs with the host key, unless it was admitted under
// pressure.
func (h *handshakeTimer) kex() {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.kexDone.Swap(true) || h.c.short || h.stopped || !h.t.Stop() {
		return
	}
	h.t = h.s.clock.AfterFunc(h.s.lim.LoginGraceTime, h.expire)
}

func (h *handshakeTimer) stop() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.stopped = true
	h.t.Stop()
}

// serveConn runs one connection from handshake to close.
func (s *Server) serveConn(ctx context.Context, c *conn) {
	// The connection stops counting against the limits as soon as it
	// closes, even while its hop is still being given up.
	c.onClose(func() { s.forget(c) })
	defer c.close()
	// Closing the connection, by its handshake running out of time, its
	// client leaving, its user being disabled or the gateway stopping,
	// cancels what it waits for: looking its user up, routing and the
	// hop.
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	c.cancelOnClose(cancel)

	// The handshake and authentication must finish in time.
	timer := s.startHandshakeTimer(c)
	st := &authState{}
	sconn, chans, reqs, err := ssh.NewServerConn(userConn{c.raw, c}, s.serverConfig(ctx, c, st, timer.kex))
	timer.stop()
	st.mu.Lock()
	offered := st.offered
	st.mu.Unlock()
	switch {
	case err != nil && timer.timedOut.Load() && !offered:
		// A client that holds a slot until its time runs out without
		// offering a key counts against its address and network, so
		// they can't keep the slots taken: a key exchange costs a
		// client nothing. One that says no at the host key prompt in
		// time doesn't count, and a user doesn't sit at the prompt for
		// LoginGraceTime 30 times in 15 minutes.
		s.limiter.Stall(c.key, c.stallNet, s.clock.Now())
		s.log.Info("gateway: a connection didn't offer a key in time", slog.String("client_ip", c.ip),
			slog.Bool("key_exchange_done", timer.kexDone.Load()))
		return
	case err != nil:
		// A connection that ends without authenticating after a key
		// failed counts once against its address, however many keys
		// it tried; one that tried keys and then authenticated doesn't.
		st.mu.Lock()
		failed := st.failedKey
		st.mu.Unlock()
		if failed {
			s.limiter.FailConn(c.key, s.clock.Now())
		}
		if timer.timedOut.Load() {
			s.log.Info("gateway: a connection didn't authenticate in time", slog.String("client_ip", c.ip))
			return
		}
		s.authFailed(ctx, c, st, err)
		return
	}
	c.onClose(func() { _ = sconn.Close() })
	globals := newGlobals(reqs)
	// The client leaving closes the connection at once, whatever it is
	// waiting for, such as its hop; closing it ends Wait.
	go func() {
		_ = sconn.Wait()
		c.closeBy(byUser)
	}()

	// The connection counts as its user's before the user is read
	// again, so disabling the user or deleting the key at any time
	// after closes it.
	ext := sconn.Permissions.Extensions
	fp, userID := ext[extFingerprint], ext[extUserID]
	full := !s.authenticated(c, userID, ext[extKeyID])
	s.serveAuthenticated(ctx, c, sconn, chans, globals, fp, userID, full, "")
}

// serveAuthenticated serves a connection that authenticated with the key
// fp of the user userID, counted as theirs unless full is set: the user
// is read again, so a key deleted or a user disabled meanwhile is
// refused, and the connection is routed and proxied. jumpTo is the host
// a ProxyJump's channel named, for its nested connection.
func (s *Server) serveAuthenticated(ctx context.Context, c *conn, sconn *ssh.ServerConn, chans <-chan ssh.NewChannel, globals *globals,
	fp, userID string, full bool, jumpTo string) {
	u, k, err := s.o.Users.UserByKey(ctx, fp)
	switch {
	case err != nil && ctx.Err() != nil:
		name := sconn.User()
		if jumpTo != "" {
			name = jumpTo
		}
		s.auditClosed(ctx, c, &auth.User{ID: userID}, Target{}, name, fp)
		return
	case err != nil || u.ID != userID:
		// The key was removed since it was verified.
		s.audit(ctx, c, nil, auditAuthFailure, Target{}, CodeAuthFailed, nil)
		return
	case u.Disabled():
		s.audit(ctx, c, &u, auditRefuse, Target{}, CodeUserDisabled, map[string]any{"key_fingerprint": fp})
		return
	case full:
		// Another connection of the user's authenticated meanwhile.
		s.audit(ctx, c, &u, auditRefuse, Target{}, CodeTooMany, map[string]any{"key_fingerprint": fp})
		return
	}
	ss := &session{srv: s, c: c, sconn: sconn, user: u, keyID: k.ID, fp: fp, globals: globals, jumpTo: jumpTo,
		routeKnown: make(chan struct{})}
	defer ss.setOnTarget(false)
	ss.chans = ss.jumps(ctx, chans)
	defer globals.serve(refuseGlobal)
	if ctx.Err() != nil {
		ss.closed(ctx, Target{})
		return
	}
	if ss.allowed(ctx) {
		ss.run(ctx)
	}
}

// allowed reports whether Options.Allow lets the session's user connect,
// refusing the connection when it doesn't.
func (ss *session) allowed(ctx context.Context) bool {
	if ss.srv.o.Allow == nil {
		return true
	}
	err := ss.srv.o.Allow(ctx, ss.user)
	if err == nil {
		return true
	}
	r := &Refusal{}
	switch {
	case errors.As(err, &r):
	case ctx.Err() != nil:
		ss.closed(ctx, Target{})
		return false
	default:
		r = &Refusal{Code: CodeNotAllowed, Message: err.Error()}
	}
	ss.refuse(ctx, Target{}, r)
	return false
}

// authFailed audits a connection that didn't authenticate; its failed
// keys were counted as they failed. A client that never got as far as
// offering a key, such as a scanner or one whose user said no at the
// host key prompt, isn't audited, nor is one refused for having too
// many connections, which was audited then.
func (s *Server) authFailed(ctx context.Context, c *conn, st *authState, err error) {
	st.mu.Lock()
	offered, refused, code, full, closed := st.offered, st.refused, st.refusedCode, st.full, st.closed
	st.mu.Unlock()
	switch {
	case full:
	case !offered, closed:
		s.log.Debug("gateway: a connection ended before authentication", slog.String("client_ip", c.ip),
			slog.String("error", err.Error()))
	case refused != nil:
		s.audit(ctx, c, refused, auditRefuse, Target{}, code, nil)
	default:
		s.audit(ctx, c, nil, auditAuthFailure, Target{}, CodeAuthFailed, nil)
	}
}

// auditClosed audits a connection that closed after authenticating and
// before its hop opened, once, as a refusal: there is no one left to
// tell. u has only its ID when the user couldn't be read again.
func (s *Server) auditClosed(ctx context.Context, c *conn, u *auth.User, t Target, name, fp string) {
	s.audit(ctx, c, u, auditRefuse, t, CodeConnectionClosed, map[string]any{"requested": requested(name), "key_fingerprint": fp})
	s.log.Info("gateway: the connection closed before its hop opened", slog.String("user_id", u.ID),
		slog.String("client_ip", c.ip))
}

// viaDetails are an entry's details for an in-memory connection, which
// name how the user came. A web terminal's user's web sign-in
// authenticated them, and a job's user the request that started it, so
// no key is named; a mosh session's keeps the key its bootstrap
// authenticated with.
func viaDetails(via string, details map[string]any) map[string]any {
	out := map[string]any{"via": via}
	for k, v := range details {
		if via == viaMosh || (k != "key_id" && k != "key_fingerprint") {
			out[k] = v
		}
	}
	return out
}

// Audit actions.
const (
	auditConnect     = "gateway.connect"
	auditRefuse      = "gateway.refuse"
	auditAuthFailure = "gateway.auth_failure"
	// auditGrant is an open connection that came to depend on a grant.
	auditGrant = "gateway.grant"
)

// audit records one gateway entry; a code makes it a failure. Refusals
// beyond refusalAudits a minute for one user are only logged.
func (s *Server) audit(ctx context.Context, c *conn, u *auth.User, action string, t Target, code string, details map[string]any) {
	if c.jump {
		details = jumpDetails(details)
	}
	s.auditFrom(ctx, c.ip, c.via, u, action, t, code, details)
}

// auditFrom is audit for a client at ip, that came via the web terminal
// or mosh when via is set.
func (s *Server) auditFrom(ctx context.Context, ip, via string, u *auth.User, action string, t Target, code string,
	details map[string]any) {
	if action == auditRefuse && u != nil && !s.auditRefusal(u.ID) {
		s.log.Info("gateway: not auditing a refusal; the user was refused too often", slog.String("user", u.Username),
			slog.String("code", code), slog.String("client_ip", ip))
		return
	}
	if via != "" {
		details = viaDetails(via, details)
	}
	e := audit.Entry{Action: action, Code: code, Details: details}
	if code != "" {
		e.Outcome = audit.OutcomeFailure
	}
	if u != nil {
		e.Actor = &audit.Actor{Kind: audit.KindUser, ID: u.ID, Name: u.Username}
	}
	if t.Agent.ID != "" {
		e.Target = audit.Target{Type: t.Agent.Kind, ID: t.Agent.ID, Name: t.Name}
	}
	actx := audit.WithRequest(context.WithoutCancel(ctx), audit.Request{ClientIP: ip, Pattern: pattern(via)})
	if err := s.o.Recorder.Record(actx, e); err != nil {
		s.log.Error("gateway: recording an audit entry", slog.String("action", action), slog.String("error", err.Error()))
	}
}

// tunnelSource holds a certificate to the connections an agent makes to its
// own sshd.
const tunnelSource = "127.0.0.1/32,::1/128"

// hop opens the connection to t's sshd with a certificate for a key made
// for this connection alone.
func (s *Server) hop(ctx context.Context, c *conn, u auth.User, t Target) (*ssh.Client, *ssh.Certificate, error) {
	// The server is offered the algorithms of the keys pinned for it
	// first, so it presents one of them when it has several.
	algorithms, err := s.o.HostKeys.Algorithms(ctx, t.Agent)
	if err != nil {
		return nil, nil, err
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	timedOut := atomic.Bool{}
	timer := s.clock.AfterFunc(s.lim.HopTimeout, func() { timedOut.Store(true); cancel() })
	defer timer.Stop()

	if t.Host {
		// Noted before the hop opens, so a role or a permission set
		// taken away from here on closes it (AccessChanged).
		c.setHost()
		// And the user is read again after that: one who waited for
		// the server to start may have lost it meanwhile.
		if !s.mayHostShell(ctx, u.ID) {
			return nil, nil, noHostShell()
		}
	}
	if t.Guest {
		// The connection is noted before the access is read, so a grant
		// taken away from here on closes it (AccessChanged).
		c.setGuest(t.Agent.ID)
		if s.o.Guest == nil {
			return nil, nil, &Refusal{Code: CodeNotAllowed, Message: fmt.Sprintf("server %q isn't yours to connect to", t.Name)}
		}
		if err := s.o.Guest(ctx, u, t); err != nil {
			return nil, nil, err
		}
	}
	// sshd sees the tunnel's connections come from its own loopback: a
	// server's certificate is good for nothing else, on the server alone.
	principals, options := []string{vms.Principal(t.Agent.ID, t.Login)}, map[string]string{"source-address": tunnelSource}
	ctx = context.WithValue(ctx, dialUser{}, u.ID)
	var nc net.Conn
	if t.registered() {
		nc, err = s.openHost(ctx, c, u, t)
		if h, ok := c.hostOf(); ok {
			// It names the host, and the login itself while the host's sshd
			// takes no other name (§7.35.3).
			principals = h.host.CertPrincipals(t.Login)
			if h.host.Mode == hosts.ModeAgentless {
				// An agentless host sees the address the network gives the
				// gateway, which it can't know behind NAT.
				options = nil
			}
		}
	} else {
		nc, err = s.o.Dial(ctx, t)
	}
	if err != nil {
		if t.registered() {
			err = s.unreached(c, t, err, ctx.Err() != nil && !timedOut.Load())
		}
		return nil, nil, err
	}
	stop := context.AfterFunc(ctx, func() { _ = nc.Close() })
	defer stop()

	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	key, _ := ssh.NewSignerFromSigner(priv)
	cert, err := s.o.CA.SignUserCert(pki.UserCertRequest{
		Key:       key.PublicKey(),
		Principal: principals[0],
		Also:      principals[1:],
		KeyID:     "tidepool:" + u.Username + ":" + t.Agent.String(),
		// The gateway proxies a session's pty request, and the
		// forwarding the user may do (forward.go); nothing else of
		// sshd's is used.
		Extensions:      certExtensions(c, t),
		CriticalOptions: options,
	})
	if err != nil {
		_ = nc.Close()
		return nil, nil, err
	}
	certSigner, _ := ssh.NewCertSigner(cert, key)
	// The host key is checked during the key exchange, before the
	// certificate is offered: a machine that isn't the server never sees
	// it.
	hostKey := func(_ string, _ net.Addr, key ssh.PublicKey) error {
		// Noted before the check, so a key held back from here on closes
		// the connection (checkHost).
		c.setHostKey(hostkeys.Fingerprint(key))
		if err := hostKeyRefusal(t, s.o.HostKeys.Check(ctx, t.Agent, key)); err != nil {
			return err
		}
		return s.ownAccount(context.WithValue(ctx, accountConn{}, nc), c, u, t)
	}
	greeted := &greeting{Conn: nc}
	cc, chans, reqs, err := ssh.NewClientConn(greeted, net.JoinHostPort(t.Name, strconv.Itoa(SSHPort)), &ssh.ClientConfig{
		User:              t.Login,
		Auth:              []ssh.AuthMethod{ssh.PublicKeys(certSigner)},
		HostKeyCallback:   hostKey,
		HostKeyAlgorithms: algorithms,
		ClientVersion:     s.o.Version,
	})
	if err != nil {
		closedByCtx := !stop()
		_ = nc.Close()
		r := &Refusal{}
		switch {
		case errors.As(err, &r):
			err = r
		case timedOut.Load():
			err = fmt.Errorf("the %s's sshd didn't answer in time", t.kind())
		case closedByCtx:
			// The connection closing closed nc under the handshake,
			// which failed for it.
			err = errors.Join(ctx.Err(), err)
		case t.registered() && refusedLogin(err):
			s.log.Warn("gateway: a host didn't accept a login", slog.String("host", t.Agent.ID), slog.String("login", t.Login),
				slog.String("error", err.Error()))
			h, _ := c.hostOf()
			err = hostLoginRefusal(t, h.host)
			if h.host.CertNames != hosts.CertNamesHost && h.host.NamedOnly() {
				if err := s.o.Hosts.NamesRefused(ctx, t.Agent.ID); err != nil {
					s.log.Warn("gateway: asking a host's sshd whether it still takes its own certificates",
						slog.String("host", t.Agent.ID), slog.String("error", err.Error()))
				}
			}
		default:
			if said, away := greeted.turnedAway(); away {
				s.log.Warn("gateway: sshd turned the gateway away", slog.String("server", t.Agent.String()),
					slog.String("said", said), slog.String("error", err.Error()))
				err = turnedAwayRefusal(t)
			}
		}
		if h, ok := c.hostOf(); ok && (timedOut.Load() || (!closedByCtx && !greeted.began())) {
			s.o.Hosts.HostUnreached(h.host)
		}
		return nil, nil, err
	}
	// A timeout that fires now closed nc, so the client ends at once.
	stop()
	if h, ok := c.hostOf(); ok {
		if err := s.o.Hosts.HostReached(ctx, h.host); err != nil {
			s.log.Warn("gateway: recording that a host was reached", slog.String("host", t.Agent.ID), slog.String("error", err.Error()))
		}
	}
	// The client, with no handlers registered, refuses the channels the
	// server opens and answers its global requests false.
	return ssh.NewClient(cc, divertForwards(c, chans), reqs), cert, nil
}
