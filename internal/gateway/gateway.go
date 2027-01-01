// Package gateway is Tidepool's SSH gateway (PRD §7.11): an SSH server
// on server.ssh_listen that authenticates users by the public keys they
// registered (§7.26.2) and hops to their servers' sshd through the
// agent's tunnel (§7.6.2), logging in with a 1-hour certificate the
// internal SSH CA signs for one connection (§7.11.3).
//
// A connection goes through these steps, each bounded:
//
//  1. Admission: a connection over the gateway's cap, over the caps of
//     connections still authenticating (in total, from its address, its
//     network or its block), or from an address or network the limiter
//     holds back is closed at once. Once half the authenticating slots
//     are taken, new connections are dropped at random, more often as
//     the rest fill, as OpenSSH's MaxStartups does.
//  2. Handshake and authentication: the key exchange within KexTimeout
//     of connecting, then authentication within LoginGraceTime, or
//     everything within KexTimeout for a connection admitted with half
//     the authenticating slots taken, with at most MaxAuthTries. Only public keys are accepted; the key a client
//     proves it holds names the user, and a disabled user, an unknown
//     key and a user with MaxPerUser connections open are refused.
//  3. Routing: the SSH user name names the server (Resolver). A server
//     that can't be reached is refused with a message on the first
//     session, so the user sees why. A route that needs the user (the
//     menu, a confirmation) or a wait (a server starting or being
//     created) runs on the first session before the hop, which then
//     carries that session's requests to the server.
//  4. The hop: a fresh key held only in memory, a certificate for it
//     naming vms.Principal(server, login), and an SSH client connection to the
//     server's sshd through Dialer.
//  5. Proxying: session channels (shell, exec, sftp and other
//     subsystems) are proxied, at most MaxChannels at once on a
//     connection and MaxChannelsPerUser for a user, and each counts
//     against its user's session limit and ends at its target's
//     longest session or when idle too long (sessions.go). Port and
//     agent forwarding go through for users whose permission sets
//     allow them (forward.go); X11 forwarding is refused, and the
//     user's key never reaches the server.
//
// A direct-tcpip channel to port 22 of one of the user's servers, as
// ssh -J opens, is a ProxyJump (jump.go): a nested connection through
// the same steps from the handshake on, where the same key
// authenticates again, routed to the server the channel names.
//
// Connections and refusals are audited (gateway.connect, gateway.refuse
// and gateway.auth_failure) with key fingerprints and certificate
// serials, never keys or certificates.
package gateway

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/netip"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/hosts"
	"github.com/josegonzalez/tidepool/internal/permissions"
	"github.com/josegonzalez/tidepool/internal/pki"
)

// Limits bound the gateway's work. Zero fields take the defaults below.
type Limits struct {
	// MaxConns is the most connections open at once.
	MaxConns int
	// MaxPreAuth is the most connections still authenticating at once,
	// MaxPreAuthPerAddr the most from one address (an IPv6 address
	// counted by its /64), MaxPreAuthPerNet the most from one network
	// (an IPv4 /24 or an IPv6 /48) and MaxPreAuthPerBlock the most from
	// one IPv6 /32.
	MaxPreAuth         int
	MaxPreAuthPerAddr  int
	MaxPreAuthPerNet   int
	MaxPreAuthPerBlock int
	// PreAuthDropStart is how many connections may be authenticating
	// before new ones are dropped at random: none are at
	// PreAuthDropStart, and every one is at MaxPreAuth, the chance
	// rising evenly between. Half of MaxPreAuth when zero.
	PreAuthDropStart int
	// MaxPerUser is the most connections one user has open at once.
	MaxPerUser int
	// MaxChannels is the most channels a connection has open at once,
	// and MaxChannelsPerUser the most a user has open over all their
	// connections.
	MaxChannels        int
	MaxChannelsPerUser int
	// MaxForwards is the most forwarded channels a connection has open
	// at once (forward.go); they don't count as channels or sessions.
	MaxForwards int
	// MaxAuthTries is ssh.ServerConfig.MaxAuthTries.
	MaxAuthTries int
	// KexTimeout bounds the key exchange, from accepting the connection.
	// LoginGraceTime bounds authentication after it, which includes the
	// user answering their client's host key prompt, as OpenSSH's
	// LoginGraceTime does.
	KexTimeout     time.Duration
	LoginGraceTime time.Duration
	// HopTimeout bounds opening the hop: dialing the server and the
	// handshake with its sshd.
	HopTimeout time.Duration
	// RefusalTimeout is how long a refused connection is kept open for
	// the client to open the session the refusal is written to.
	RefusalTimeout time.Duration
	// IdleTimeout is how long the menu and the questions of connecting
	// to a stopped or missing server wait for a keystroke (§7.1.3).
	IdleTimeout time.Duration
}

// The default limits.
const (
	DefaultMaxConns           = 4096
	DefaultMaxPreAuth         = 256
	DefaultMaxPreAuthPerAddr  = 10
	DefaultMaxPreAuthPerNet   = 32
	DefaultMaxPreAuthPerBlock = 64
	DefaultMaxPerUser         = 20
	DefaultMaxChannels        = 10
	DefaultMaxChannelsPerUser = 40
	DefaultMaxAuthTries       = 6
	DefaultKexTimeout         = 20 * time.Second
	DefaultLoginGraceTime     = 120 * time.Second
	DefaultHopTimeout         = 30 * time.Second
	DefaultRefusalTimeout     = 10 * time.Second
	DefaultIdleTimeout        = 5 * time.Minute
)

func (l Limits) withDefaults() Limits {
	def := func(v *int, d int) {
		if *v <= 0 {
			*v = d
		}
	}
	defDur := func(v *time.Duration, d time.Duration) {
		if *v <= 0 {
			*v = d
		}
	}
	def(&l.MaxConns, DefaultMaxConns)
	def(&l.MaxPreAuth, DefaultMaxPreAuth)
	def(&l.MaxPreAuthPerAddr, DefaultMaxPreAuthPerAddr)
	def(&l.MaxPreAuthPerNet, DefaultMaxPreAuthPerNet)
	def(&l.MaxPreAuthPerBlock, DefaultMaxPreAuthPerBlock)
	def(&l.PreAuthDropStart, l.MaxPreAuth/2)
	def(&l.MaxPerUser, DefaultMaxPerUser)
	def(&l.MaxChannels, DefaultMaxChannels)
	def(&l.MaxChannelsPerUser, DefaultMaxChannelsPerUser)
	def(&l.MaxForwards, DefaultMaxForwards)
	def(&l.MaxAuthTries, DefaultMaxAuthTries)
	defDur(&l.KexTimeout, DefaultKexTimeout)
	defDur(&l.LoginGraceTime, DefaultLoginGraceTime)
	defDur(&l.HopTimeout, DefaultHopTimeout)
	defDur(&l.RefusalTimeout, DefaultRefusalTimeout)
	defDur(&l.IdleTimeout, DefaultIdleTimeout)
	return l
}

// Users finds the user a public key belongs to (auth.Service).
type Users interface {
	UserByKey(ctx context.Context, fingerprint string) (auth.User, auth.SSHKey, error)
}

// HostKeys pins and checks the host keys of the machines the hop
// connects to (hostkeys.Service).
type HostKeys interface {
	// Algorithms are the host key algorithms to offer the machine's
	// sshd, in order of preference.
	Algorithms(ctx context.Context, id pki.Identity) ([]string, error)
	// Check verifies the key the machine presented, answering a
	// *hostkeys.Mismatch for one that isn't pinned.
	Check(ctx context.Context, id pki.Identity, key ssh.PublicKey) error
	// Held reports whether a key Check passed waits for an admin's
	// decision since, as another machine has it.
	Held(ctx context.Context, id pki.Identity, fingerprint string) (bool, error)
}

// Signer signs the hop's certificates (pki.PKI).
type Signer interface {
	SignUserCert(r pki.UserCertRequest) (*ssh.Certificate, error)
}

// Options configures a Server.
type Options struct {
	// HostKey is the gateway's own host key, an ssh.AlgorithmSigner.
	// Required.
	HostKey ssh.Signer
	// CA signs the hop's certificates. Required.
	CA Signer
	// Users finds users by key. Required.
	Users Users
	// Resolve finds the server a connection asks for. Required.
	Resolve Resolver
	// Jump, when set, finds the server a ProxyJump names (jump.go);
	// without it every direct-tcpip channel is a port forward.
	Jump JumpResolver
	// Dial connects to a server's sshd. Required.
	Dial Dialer
	// ContainerDial, when set, connects a local forward to a server's
	// loopback to the port in its owner's devcontainer (container.go,
	// §7.20.3); without it every forward goes through the server's sshd.
	ContainerDial ContainerDialer
	// HostKeys checks the host key the server's sshd presents against
	// the keys pinned for it (§7.11.7). Required.
	HostKeys HostKeys
	// Allow, when set, refuses an authenticated user with an error,
	// whose message the user sees.
	Allow func(ctx context.Context, u auth.User) error
	// Recorder audits connections and refusals. Required.
	Recorder *audit.Recorder
	// Tap, when set, sees every proxied session, for session metadata
	// and recording (§7.15).
	Tap Tap
	// Mosh, when set, runs the mosh sessions mosh clients start through
	// the gateway (§7.13.2); without it a mosh bootstrap goes to the
	// server like any other command.
	Mosh Mosh
	// Activity, when set, is told of each session to a server and its
	// input and output, for the server's idle timer (§7.7.1,
	// vms.Service).
	Activity Activity
	// Policy, when set, finds the session limits of a target
	// (§7.11.6, ServerPolicy); DefaultSessionPolicy when nil.
	Policy func(ctx context.Context, t Target) (SessionPolicy, error)
	// Permissions, when set, returns a developer's effective
	// permissions, for port and agent forwarding (§7.11.4,
	// auth.Service.Permissions); without it developers may forward
	// nothing. Admins may forward both.
	Permissions func(ctx context.Context, userID string) (permissions.Permissions, error)
	// Notice, when set, returns a line written on the stderr of each
	// session to the target that starts a shell or a command, "" for
	// none, as a temporary home's warning (ServerNotice, §7.9.6).
	Notice func(ctx context.Context, t Target) string
	// Sharing, when set, reads what a user may do on a server shared
	// with them (§7.17.1, auth.Service): who else sees and joins its
	// sessions, and whether a connection to it may stay open. Without
	// it only a server's owner reaches it.
	Sharing Sharing
	// Guest, when set, is called before the hop of a connection to a
	// server shared with its user (Target.Guest): it makes the user's
	// account there, and returns a *Refusal when they may not connect
	// or it can't be made.
	Guest func(ctx context.Context, u auth.User, t Target) error
	// Hosts, when set, says what a user may do on a registered host
	// (§7.35.3, hosts.Service), and DialHost connects to one's sshd
	// (HostDialer); without both the gateway reaches none.
	Hosts    Hosts
	DialHost func(ctx context.Context, h hosts.Host) (net.Conn, error)
	// HostAccount, when set, is called for a connection to a user's own
	// account on a registered host (§7.35.3), before the host is offered
	// the certificate: it has the
	// host's agent make the account and set its sudo, and returns a
	// *Refusal when they have none there or it can't
	// (GuestAccounts.Ensure).
	HostAccount func(ctx context.Context, u auth.User, t Target) (sudo bool, err error)
	// HostDone, when set, is told the registered host of a connection to
	// a user's own account that went on after its grant ended, once it
	// closed, so that the account is ended too (GuestAccounts.Check).
	HostDone func(hostID string)
	// LiveChanged, when set, is told the server whose live sessions or
	// join requests changed (§7.17.2), for its page to show them
	// (vms.Service.SessionsChanged). It may be called with the gateway's
	// locks held, so it must neither block nor call the gateway.
	LiveChanged func(vmID string)
	// Limiter counts failed keys and stalled connections per address and
	// network; a new one when nil.
	Limiter *auth.GatewayLimiter
	Limits  Limits
	// Version is the gateway's SSH version string; "SSH-2.0-Tidepool"
	// when empty.
	Version string
	Clock   clock.Clock
	Logger  *slog.Logger
}

// Server is the SSH gateway.
type Server struct {
	o       Options
	lim     Limits
	clock   clock.Clock
	log     *slog.Logger
	limiter *auth.GatewayLimiter

	// random returns a number in [0, 1) for admit's random drops.
	random func() float64
	// reply answers a user's request that was passed to the server.
	reply func(req *ssh.Request, ok bool, payload []byte) error

	mu           sync.Mutex
	closed       bool
	conns        map[*conn]struct{}
	preAuth      int
	perAddr      map[string]int
	perNet       map[string]int
	perBlock     map[string]int
	byUser       map[string]map[*conn]struct{}
	userChannels map[string]int
	userSessions map[string]int
	refusals     map[string]refusalWindow
	// notices are the sessions each server's notices go to.
	notices notices
	// lives are the live sessions, for watching and joining (live.go).
	lives    lives
	wg       sync.WaitGroup
	listener net.Listener
	// stopping ends, by stop, when the gateway stops: for what doesn't
	// end with a connection.
	stopping context.Context
	stop     context.CancelFunc
}

// refusalWindow counts a user's audited refusals in the current minute.
type refusalWindow struct {
	start time.Time
	n     int
}

// Refusals audited per user per minute; the rest are only logged, so a
// client retrying in a loop can't fill the audit log.
const (
	refusalAudits      = 10
	refusalAuditWindow = time.Minute
)

// New returns a Server.
func New(o Options) (*Server, error) {
	if o.HostKey == nil || o.CA == nil || o.Users == nil || o.Resolve == nil || o.Dial == nil || o.HostKeys == nil || o.Recorder == nil {
		return nil, errors.New("gateway: HostKey, CA, Users, Resolve, Dial, HostKeys and Recorder are required")
	}
	if _, ok := o.HostKey.(ssh.AlgorithmSigner); !ok {
		return nil, errors.New("gateway: HostKey must be an ssh.AlgorithmSigner")
	}
	s := &Server{o: o, lim: o.Limits.withDefaults(), clock: o.Clock, log: o.Logger, limiter: o.Limiter, random: rand.Float64, reply: (*ssh.Request).Reply,
		conns: map[*conn]struct{}{}, perAddr: map[string]int{}, perNet: map[string]int{}, perBlock: map[string]int{}, byUser: map[string]map[*conn]struct{}{},
		userChannels: map[string]int{}, userSessions: map[string]int{}, refusals: map[string]refusalWindow{}}
	s.stopping, s.stop = context.WithCancel(context.Background())
	if s.clock == nil {
		s.clock = clock.New()
	}
	if s.log == nil {
		s.log = slog.Default()
	}
	if s.limiter == nil {
		s.limiter = auth.NewGatewayLimiter()
	}
	if s.o.Version == "" {
		s.o.Version = defaultVersion
	}
	return s, nil
}

// Serve accepts connections on ln until ctx ends, then closes ln and
// every connection and waits for them. It returns nil after ctx ends,
// and the listener's error when it fails otherwise.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		_ = ln.Close()
		return errors.New("gateway: the server is closed")
	}
	s.listener = ln
	s.mu.Unlock()
	stop := context.AfterFunc(ctx, s.shutdown)
	defer stop()
	s.log.Info("listening", slog.String("listener", "ssh"), slog.String("addr", ln.Addr().String()))

	var backoff time.Duration
	for {
		raw, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				s.shutdown()
				s.wg.Wait()
				if ctx.Err() != nil {
					return nil
				}
				return fmt.Errorf("gateway: %w", err)
			}
			// A transient error, such as running out of file
			// descriptors: wait a little, as net/http does.
			backoff = min(max(2*backoff, 5*time.Millisecond), time.Second)
			s.log.Warn("gateway: accepting a connection", slog.String("error", err.Error()), slog.Duration("retry_in", backoff))
			select {
			case <-s.clock.After(backoff):
			case <-ctx.Done():
			}
			continue
		}
		backoff = 0
		c, ok := s.admit(raw)
		if !ok {
			_ = raw.Close()
			continue
		}
		s.wg.Go(func() { s.serveConn(ctx, c) })
	}
}

// shutdown closes the listener and every connection, and refuses new
// ones.
func (s *Server) shutdown() {
	s.stop()
	s.mu.Lock()
	s.closed = true
	ln := s.listener
	all := make([]*conn, 0, len(s.conns))
	for c := range s.conns {
		all = append(all, c)
	}
	s.mu.Unlock()
	if ln != nil {
		_ = ln.Close()
	}
	for _, c := range all {
		s.closeSoon(c)
	}
}

// admit counts a new connection against the limits, or refuses it.
func (s *Server) admit(raw net.Conn) (*conn, bool) {
	ip := remoteIP(raw.RemoteAddr())
	key := auth.ClientKey(ip)
	network, block := netKey(ip, 48, 24), netKey(ip, 32, 24)
	// Stalls are counted per network for IPv6 only: an IPv4 /24 is often
	// shared (a carrier's NAT pool, a cloud's range), and its addresses
	// are scarce enough to count one by one.
	stallNet := ""
	if a, err := netip.ParseAddr(ip); err == nil && !a.Unmap().Is4() {
		stallNet = network
	}
	if s.limiter.AddrWait(key, stallNet, s.clock.Now()) > 0 {
		s.log.Debug("gateway: refusing a connection from an address or network that failed too often",
			slog.String("client_ip", ip))
		return nil, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	switch {
	case s.closed:
		return nil, false
	case len(s.conns) >= s.lim.MaxConns, s.preAuth >= s.lim.MaxPreAuth, s.perAddr[key] >= s.lim.MaxPreAuthPerAddr,
		s.perNet[network] >= s.lim.MaxPreAuthPerNet, s.perBlock[block] >= s.lim.MaxPreAuthPerBlock:
		s.log.Warn("gateway: refusing a connection over the limits", slog.String("client_ip", ip))
		return nil, false
	case s.preAuth >= s.lim.PreAuthDropStart &&
		s.random() < float64(s.preAuth-s.lim.PreAuthDropStart)/float64(s.lim.MaxPreAuth-s.lim.PreAuthDropStart):
		s.log.Warn("gateway: dropping a connection while many are authenticating", slog.String("client_ip", ip),
			slog.Int("authenticating", s.preAuth))
		return nil, false
	}
	// Once half the authenticating slots are taken, a new connection
	// gets KexTimeout for its whole handshake and authentication.
	short := s.preAuth >= s.lim.PreAuthDropStart
	c := &conn{srv: s, raw: raw, ip: ip, key: key, net: network, stallNet: stallNet, block: block, short: short,
		preAuth: true, closers: []func(){}}
	s.conns[c] = struct{}{}
	s.preAuth++
	s.perAddr[key]++
	s.perNet[network]++
	s.perBlock[block]++
	return c, true
}

// netKey is the prefix an address is counted in: its IPv6 /v6 or IPv4
// /v4.
func netKey(ip string, v6, v4 int) string {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return ip
	}
	bits := v6
	if a = a.Unmap(); a.Is4() {
		bits = v4
	}
	p, _ := a.Prefix(bits)
	return p.String()
}

// userFull reports whether the user has MaxPerUser connections open.
func (s *Server) userFull(userID string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.byUser[userID]) >= s.lim.MaxPerUser
}

// authenticated moves c, which keyID opened, from the connections still
// authenticating to its user's, or reports that the user has MaxPerUser
// open.
func (s *Server) authenticated(c *conn, userID, keyID string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.leavePreAuthLocked(c)
	if c.gone {
		// c closed already; it must not count again.
		return true
	}
	if len(s.byUser[userID]) >= s.lim.MaxPerUser {
		return false
	}
	if s.byUser[userID] == nil {
		s.byUser[userID] = map[*conn]struct{}{}
	}
	s.byUser[userID][c] = struct{}{}
	c.userID, c.keyID = userID, keyID
	return true
}

// openChannel counts a channel of c's user against MaxChannelsPerUser,
// or reports that the user has that many open.
func (s *Server) openChannel(c *conn) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.userChannels[c.userID] >= s.lim.MaxChannelsPerUser {
		return false
	}
	s.userChannels[c.userID]++
	return true
}

// closeChannel stops counting a channel openChannel counted.
func (s *Server) closeChannel(c *conn) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.userChannels[c.userID]--; s.userChannels[c.userID] <= 0 {
		delete(s.userChannels, c.userID)
	}
}

// auditRefusal reports whether a refusal of the user may be audited:
// at most refusalAudits a minute are.
func (s *Server) auditRefusal(userID string) bool {
	now := s.clock.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	w := s.refusals[userID]
	if now.Sub(w.start) >= refusalAuditWindow {
		if len(s.refusals) >= 1024 {
			for id, o := range s.refusals {
				if now.Sub(o.start) >= refusalAuditWindow {
					delete(s.refusals, id)
				}
			}
		}
		w = refusalWindow{start: now}
	}
	w.n++
	s.refusals[userID] = w
	return w.n <= refusalAudits
}

// leavePreAuthLocked stops counting c as authenticating. s.mu is held.
func (s *Server) leavePreAuthLocked(c *conn) {
	if !c.preAuth {
		return
	}
	c.preAuth = false
	s.preAuth--
	if s.perAddr[c.key]--; s.perAddr[c.key] <= 0 {
		delete(s.perAddr, c.key)
	}
	if s.perNet[c.net]--; s.perNet[c.net] <= 0 {
		delete(s.perNet, c.net)
	}
	if s.perBlock[c.block]--; s.perBlock[c.block] <= 0 {
		delete(s.perBlock, c.block)
	}
}

// forget drops c once it has closed.
func (s *Server) forget(c *conn) {
	c.stopCutTimer()
	s.mu.Lock()
	defer s.mu.Unlock()
	c.gone = true
	s.leavePreAuthLocked(c)
	delete(s.conns, c)
	if m := s.byUser[c.userID]; m != nil {
		delete(m, c)
		if len(m) == 0 {
			delete(s.byUser, c.userID)
		}
	}
}

// UserDisabled closes the user's connections and ends their watches of
// live sessions, the page's too, for auth.Service.OnUserDisabled.
func (s *Server) UserDisabled(userID string) {
	s.stopWatchers(userID, "", leaveReasonDisabled)
	s.closeUser(userID, "", "the user was disabled")
}

// KeyDeleted closes the user's connections the key opened, and their
// watches through the gateway it opened, for auth.Service.OnKeyDeleted.
func (s *Server) KeyDeleted(userID, keyID string) {
	s.stopWatchers(userID, keyID, leaveReasonKey)
	s.closeUser(userID, keyID, "the key was deleted")
}

// ProxyUnlinked closes the user's connections and ends their watches,
// the page's too, for auth.Service.OnProxyUnlinked: whoever held the
// proxy identity may have opened them.
func (s *Server) ProxyUnlinked(userID string) {
	s.stopWatchers(userID, "", leaveReasonUnlinked)
	s.closeUser(userID, "", "the account was unlinked from its proxy identity")
}

// AccessChanged closes the users' connections that forward ports or
// their agent when they may no longer, for auth.Service.OnAccessChanged:
// a role, group or permission set change took the permission away
// (§7.11.4), and those to a server itself when the user is no longer an
// admin or has host_shell no more (§7.20.3). Web terminal connections never forward, so they are
// never closed for it. The users' watches of live sessions, the page's
// too, are checked again, and those they may no longer have end
// (§7.17.2).
func (s *Server) AccessChanged(userIDs []string) {
	ctx := context.Background()
	seen := map[string]bool{}
	for _, id := range userIDs {
		if seen[id] {
			continue
		}
		seen[id] = true
		s.accessChanged(ctx, id)
		// What the user may forward now, by the shared server a
		// connection is routed to, "" for their own.
		now := map[string]forwardPerms{}
		var hostOnce sync.Once
		var mayHost bool
		host := func() bool {
			hostOnce.Do(func() { mayHost = s.mayHostShell(ctx, id) })
			return mayHost
		}
		for _, c := range s.userConns(id, "") {
			if c.isHost() && !host() {
				s.log.Info("gateway: closing a connection: the user may no longer connect to the server itself",
					slog.String("user_id", id), slog.String("client_ip", c.ip))
				s.closeSoon(c)
				continue
			}
			// A connection to a server shared with the user ends when
			// they may no longer connect to it (§7.17.1).
			vm := c.guestOf()
			if vm != "" && !s.mayConnect(ctx, id, vm) {
				s.log.Info("gateway: closing a connection: the server is no longer shared with the user to connect to",
					slog.String("user_id", id), slog.String("server", vm), slog.String("client_ip", c.ip))
				s.closeSoon(c)
				continue
			}
			// One to a registered host ends when they lost its login.
			s.checkHost(ctx, c, id)
			if c.cut.Load() {
				// It closes once its sessions were told why.
				continue
			}
			// A connection being routed reads the permissions again.
			had, u := c.accessChanged()
			if !had.port && !had.agent {
				continue
			}
			p, ok := now[vm]
			if !ok {
				p = s.currentForwarding(ctx, u, vm)
				now[vm] = p
			}
			if (had.port && !p.port) || (had.agent && !p.agent) {
				s.log.Info("gateway: closing a connection: the user may no longer forward what it may",
					slog.String("user_id", id), slog.String("client_ip", c.ip))
				s.closeSoon(c)
			}
		}
	}
}

// mayHostShell reports whether the user, read again, may still reach
// a server of theirs itself: an admin, or a user whose permission sets
// have host_shell. A user or permissions that can't be read allow
// nothing.
func (s *Server) mayHostShell(ctx context.Context, userID string) bool {
	g, ok := s.o.Users.(userGetter)
	if !ok {
		return false
	}
	u, err := g.GetUser(ctx, userID)
	if err != nil {
		s.log.Error("gateway: reading a user to see whether they may connect to the server itself; they may not",
			slog.String("user_id", userID), slog.String("error", err.Error()))
		return false
	}
	if u.Role == auth.RoleAdmin {
		return true
	}
	if s.o.Permissions == nil {
		return false
	}
	p, err := s.o.Permissions(ctx, userID)
	return err == nil && p.HostShell
}

// mayConnect reports whether the server is shared with the user with
// connect. A failed read keeps the connection: the next change checks
// it again.
func (s *Server) mayConnect(ctx context.Context, userID, vmID string) bool {
	if s.o.Sharing == nil {
		return false
	}
	acc, err := s.o.Sharing.ServerAccess(ctx, userID, vmID)
	if err != nil {
		s.log.Error("gateway: reading a shared server's access", slog.String("error", err.Error()))
		return true
	}
	return acc.Can(permissions.ServerConnect)
}

// userGetter reads a user (auth.Service), for AccessChanged to see a
// changed role.
type userGetter interface {
	GetUser(ctx context.Context, id string) (auth.User, error)
}

// currentForwarding is what u may forward now, on the server shared
// with them that guest names or on their own: as forwarding works it
// out, with u read again when Options.Users can, and nothing when it
// can't be.
func (s *Server) currentForwarding(ctx context.Context, u auth.User, guest string) forwardPerms {
	if g, ok := s.o.Users.(userGetter); ok {
		cur, err := g.GetUser(ctx, u.ID)
		if err != nil {
			s.log.Error("gateway: reading a user after their access changed; refusing forwarding",
				slog.String("user", u.Username), slog.String("error", err.Error()))
			return forwardPerms{}
		}
		u = cur
	}
	return s.forwarding(ctx, u, guest)
}

// userConns returns the user's open connections, only those keyID
// opened when it is set.
func (s *Server) userConns(userID, keyID string) []*conn {
	s.mu.Lock()
	defer s.mu.Unlock()
	var all []*conn
	for c := range s.byUser[userID] {
		if keyID == "" || c.keyID == keyID {
			all = append(all, c)
		}
	}
	return all
}

// closeUser closes the user's connections, only those keyID opened when
// it is set.
func (s *Server) closeUser(userID, keyID, why string) {
	for _, c := range s.userConns(userID, keyID) {
		s.log.Info("gateway: closing a connection: "+why, slog.String("user_id", userID), slog.String("client_ip", c.ip))
		s.closeSoon(c)
	}
}

// Conns returns how many connections are open.
func (s *Server) Conns() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.conns)
}

// remoteIP is the host of a connection's remote address.
func remoteIP(a net.Addr) string {
	if a == nil {
		return ""
	}
	host, _, err := net.SplitHostPort(a.String())
	if err != nil {
		return a.String()
	}
	return host
}
