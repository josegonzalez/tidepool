package gateway

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/hosts"
	"github.com/josegonzalez/tidepool/internal/pki"
	"github.com/josegonzalez/tidepool/internal/tunnel"
)

// Registered hosts (PRD §7.11.2, §7.35.3): `ssh deploy+db-1@gateway`
// reaches the host db-1 as its account deploy, which a permission set
// grants the user on hosts with its labels, or as the user's own account
// there, which its agent makes, and `ssh db-1@gateway` as the
// only login the user has there, or the one they choose. The same rules
// decide it when the connection is routed, right before its hop, and
// whenever they may have changed while it is open (hosts.Service.Access);
// what can't be read is refused.

// Hosts says what users may do on registered hosts (hosts.Service).
type Hosts interface {
	Access(ctx context.Context, userID, id string) (hosts.Access, error)
	FindAccess(ctx context.Context, userID, ref string) (hosts.Access, error)
	Reachable(ctx context.Context, userID string, limit int) ([]hosts.Access, error)
	// NamesRefused hears of a login that a host's sshd refused to a
	// certificate naming the host alone, on its agent's word.
	NamesRefused(ctx context.Context, id string) error
	// HostReached and HostUnreached hear of a login whose host's sshd
	// answered, and of one that couldn't connect to it, for the host's
	// health.
	HostReached(ctx context.Context, h hosts.Host) error
	HostUnreached(h hosts.Host)
}

// Refusal codes of registered hosts.
const (
	// CodeHostProfile is a host whose profile has problems.
	CodeHostProfile = "host_profile_problems"
	// CodeNoStandingAccess is a host whose profile needs a just-in-time
	// grant for each session.
	CodeNoStandingAccess = "no_standing_access"
	// CodeHostLogin is a host whose sshd didn't accept the login the user
	// may use there.
	CodeHostLogin = "host_login_refused"
	// CodeHostAddress is a host whose address leads only to addresses the
	// gateway doesn't connect to.
	CodeHostAddress = "host_address_refused"
	// CodeAmbiguous is an address that names both a registered host a
	// user enrolled and a server shared with the caller.
	CodeAmbiguous = "ambiguous_name"
)

// registered reports whether the target is a registered host.
func (t Target) registered() bool { return t.Agent.Kind == pki.KindHost }

// kind is what messages call the target.
func (t Target) kind() string {
	if t.registered() {
		return "host"
	}
	return "server"
}

// address is the SSH user name that reaches the same target again, by its
// id: as the same login on a registered host, and past the devcontainer
// of a server when the target is.
func (t Target) address() string {
	switch {
	case t.registered():
		return t.Login + "+" + t.Agent.ID
	case t.Host:
		return t.Agent.ID + HostSuffix
	}
	return t.Agent.ID
}

func hostTarget(a hosts.Access, login, action string) Target {
	return Target{Agent: pki.Identity{Kind: pki.KindHost, ID: a.Host.ID}, Name: a.Host.Name, Login: login, Action: action}
}

// hostDenied is why nobody gets in to the host with standing access, or
// nil.
func hostDenied(a hosts.Access) error {
	name := a.Host.Name
	switch a.Denied {
	case "":
		return nil
	case hosts.DeniedProfile:
		return &Refusal{Code: CodeHostProfile, Message: fmt.Sprintf(
			"the profile of host %q has problems, so it allows no connections; ask an admin to fix it", name)}
	case hosts.DeniedStanding:
		return &Refusal{Code: CodeNoStandingAccess, Message: fmt.Sprintf(
			"host %q allows no standing access: each session there needs a grant for a limited time; ask for one with `tidepool access request`", name)}
	}
	return &Refusal{Code: CodeNotAllowed, Message: fmt.Sprintf(
		"host %q allows only accounts Tidepool makes, and has no agent to make them; ask an admin to change its profile", name)}
}

// mayLogin refuses a login the user doesn't have on the host.
func mayLogin(a hosts.Access, login string) error {
	if err := hostDenied(a); err != nil {
		return err
	}
	if a.Allows(login) {
		return nil
	}
	msg := fmt.Sprintf("you don't have the login %s on host %q", shown(login), a.Host.Name)
	if len(a.Logins) > 0 {
		msg += "; yours there: " + strings.Join(a.Logins, ", ")
	}
	own := ownHint(a)
	if msg += own; own == "" && len(a.Logins) == 0 {
		msg += "; ask an admin for it"
	}
	return &Refusal{Code: CodeNotAllowed, Message: msg}
}

// ownHint names the user's own account on the host when their logins
// don't, as an admin's, "" otherwise.
func ownHint(a hosts.Access) string {
	if a.Own == "" || slices.Contains(a.Logins, a.Own) {
		return ""
	}
	return "; your own account there is " + a.Own
}

// refusedLogin reports whether err is x/crypto/ssh's, which has no type,
// for a server that accepted none of the client's keys.
func refusedLogin(err error) bool { return strings.Contains(err.Error(), "unable to authenticate") }

// hostLoginRefusal refuses a login the sshd of the host h didn't accept.
func hostLoginRefusal(t Target, h hosts.Host) *Refusal {
	msg := fmt.Sprintf("host %q didn't accept the login %s; ask an admin to check that the "+
		"account exists there and may log in, and that TrustedUserCAKeys in the host's sshd names Tidepool's SSH CA", t.Name, shown(t.Login))
	if h.CertNames == hosts.CertNamesHost {
		// Nobody but its admin knows whether these are there.
		msg += ", with these lines: " + strings.Join(hosts.PrincipalsLines(h.ID), "; ")
		if h.Mode == hosts.ModeAgent {
			// The agent may have taken its own out.
			msg += "; without them, tidepool hosts edit " + h.Name + " --certificate-names login lets the gateway in again"
		}
	} else if h.NamedOnly() {
		msg += ", with the agent's AuthorizedPrincipalsCommand line, which has the certificate's name " + hosts.CertPrefix(h.ID) + "%u"
	}
	if h.Mode == hosts.ModeAgentless {
		msg += "; lines there with tidepool:host: and another id, from an earlier registration, have to go"
	}
	return &Refusal{Code: CodeHostLogin, Message: withHint(t.SharedHint, msg)}
}

// registeredHost is the route to the registered host an address names, as
// <host> or <login>+<host> with the host's name or id, and false when it
// names none the user can see. A plain address is routed to the only
// login the user has there, or asks which.
func (c *connector) registeredHost(ctx context.Context, u auth.User, requested string) (Route, bool, error) {
	if c.o.Hosts == nil {
		return Route{}, false, nil
	}
	login, ref := "", requested
	if i := strings.LastIndex(requested, "+"); i >= 0 {
		login, ref = requested[:i], requested[i+1:]
		if login == "" {
			return Route{}, false, nil
		}
	}
	if !hosts.ValidName(ref) {
		return Route{}, false, nil
	}
	a, err := c.o.Hosts.FindAccess(ctx, u.ID, ref)
	if errors.Is(err, hosts.ErrNotFound) {
		return Route{}, false, nil
	}
	if err != nil {
		return Route{}, false, err
	}
	if login != "" {
		// Their Tidepool name is their own account too, when it can't be
		// a login itself.
		if a.Own != "" && !a.Allows(login) && strings.EqualFold(login, u.Username) {
			login = a.Own
		}
		return Route{Target: hostTarget(a, login, ""), userNamed: !a.Host.NamedByAdmin}, true, mayLogin(a, login)
	}
	r, err := plainHost(a)
	r.userNamed = !a.Host.NamedByAdmin
	return r, true, err
}

// onlyHost is the route r, or its err, for a connection that asked for the
// registered host with the id and a login there: any other target is
// refused, as is a route with a connect flow, which such an address has
// none of. An address that no longer names the host, as when it was just
// deregistered, would otherwise go on to name one of the user's servers,
// or one to create.
func onlyHost(id string, r Route, err error) (Route, error) {
	if err != nil && !errors.As(err, new(*Refusal)) {
		return r, err
	}
	if r.Connect == nil && r.Target.Agent == (pki.Identity{Kind: pki.KindHost, ID: id}) {
		return r, err
	}
	return Route{}, &Refusal{Code: CodeNoServer, Message: "you can no longer reach that host"}
}

// plainHost is the route to a host named without a login.
func plainHost(a hosts.Access) (Route, error) {
	name := a.Host.Name
	r := Route{Target: hostTarget(a, "", ""), logins: a.Logins}
	if err := hostDenied(a); err != nil {
		return r, err
	}
	switch len(a.Logins) {
	case 0:
		msg := fmt.Sprintf("you have no login on host %q; ask an admin for one", name)
		if a.AnyLogin || a.Own != "" {
			msg = fmt.Sprintf("name the login to use on host %q, as <login>+%s", name, name) + ownHint(a)
		}
		return r, &Refusal{Code: CodeNotAllowed, Message: msg}
	case 1:
		r.Target.Login = a.Logins[0]
		return r, nil
	}
	r.Connect = func(ctx context.Context, term *Term) (Target, error) {
		if !term.PTY {
			return Target{}, &Refusal{Code: CodeNeedsTerminal, Message: fmt.Sprintf(
				"you have several logins on host %q (%s); connect as <login>+%s, or from a terminal to be asked", name,
				strings.Join(a.Logins, ", "), name)}
		}
		i, err := term.Choose(ctx, fmt.Sprintf("Your logins on host %s:", name), a.Logins)
		if err != nil {
			return Target{}, answerRefusal(term, err)
		}
		// The hop reads the user's access again, since they took a while
		// to answer.
		return hostTarget(a, a.Logins[i], ActionMenu), nil
	}
	return r, nil
}

// menuHosts are the registered hosts the menu lists: those the user has a
// login on.
func (c *connector) menuHosts(ctx context.Context, u auth.User) ([]hosts.Access, bool, error) {
	if c.o.Hosts == nil {
		return nil, false, nil
	}
	list, err := c.o.Hosts.Reachable(ctx, u.ID, c.o.MaxListed+1)
	return list[:min(len(list), c.o.MaxListed)], len(list) > c.o.MaxListed, err
}

// drawHosts writes the menu's registered hosts, numbered from first.
func drawHosts(term *Term, list []hosts.Access, more bool, first int) {
	if len(list) == 0 {
		return
	}
	term.Line("")
	term.Line("Registered hosts you have a login on")
	width := len("NAME")
	for _, a := range list {
		width = max(width, len(a.Host.Name))
	}
	term.Line("  %3s  %-*s  %s", "#", width, "NAME", "LOGINS")
	for i, a := range list {
		term.Line("  %3d  %-*s  %s", first+i, width, a.Host.Name, strings.Join(a.Logins, ", "))
	}
	if more {
		term.Line("  and more, not listed; connect to one with ssh <login>+<host>@<gateway>")
	}
}

// menuHost connects to a registered host picked in the menu.
func (c *connector) menuHost(ctx context.Context, term *Term, r Route) (Target, error) {
	if r.Connect != nil {
		return r.Connect(ctx, term)
	}
	r.Target.Action = ActionMenu
	return r.Target, nil
}

// HostDialer connects to registered hosts: to one with an agent through
// its tunnel, at port, and to an agentless one at its address (dial,
// hosts.Dialer.DialHost).
func HostDialer(hub *tunnel.Hub, port int, dial func(context.Context, hosts.Host) (net.Conn, error)) func(context.Context, hosts.Host) (net.Conn, error) {
	return func(ctx context.Context, h hosts.Host) (net.Conn, error) {
		if h.Mode == hosts.ModeAgent {
			return TunnelDialer(hub, port)(ctx, Target{Agent: pki.Identity{Kind: pki.KindHost, ID: h.ID}, Name: h.Name})
		}
		c, err := dial(ctx, h)
		if errors.Is(err, hosts.ErrAddressRefused) {
			return nil, errors.Join(&Refusal{Code: CodeHostAddress, Message: fmt.Sprintf(
				"the address of host %q leads to one Tidepool doesn't connect to; ask an admin to check it", h.Name)}, err)
		}
		return c, err
	}
}

// hostConn is what a connection to a registered host was let in with:
// what a change to the host or the user's access is compared with.
type hostConn struct {
	target Target
	// seen is set once the access was read, before the hop.
	seen bool
	host hosts.Host
	// own is set for the user's own account, and sudo when it has it.
	own, sudo bool
	// noSudo is set when the agent said that the host has no sudo to give.
	noSudo bool
	// hadSudo is set once the agent said that the account has sudo.
	hadSudo bool
	// notice, when set, is written into each session that starts a shell
	// or a command.
	notice string
	// policies are the recording policies the open sessions started
	// under, by their slots.
	policies map[*SessionSlot]string
	// key is the fingerprint of the SSH host key the host showed.
	key string
	// grant is how the login depends on the user's grants, and glass is
	// set once the login, or sudo with it, depends on break-glass.
	grant grantUse
	glass bool
}

// leastRecorded is the recording policy of the open session that records
// the least, and false when none is open.
func (h hostConn) leastRecorded() (string, bool) {
	least, any := "", false
	for _, p := range h.policies {
		if !any || recordingRank(p) < recordingRank(least) {
			least, any = p, true
		}
	}
	return least, any
}

// setRegistered notes the registered host the connection is about to hop
// to, and hostOf returns it.
func (c *conn) setRegistered(h hostConn) {
	c.mu.Lock()
	defer c.mu.Unlock()
	h.policies = map[*SessionSlot]string{}
	c.reg = &h
}

// setHostKey notes the SSH host key the registered host showed.
func (c *conn) setHostKey(fingerprint string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.reg != nil {
		c.reg.key = fingerprint
	}
}

func (c *conn) hostOf() (hostConn, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.reg == nil {
		return hostConn{}, false
	}
	h := *c.reg
	h.policies = maps.Clone(h.policies)
	return h, true
}

// recordedAs notes the recording policy a session of the connection
// started under, until its slot closes (sessionEnded), which it may have by
// now, and reports whether the host or the user's access changed since gen.
func (c *conn) recordedAs(slot *SessionSlot, policy string, gen uint64) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !slot.isClosed() {
		c.reg.policies[slot] = policy
	}
	return c.regGen != gen
}

func (c *conn) sessionEnded(slot *SessionSlot) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.reg != nil {
		delete(c.reg.policies, slot)
	}
}

// seeHost notes what the connection's hop goes by, unless the host or the
// user's access changed since gen.
func (c *conn) seeHost(gen uint64, a hosts.Access) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.regGen != gen {
		return false
	}
	c.reg.seen, c.reg.host = true, a.Host
	c.reg.own = a.IsOwn(c.reg.target.Login)
	c.reg.sudo = c.reg.own && a.Sudo
	c.reg.glass = a.Glass(c.reg.target.Login)
	return true
}

func (c *conn) hostGen() uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.regGen
}

func (c *conn) hostChanged() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.regGen++
}

// maxHostReads is how often openHost reads a user's access while it keeps
// changing, before it refuses.
const maxHostReads = 3

// openHost connects to the registered host t for the hop, once the user's
// access, read now, allows its login. The connection is noted first, so
// a change from here on closes it (checkHost).
func (s *Server) openHost(ctx context.Context, c *conn, u auth.User, t Target) (net.Conn, error) {
	c.setRegistered(hostConn{target: t})
	if s.o.Hosts == nil || s.o.DialHost == nil {
		return nil, &Refusal{Code: CodeNoServer, Message: "this gateway reaches no registered hosts"}
	}
	for range maxHostReads {
		gen := c.hostGen()
		a, err := s.o.Hosts.Access(ctx, u.ID, t.Agent.ID)
		if errors.Is(err, hosts.ErrNotFound) {
			return nil, &Refusal{Code: CodeNoServer, Message: fmt.Sprintf("there is no host %q that you can reach", t.Name)}
		}
		if err != nil {
			return nil, err
		}
		if err := mayLogin(a, t.Login); err != nil {
			return nil, err
		}
		if c.seeHost(gen, a) {
			s.watchGrant(c, u.ID, a)
			if h, ok := c.hostOf(); ok && h.own {
				ctx = context.WithValue(ctx, withAccount{}, true)
			}
			nc, err := s.o.DialHost(ctx, a.Host)
			if errors.Is(err, hosts.ErrAddressRefused) {
				s.log.Warn("gateway: not connecting to a host", slog.String("host", a.Host.ID), slog.String("name", a.Host.Name),
					slog.String("error", err.Error()))
			}
			return nc, err
		}
	}
	return nil, &Refusal{Code: CodeHopFailed, Message: fmt.Sprintf("access to host %q changed just now; try again", t.Name)}
}

// ownAccount has the host's agent make the user's own account, or bring
// its sudo in line, when the hop is to that one (Options.HostAccount). It
// runs once the host showed a pinned key and before it is offered the
// certificate, so none is made on a host the hop wouldn't go to. The
// access is read again as the account is made, and a change after that
// closes the connection (checkHost).
func (s *Server) ownAccount(ctx context.Context, c *conn, u auth.User, t Target) error {
	h, ok := c.hostOf()
	if !ok || !h.own {
		return nil
	}
	if s.o.HostAccount == nil {
		return &Refusal{Code: CodeNotAllowed, Message: "this gateway makes no accounts on registered hosts"}
	}
	sudo, err := s.o.HostAccount(ctx, u, t)
	if err == nil {
		c.setSudo(sudo)
	}
	if h.sudo || sudo {
		s.sudoAnswered(u.ID, t.Agent.ID, sudo, err)
	}
	return err
}

// setSudo notes whether the user's own account, now made, has sudo, and
// tells the user when it should have.
func (c *conn) setSudo(sudo bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.reg.sudo && !sudo {
		c.reg.notice = fmt.Sprintf("your account on host %q should have sudo, but sudo isn't installed there", c.reg.target.Name)
	}
	if !sudo && c.reg.hadSudo {
		// Another connection's shell may have got it meanwhile.
		return
	}
	c.reg.sudo, c.reg.noSudo = c.reg.sudo && sudo, c.reg.sudo && !sudo
	if !sudo {
		c.reg.grant.sudo = ""
	}
}

// gainSudo notes that the user's access to their own account came to have
// sudo while the connection is open: whatever has the agent give it, the
// connection can use it then (sudoAnswered).
func (c *conn) gainSudo(a hosts.Access) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.reg.own && a.Sudo && !c.reg.noSudo {
		c.reg.sudo = true
	}
}

// PolicyTap is a SessionTap that knows the recording policy of the
// session it watches, once the session started.
type PolicyTap interface {
	Policy() string
}

// PolicyEverything is what a PolicyTap says for a session that is recorded
// as break-glass asks for (hosts.Access.Glass): beside the output and what
// is typed, input without a terminal, the environment and long commands,
// which the policy output_input leaves out.
const PolicyEverything = "everything"

// Request passes the request on, and notes the recording policy a session
// on a registered host starts under: checkHost closes the connection once
// the host's profile records more than any of its sessions does.
func (ct connTap) Request(fromUser bool, typ string, payload []byte) error {
	c := ct.ss.c
	if fromUser && c.cut.Load() {
		return &Refusal{Code: CodeUnavailable, Message: cutRefused}
	}
	if why := c.refusesNew(); fromUser && startRequests[typ] && why != "" {
		return &Refusal{Code: CodeNotAllowed, Message: why}
	}
	pt, ok := ct.SessionTap.(PolicyTap)
	if !ok || !fromUser || !startRequests[typ] || !ct.ss.target.registered() {
		return ct.SessionTap.Request(fromUser, typ, payload)
	}
	gen := c.hostGen()
	if err := ct.SessionTap.Request(fromUser, typ, payload); err != nil {
		return err
	}
	if c.recordedAs(ct.slot, pt.Policy(), gen) {
		// The profile may have changed after the session read it, when
		// the check didn't know of the session yet.
		ct.ss.srv.checkHost(ct.ss.ctx, c, ct.ss.user.ID)
	}
	return nil
}

// recordingRank orders the recording policies by how much they record. One
// this release doesn't know records everything.
func recordingRank(policy string) int {
	switch policy {
	case "off":
		return 0
	case "output":
		return 1
	case PolicyEverything:
		return 3
	}
	return 2
}

// recordingOf is how the sessions of someone with the access are recorded
// as login.
func recordingOf(a hosts.Access, login string) string {
	if a.Glass(login) {
		return PolicyEverything
	}
	return a.Recording(login)
}

// checkHost closes the connection when it goes to a registered host and
// may not go on: the user lost its login, or sudo with it, or can't see
// the host, the host's profile allows it no more, more is to be recorded than one
// of its open sessions does (recordingOf), it has forwards from
// before the user broke glass, the host has another address, its SSH host key
// is held back as another machine has it, or it can't be read. Its
// sessions are told why first.
func (s *Server) checkHost(ctx context.Context, c *conn, userID string) {
	h, ok := c.hostOf()
	// One that is closing may still have its hop.
	if !ok || c.cut.Load() {
		return
	}
	// One about to hop reads its access again.
	c.hostChanged()
	// why is for the log and says for the user.
	why, says := "", ""
	name := h.target.Name
	a, err := s.o.Hosts.Access(ctx, userID, h.target.Agent.ID)
	h, _ = c.hostOf()
	held := false
	if err == nil && h.key != "" {
		held, err = s.o.HostKeys.Held(ctx, h.target.Agent, h.key)
	}
	least, open := h.leastRecorded()
	// A grant that ended can leave what is open to go on.
	login := h.target.Login
	goesOn := !a.Allows(login) && h.seen && a.Continues(h.grant.login, login)
	ended := !h.grant.ends.IsZero() && !s.clock.Now().Before(h.grant.ends)
	switch {
	case errors.Is(err, hosts.ErrNotFound):
		why = "the host is gone or the user no longer sees it"
		says = fmt.Sprintf("you can no longer reach host %q", name)
	case err != nil:
		why = "the user's access to the host can't be read"
		says = fmt.Sprintf("your access to host %q couldn't be checked", name)
		s.log.Error("gateway: reading a user's access to a host", slog.String("host", h.target.Agent.ID),
			slog.String("error", err.Error()))
	case !a.Allows(login) && !goesOn && ended:
		why = "the user's grant for the host ended"
		says = fmt.Sprintf("your grant for %s on host %q ended", shown(login), name)
	case !a.Allows(login) && !goesOn:
		why = "the user no longer has the login on the host"
		says = fmt.Sprintf("you no longer have the login %s on host %q", shown(h.target.Login), name)
	case held:
		why = "the host's SSH key is held back"
		says = fmt.Sprintf("the SSH host key of host %q waits for an admin, since another machine has it", name)
	case !h.seen:
	case h.own != a.IsOwn(login) && !goesOn:
		why = "the login is no longer the account it was"
		says = fmt.Sprintf("the login %s on host %q is no longer the account it was", shown(h.target.Login), name)
	// Also where the login goes on: a root shell that is open would keep
	// root with no end.
	case h.sudo && !a.Sudo && h.grant.sudo != "" && ended:
		why = "the user's grant for sudo on the host ended"
		says = fmt.Sprintf("your grant for sudo on host %q ended", name)
	case h.sudo && !a.Sudo:
		why = "the user no longer has sudo on the host"
		says = fmt.Sprintf("you no longer have sudo on host %q", name)
	case a.Host.Mode != h.host.Mode || a.Host.Address != h.host.Address || a.Host.Port != h.host.Port:
		why = "the host's address changed"
		says = fmt.Sprintf("the address of host %q changed", name)
	case open && recordingRank(recordingOf(a, login)) > recordingRank(least):
		why = "the sessions on the host are to be recorded more now"
		says = fmt.Sprintf("more of the sessions on host %q is recorded now", name)
	case a.Glass(login) && !c.reachGlass():
		why = "it has forwards from before the user broke glass"
		says = fmt.Sprintf("your access to host %q is by break-glass now, and forwards from before can't go on", name)
	}
	if why == "" && h.seen {
		if goesOn {
			s.grantLapsed(c)
			return
		}
		c.gainSudo(a)
		s.watchGrant(c, userID, a)
		s.auditGrants(ctx, c)
	}
	if why == "" || !c.cutOff() {
		return
	}
	s.log.Info("gateway: closing a connection: "+why, slog.String("user_id", userID), slog.String("host", h.target.Agent.ID),
		slog.String("login", h.target.Login), slog.String("client_ip", c.ip))
	// The sessions wait for the message, and the host is cut off before it
	// is written: a client that doesn't read it gets no more time there.
	// Closing the hop isn't waited for, nor in the time the message has.
	sessions := c.holdHostSessions()
	timer := s.clock.NewTimer(closeNoticeWait)
	s.apart(c, c.cutHost)
	if told := tellHost(sessions, says+", so this connection closed"); told != nil {
		// Not waited for here, so one client that reads slowly delays no
		// other connection's close.
		if !s.apart(c, func() {
			defer c.close()
			defer timer.Stop()
			select {
			case <-told:
			case <-timer.C():
				return
			}
			// Closing with input unread resets the connection, and what
			// the client hasn't read yet is lost with it: it reads to the
			// end first, and then closes its side.
			hc, ok := c.raw.(interface{ CloseWrite() error })
			if !ok || hc.CloseWrite() != nil {
				return
			}
			gone := make(chan struct{})
			c.onClose(func() { close(gone) })
			select {
			case <-gone:
			case <-timer.C():
			}
		}) {
			timer.Stop()
		}
		return
	}
	timer.Stop()
	s.closeSoon(c)
}

// closeNoticeWait is how long checkHost waits for a connection's sessions
// to be told why it closes, and for its client to read that.
const closeNoticeWait = time.Second

// addHostSession makes t one of the connection's sessions tellHost
// writes to, until the function it returns is called.
func (c *conn) addHostSession(t *tapped) func() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.hostSessions == nil {
		c.hostSessions = map[*tapped]struct{}{}
	}
	c.hostSessions[t] = struct{}{}
	return func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		delete(c.hostSessions, t)
	}
}

// holdHostSessions returns the connection's sessions to tell why it
// closes, all but a subsystem's, as sftp's, and keeps the user's side of
// each open until it was told (tellHost).
func (c *conn) holdHostSessions() []*tapped {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []*tapped
	for t := range c.hostSessions {
		if !t.quiet.Load() {
			told := make(chan struct{})
			t.told.Store(&told)
			out = append(out, t)
		}
	}
	return out
}

// setHop notes the client of the connection's hop, for cutHost, and
// reports whether the connection was cut off before, so cutHost may not
// have seen it.
func (c *conn) setHop(client *ssh.Client) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.hop = client
	return c.cut.Load()
}

// cutHost closes the connection's hop, and with it every session and
// forward there. The user's side stays open, to tell them why.
func (c *conn) cutHost() {
	c.mu.Lock()
	hop := c.hop
	c.mu.Unlock()
	if hop != nil {
		_ = hop.Close()
	}
}

// tellHost writes msg on the stderr of the sessions holdHostSessions
// returned, and returns a channel closed once all of them were told, or
// nil when there are none.
func tellHost(sessions []*tapped, msg string) <-chan struct{} {
	if len(sessions) == 0 {
		return nil
	}
	var wg sync.WaitGroup
	for _, t := range sessions {
		wg.Go(func() {
			t.noticeWait(msg)
			close(*t.told.Load())
		})
	}
	told := make(chan struct{})
	go func() {
		wg.Wait()
		close(told)
	}()
	return told
}

// HostChanged checks the connections to the registered host with the id,
// or to every one for "", again, and closes those that may not go on
// (checkHost), for hosts.Service.OnAccess.
func (s *Server) HostChanged(hostID string) {
	type open struct {
		c      *conn
		userID string
	}
	var all []open
	s.mu.Lock()
	for id, cs := range s.byUser {
		for c := range cs {
			if h, ok := c.hostOf(); ok && (hostID == "" || h.target.Agent.ID == hostID) {
				all = append(all, open{c, id})
			}
		}
	}
	s.mu.Unlock()
	for _, o := range all {
		s.checkHost(context.Background(), o.c, o.userID)
	}
}

// hostSweepEvery is how often RunHostSweep checks the connections to
// registered hosts.
const hostSweepEvery = time.Minute

// RunHostSweep checks every connection to a registered host again each
// minute until ctx ends: a backstop for access that ends without a
// change being told, as an admin of the auth proxy's whose sign-in is too
// old to count.
func (s *Server) RunHostSweep(ctx context.Context) {
	t := s.clock.NewTicker(hostSweepEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C():
			s.HostChanged("")
		}
	}
}

// HostSettings reads the settings in effect of a host's profile
// (hosts.Service.Settings).
type HostSettings interface {
	Settings(ctx context.Context, id string) (config.HostProfileSettings, error)
}

// PolicyByKind is Options.Policy for servers, which servers decides, and
// registered hosts: the longest a session lasts and how long it may be
// idle come from the host's profile, and how many a user may have open and
// when they are warned, which profiles don't set, from the defaults block.
func PolicyByKind(servers func(context.Context, Target) (SessionPolicy, error), hs HostSettings,
	cfg func() *config.Config) func(context.Context, Target) (SessionPolicy, error) {
	return func(ctx context.Context, t Target) (SessionPolicy, error) {
		if !t.registered() {
			return servers(ctx, t)
		}
		p, err := hs.Settings(ctx, t.Agent.ID)
		if err != nil {
			return SessionPolicy{}, err
		}
		d := cfg().Defaults
		out := SessionPolicy{MaxPerUser: d.Sessions.MaxPerUser, MaxDuration: p.Sessions.MaxDuration.Std(),
			IdleDisconnect: p.Sessions.IdleDisconnect.Std()}
		for _, w := range d.Warnings {
			out.Warnings = append(out.Warnings, w.Std())
		}
		return out, nil
	}
}

// unreached notes that a login couldn't connect to the registered host t,
// unless it ended by itself, and returns err with since when the host has
// been unreachable, if it is.
func (s *Server) unreached(c *conn, t Target, err error, ended bool) error {
	hc, _ := c.hostOf()
	h := hc.host
	if h.ID == "" || ended {
		return err
	}
	r := &Refusal{}
	refused := errors.As(err, &r)
	if !refused || r.Code == CodeHostAddress {
		s.o.Hosts.HostUnreached(h)
	}
	if h.Health != hosts.HealthUnreachable || (refused && r.Code != CodeAgentOffline) {
		return err
	}
	since := h.HealthChangedAt.UTC().Format("2006-01-02 15:04 UTC")
	if refused {
		return &Refusal{Code: r.Code, Message: r.Message + ". It has been unreachable since " + since}
	}
	s.log.Warn("gateway: couldn't connect to a host", slog.String("host", h.ID), slog.String("error", err.Error()))
	return &Refusal{Code: CodeHopFailed, Message: fmt.Sprintf("the gateway couldn't connect to host %q, which has been unreachable since %s; "+
		"try again later, or ask an admin", t.Name, since)}
}

// errKeyRead ends a handshake that got as far as the host key.
var errKeyRead = errors.New("gateway: the host key was read")

// ReadHostKey returns the hosts.KeyReader that connects with dial. It ends
// the connection once sshd has proved to have the key, before a login.
func ReadHostKey(dial func(context.Context, hosts.Host) (net.Conn, error)) hosts.KeyReader {
	return func(ctx context.Context, h hosts.Host, algorithms []string) (ssh.PublicKey, error) {
		nc, err := dial(ctx, h)
		if err != nil {
			return nil, err
		}
		defer func() { _ = nc.Close() }()
		defer context.AfterFunc(ctx, func() { _ = nc.Close() })()
		var got ssh.PublicKey
		greeted := &greeting{Conn: nc}
		_, _, _, err = ssh.NewClientConn(greeted, net.JoinHostPort(h.Name, strconv.Itoa(h.Port)), &ssh.ClientConfig{
			HostKeyCallback:   func(_ string, _ net.Addr, key ssh.PublicKey) error { got = key; return errKeyRead },
			HostKeyAlgorithms: algorithms,
			ClientVersion:     defaultVersion,
		})
		if got != nil {
			return got, nil
		}
		if said, away := greeted.turnedAway(); away {
			why := "its sshd takes no connections from the gateway right now; check PerSourcePenalties and MaxStartups in its settings, and fail2ban"
			if said != "" {
				why += " (it said: " + said + ")"
			}
			return nil, errors.New(why)
		}
		return nil, err
	}
}
