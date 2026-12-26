package gateway

import (
	"context"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/hosts"
)

// Grants (PRD §7.35.6): a login, or the user's own account's sudo, that
// only a grant gives lasts until the grant ends. The connection's sessions
// are warned before, and at the end the profile says whether they end with
// it (checkHost) or go on, while nothing new is opened on the connection.
// One whose account had sudo never goes on without it: the agent can take
// the right away, but not a root shell that is open.

// grantWarnings are how long before a grant's end its sessions are told.
var grantWarnings = []time.Duration{5 * time.Minute, time.Minute}

// lapsedRefused is what a connection that goes on after its grant ended
// answers to anything new.
const lapsedRefused = "your grant for this host has ended, so nothing new can be opened on this connection"

// grantUse is how a connection to a registered host depends on grants.
type grantUse struct {
	// login and sudo are the grants that give its login, and sudo with
	// it, "" when standing access does.
	login, sudo string
	// ends is when the first of them does, zero for none, and timers
	// those armed for it.
	ends   time.Time
	timers []clock.Timer
	// lapsed is set while the connection goes on though its grant ended.
	lapsed bool
	// watched is set once closing the connection stops the timers.
	watched bool
	// audited are the grants the audit log has for the connection, nil
	// before its gateway.connect.
	audited *grantIDs
}

func (g *grantUse) stop() {
	for _, t := range g.timers {
		t.Stop()
	}
	g.timers, g.ends = nil, time.Time{}
}

// watchGrant notes the grants the connection's login depends on, as a
// says, and arms the warnings and the check at their end. One whose
// access was read again keeps its timers while the end stays the same.
func (s *Server) watchGrant(c *conn, userID string, a hosts.Access) {
	c.mu.Lock()
	defer c.mu.Unlock()
	login, g := c.reg.target.Login, &c.reg.grant
	if c.closers == nil {
		return
	}
	g.lapsed = false
	g.login, g.sudo = a.Grants(login)
	if !c.reg.sudo {
		g.sudo = ""
	}
	ends, ok := a.Ends(login, c.reg.sudo)
	if ok && ends.Equal(g.ends) && g.timers != nil {
		return
	}
	g.stop()
	if !ok {
		return
	}
	if !g.watched {
		g.watched = true
		c.closers = append(c.closers, func() {
			c.mu.Lock()
			defer c.mu.Unlock()
			c.reg.grant.stop()
		})
	}
	g.ends = ends
	left := ends.Sub(s.clock.Now())
	for _, w := range grantWarnings {
		if left > w {
			g.timers = append(g.timers, s.clock.AfterFunc(left-w, func() { s.warnGrant(c, userID, ends, w) }))
		}
	}
	g.timers = append(g.timers, s.clock.AfterFunc(max(left, 0), func() {
		c.mu.Lock()
		if c.reg.grant.ends.Equal(ends) {
			// Armed again if the grant turns out to last.
			c.reg.grant.timers = nil
		}
		c.mu.Unlock()
		s.checkHost(context.Background(), c, userID)
	}))
}

// warnGrant tells the connection's sessions that a grant of theirs ends in
// left, and what then, as the host's profile says now.
func (s *Server) warnGrant(c *conn, userID string, ends time.Time, left time.Duration) {
	c.mu.Lock()
	same, t, sudo := c.reg.grant.ends.Equal(ends), c.reg.target, c.reg.sudo
	c.mu.Unlock()
	if !same {
		return
	}
	a, err := s.o.Hosts.Access(context.Background(), userID, t.Agent.ID)
	if err != nil {
		// The check at the end reads it again.
		return
	}
	if now, ok := a.Ends(t.Login, sudo); !ok || !now.Equal(ends) {
		// The grant may have ended already, when the warning comes late.
		s.checkHost(context.Background(), c, userID)
		return
	}
	what := "your grant for " + shown(t.Login)
	login, ok := a.Ends(t.Login, false)
	ofLogin := ok && login.Equal(ends)
	if !ofLogin {
		what = "your grant for sudo"
	}
	then := "and this connection closes then"
	if ofLogin && !sudo && a.Settings.GrantExpiry == hosts.ExpiryContinue {
		then = "and nothing new can be opened on this connection then"
	}
	c.tellSessions(fmt.Sprintf("%s on host %q ends in %s, %s", what, a.Host.Name, config.FormatDuration(left), then))
}

// tellSessions writes msg on the stderr of the connection's sessions on
// its registered host, waiting for none.
func (c *conn) tellSessions(msg string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for t := range c.hostSessions {
		if !t.quiet.Load() {
			t.notice(msg)
		}
	}
}

// grantLapsed notes that the connection goes on after its grant ended:
// nothing new may be opened on it, and it closes with the last session or
// forward.
func (s *Server) grantLapsed(c *conn) {
	c.mu.Lock()
	h := *c.reg
	was := h.grant.lapsed
	c.reg.grant.lapsed = true
	c.reg.grant.stop()
	idle := c.uses == 0
	if !was && h.own && c.closers != nil && s.o.HostDone != nil {
		c.closers = append(c.closers, func() { s.o.HostDone(h.target.Agent.ID) })
	}
	c.mu.Unlock()
	if idle {
		s.closeLapsed(c)
		return
	}
	if was {
		return
	}
	c.tellSessions(fmt.Sprintf("your grant for %s on host %q ended: what is open goes on, but nothing new can be opened", shown(h.target.Login), h.target.Name))
	s.log.Info("gateway: a connection goes on after its grant ended", slog.String("host", h.target.Agent.ID),
		slog.String("login", h.target.Login), slog.String("client_ip", c.ip))
}

func (s *Server) closeLapsed(c *conn) {
	s.log.Info("gateway: closing a connection: its grant ended and nothing is open on it", slog.String("client_ip", c.ip))
	s.closeSoon(c)
}

// use counts a session, a forward or a ProxyJump open on the connection
// until the function it returns is first called. One that goes on after its
// grant ended closes with the last: open and unused, it would keep the
// user's own account on the host for good.
func (c *conn) use() (done func()) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.uses++
	return sync.OnceFunc(func() {
		c.mu.Lock()
		c.uses--
		over := c.uses == 0 && c.reg != nil && c.reg.grant.lapsed
		c.mu.Unlock()
		if over {
			c.srv.closeLapsed(c)
		}
	})
}

// sudoAnswered notes on all of the user's open connections to their own
// account on the host what came of asking its agent for sudo: sudo is the
// account's, so a shell opened before can use it too, and ends when it is
// taken away. After an error the agent may have given it. Where the host
// has none to give, only connections whose account had it before still
// count as having it, as a root shell can be open there.
func (s *Server) sudoAnswered(userID, hostID string, sudo bool, err error) {
	for _, c := range s.userConns(userID, "") {
		c.mu.Lock()
		h := c.reg
		if h == nil || !h.seen || !h.own || h.target.Agent.ID != hostID {
			c.mu.Unlock()
			continue
		}
		had := h.sudo
		switch {
		case sudo || err != nil:
			h.sudo, h.noSudo, h.hadSudo = true, false, h.hadSudo || err == nil
		case !h.hadSudo:
			h.sudo, h.noSudo = false, true
		}
		changed := h.sudo != had
		c.mu.Unlock()
		if changed {
			// The access may have changed again since.
			s.checkHost(context.Background(), c, userID)
		}
	}
}

// auditGrants audits that the open connection came to depend on other
// grants than those audited last, with gateway.connect at first.
func (s *Server) auditGrants(ctx context.Context, c *conn) {
	c.mu.Lock()
	g, t, u := &c.reg.grant, c.reg.target, c.fwdUser
	ids := g.ids()
	news := g.audited != nil && *g.audited != ids
	if news {
		g.audited = &ids
	}
	c.mu.Unlock()
	if news && ids != (grantIDs{}) {
		s.audit(ctx, c, &u, auditGrant, t, "", ids.details(map[string]any{"login": t.Login}))
	}
}

// grantIDs are the grants that give a login, and sudo with it.
type grantIDs struct{ login, sudo string }

func (g grantUse) ids() grantIDs { return grantIDs{g.login, g.sudo} }

// details adds the grants to an audit entry's details: sudo's is named
// when it isn't the login's.
func (g grantIDs) details(d map[string]any) map[string]any {
	if g.login != "" {
		d["grant_id"] = g.login
	}
	if g.sudo != "" && g.sudo != g.login {
		d["sudo_grant_id"] = g.sudo
	}
	return d
}

// connectGrants are the connection's grants for gateway.connect, after
// which auditGrants audits those that change.
func (c *conn) connectGrants() grantIDs {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.reg == nil {
		return grantIDs{}
	}
	ids := c.reg.grant.ids()
	c.reg.grant.audited = &ids
	return ids
}

// refusesNew is why nothing new may be opened on the connection, "" when
// it may.
func (c *conn) refusesNew() string {
	if c.cut.Load() {
		return cutRefused
	}
	if h, ok := c.hostOf(); ok && h.grant.lapsed {
		return lapsedRefused
	}
	return ""
}

// forwarding is use for a forward or a ProxyJump, whose content nothing
// records.
func (c *conn) forwarding() (done func()) {
	used := c.use()
	c.mu.Lock()
	defer c.mu.Unlock()
	c.forwards++
	return func() {
		c.mu.Lock()
		c.forwards--
		c.mu.Unlock()
		used()
	}
}

// onGlass reports whether the connection is one to a registered host whose
// login depends on break-glass.
func (c *conn) onGlass() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.reg != nil && c.reg.glass
}

// reachGlass notes that the connection's login depends on break-glass now,
// and reports whether it may go on: one with forwards open from before
// can't, since what goes through them isn't recorded.
func (c *conn) reachGlass() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.reg.glass && c.reg.seen && c.forwards > 0 {
		return false
	}
	c.reg.glass = true
	return true
}

// GrantsInUse returns the grants of the user's own account that their
// open connections to the host were let in with, for HostGuests.Open.
func (s *Server) GrantsInUse(userID, hostID string) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for c := range s.byUser[userID] {
		c.mu.Lock()
		if h := c.reg; h != nil && h.own && h.grant.login != "" && h.target.Agent.ID == hostID && c.closers != nil && !c.cut.Load() {
			out = append(out, h.grant.login)
		}
		c.mu.Unlock()
	}
	return out
}
