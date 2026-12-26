package gateway

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/hosts"
)

// Grants (PRD §7.35.6): a login, or the user's own account's sudo, that
// only a grant gives lasts until the grant ends. The connection's sessions
// are warned before, and at the end the profile says whether they end with
// it (checkHost) or go on, while nothing new is opened on the connection.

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
			g.timers = append(g.timers, s.clock.AfterFunc(left-w, func() { s.warnGrant(c, a, ends, w) }))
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

// warnGrant tells the connection's sessions that its grant ends in left.
func (s *Server) warnGrant(c *conn, a hosts.Access, ends time.Time, left time.Duration) {
	c.mu.Lock()
	same, what := c.reg.grant.ends.Equal(ends), "your grant for "+shown(c.reg.target.Login)
	if c.reg.grant.login == "" {
		what = "your grant for sudo"
	}
	c.mu.Unlock()
	if !same {
		return
	}
	then := "and this connection closes then"
	if a.Settings.GrantExpiry == hosts.ExpiryContinue {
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

// grantLapsed notes what goes on after a grant of the connection ended:
// with the login's, nothing new may be
// opened, and with sudo's, the user has it no more.
func (s *Server) grantLapsed(c *conn, login bool) {
	c.mu.Lock()
	h := *c.reg
	was := h.grant.lapsed
	c.reg.grant.lapsed = login
	c.reg.sudo = false
	c.reg.grant.stop()
	open := c.closers != nil
	if login && !was && h.own && open && s.o.HostDone != nil {
		c.closers = append(c.closers, func() { s.o.HostDone(h.target.Agent.ID) })
	}
	c.mu.Unlock()
	if was || !login && !h.sudo {
		return
	}
	msg := fmt.Sprintf("your grant for %s on host %q ended: what is open goes on, but nothing new can be opened", shown(h.target.Login), h.target.Name)
	if !login {
		msg = fmt.Sprintf("your grant for sudo on host %q ended", h.target.Name)
	}
	if login && h.sudo {
		msg += ", and sudo is gone"
	}
	c.tellSessions(msg)
	s.log.Info("gateway: a connection goes on after its grant ended", slog.String("host", h.target.Agent.ID),
		slog.String("login", h.target.Login), slog.String("client_ip", c.ip))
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
