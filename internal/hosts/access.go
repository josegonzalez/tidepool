package hosts

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/permissions"
)

// The values of a host profile's login_mode (§7.35.2).
const (
	LoginMapped  = "mapped"
	LoginCreated = "created"
	LoginBoth    = "both"
)

// Denied is why nobody logs in to a host with standing access.
type Denied string

// The reasons.
const (
	// DeniedProfile is a host whose profile has problems, and so allows
	// nothing until they are fixed (§7.35.2).
	DeniedProfile Denied = "profile_problems"
	// DeniedStanding is a profile that turns standing access off, so each
	// session needs a just-in-time grant (§7.35.5).
	DeniedStanding Denied = "no_standing_access"
	// DeniedAgent is a profile that allows only the users' own accounts
	// on a host without an agent to make them.
	DeniedAgent Denied = "needs_agent"
)

// Access is what a user may do on a host now: every way in asks for it
// here, so the rules are in one place (§7.35.3, §7.35.5).
type Access struct {
	Host Host
	// Settings are the host's profile's in effect.
	Settings config.HostProfileSettings
	// Logins are the logins the user's permission sets and grants give on
	// the host, sorted: accounts it has, and Own.
	Logins []string
	// Own is the user's own account there, "" when they may not use it,
	// and Sudo whether it gets sudo. An admin has it without a set that
	// grants it, and then it isn't among Logins.
	Own  string
	Sudo bool
	// AnyLogin is set for an admin, who may use any account the host has
	// that they name.
	AnyLogin bool
	// made are the logins of the accounts agents made there for users.
	// They are those users' own: to anyone else no set and no role gives
	// them.
	made map[string]string
	// Denied is why there are no logins, whatever the user's sets grant.
	Denied Denied
	// granted are the grants that give the logins standing access doesn't,
	// by login, the last to end of each, and grantedSudo the one that
	// gives Sudo then.
	granted     map[string]lease
	grantedSudo lease
	// full are the logins that a break-glass grant gives and standing
	// access doesn't, or sudo with them (Recording).
	full map[string]bool
	// lapsed are the logins of the grants that ended on a profile that
	// lets open sessions go on, by the grant's id.
	lapsed map[string]string
}

// lease is a grant's id and when it ends on the host.
type lease struct {
	id    string
	until time.Time
}

func (l lease) last(g Grant, end time.Time) lease {
	if l.until.After(end) {
		return l
	}
	return lease{g.ID, end}
}

// Ends returns when the user loses the login because a grant ends, or
// sudo with it when they use it, and false when neither depends on one.
func (a Access) Ends(login string, sudo bool) (time.Time, bool) {
	l, ok := a.granted[login]
	if s := a.grantedSudo.until; sudo && a.IsOwn(login) && !s.IsZero() && (!ok || s.Before(l.until)) {
		return s, true
	}
	return l.until, ok
}

// Grants returns the ids of the grants that give the user the login, and
// sudo with it: "" for each that doesn't depend on one.
func (a Access) Grants(login string) (forLogin, forSudo string) {
	if a.IsOwn(login) {
		forSudo = a.grantedSudo.id
	}
	return a.granted[login].id, forSudo
}

// recordAll is the recording policy that records the most.
const recordAll = "output_input"

// Recording is the recording policy of the user's sessions as login: the
// profile's, and everything for a login that depends on a break-glass
// grant, or has sudo by one (§7.35.7), also where another grant gives it
// too.
func (a Access) Recording(login string) string {
	if a.Glass(login) {
		return recordAll
	}
	return a.Settings.Recording
}

// Glass reports whether login, or sudo with it, depends on a break-glass
// grant.
func (a Access) Glass(login string) bool { return a.full[login] }

// Continues reports whether the sessions the user opened as login with
// the grant go on, though it ended: nothing new may be opened then, and
// those that had sudo end, or a root shell left open would have no end.
// Anything else that takes the login away, such as the
// grant's revocation or a changed profile, ends them.
func (a Access) Continues(grant, login string) bool {
	l, ok := a.lapsed[grant]
	return ok && l == login
}

// Lasts reports whether sessions opened with the grant go on, as any
// login.
func (a Access) Lasts(grant string) bool { return a.Continues(grant, a.lapsed[grant]) }

// Allows reports whether the user may log in to the host as login.
func (a Access) Allows(login string) bool {
	if a.Denied != "" {
		return false
	}
	if a.IsOwn(login) || slices.Contains(a.Logins, login) {
		return true
	}
	_, made := a.made[login]
	return a.AnyLogin && permissions.ValidLogin(login) && !made
}

// IsOwn reports whether login is the user's own account, which the host's
// agent makes before they log in to it.
func (a Access) IsOwn(login string) bool { return a.Own != "" && login == a.Own }

// Access returns what the user may do on the live host with the id, read
// from the user, their permission sets, the host, its labels and its
// profile as they are now. It answers ErrNotFound for a host the user
// can't see, and for a user who is gone or disabled.
func (s *Service) Access(ctx context.Context, userID, id string) (Access, error) {
	return s.access(ctx, userID, func(q querier) (Host, error) { return getHost(ctx, q, id) })
}

// FindAccess is Access for the live host with the id or, when there is
// none, the name ref, in any case.
func (s *Service) FindAccess(ctx context.Context, userID, ref string) (Access, error) {
	return s.access(ctx, userID, func(q querier) (Host, error) {
		var id string
		err := q.QueryRowContext(ctx, `SELECT id FROM hosts WHERE deregistered_at IS NULL AND (id = ?1 OR lower(name) = lower(?1))
			ORDER BY id = ?1 DESC LIMIT 1`, ref).Scan(&id)
		if errors.Is(err, sql.ErrNoRows) {
			return Host{}, ErrNotFound
		}
		if err != nil {
			return Host{}, err
		}
		return getHost(ctx, q, id)
	})
}

func (s *Service) access(ctx context.Context, userID string, find func(q querier) (Host, error)) (Access, error) {
	c, ok, err := s.creator(ctx, userID)
	if err != nil {
		return Access{}, fmt.Errorf("hosts: reading the access of user %s: %w", userID, err)
	}
	if !ok {
		return Access{}, ErrNotFound
	}
	var a Access
	err = s.st.ReadTx(ctx, func(tx *sql.Tx) error {
		h, err := find(tx)
		if err != nil {
			return err
		}
		if h.State != StateActive || !c.sees(h) {
			return ErrNotFound
		}
		p, err := s.hostProfile(ctx, tx, h)
		if err != nil {
			return err
		}
		made, err := madeLogins(ctx, tx, h.ID)
		if err != nil {
			return err
		}
		grants, err := grantsFor(ctx, tx, c.UserID, h)
		if err != nil {
			return err
		}
		a = accessOf(c, h, p, made, grants, s.clock.Now())
		return nil
	})
	return a, err
}

// hostProfile is the live host's profile, which it always has: one that
// isn't there is a failure, never ErrNotFound, which says that the host
// isn't.
func (s *Service) hostProfile(ctx context.Context, q querier, h Host) (Profile, error) {
	p, err := getProfile(ctx, s.cfg(), q, h.ProfileID)
	if errors.Is(err, ErrNotFound) {
		return Profile{}, fmt.Errorf("hosts: host %s has no profile %s", h.ID, h.ProfileID)
	}
	if err != nil {
		return Profile{}, fmt.Errorf("hosts: reading the profile of host %s: %w", h.ID, err)
	}
	return p, nil
}

// accessOf works out what the caller may do on the host with the profile
// p at now, with the accounts made there, by login, and the caller's
// grants for the host. A grant only ever adds a login or sudo, and only
// what the profile allows.
func accessOf(c Caller, h Host, p Profile, made map[string]string, grants []Grant, now time.Time) Access {
	a := Access{Host: h, Settings: p.Settings, made: made, granted: map[string]lease{}, lapsed: map[string]string{}, full: map[string]bool{}}
	if len(p.Problems) > 0 {
		// Settings that don't validate decide nothing.
		a.Settings, a.Denied = config.HostProfileSettings{}, DeniedProfile
		return a
	}
	mapped := p.Settings.LoginMode == LoginMapped || p.Settings.LoginMode == LoginBoth
	own := (p.Settings.LoginMode == LoginCreated || p.Settings.LoginMode == LoginBoth) && h.Mode == ModeAgent
	if !mapped && !own && (p.Settings.StandingAccess || slices.ContainsFunc(grants, func(g Grant) bool { return g.active(p.Settings, now) })) {
		a.Denied = DeniedAgent
		return a
	}
	// A login another user's account has there, as after an account was
	// renamed, is theirs.
	by, taken := made[c.Login]
	own = own && permissions.ValidLogin(c.Login) && c.UID > 0 && c.GID > 0 && (!taken || by == c.UserID)
	if p.Settings.StandingAccess {
		a.AnyLogin = c.Admin && mapped
		granted, self, sudo := c.Perms.LoginsOn(h.LabelMap())
		for _, l := range granted {
			if _, taken := made[l]; mapped && !taken {
				a.Logins = append(a.Logins, l)
			}
		}
		if own && (self || c.Admin) {
			a.Own, a.Sudo = c.Login, p.Settings.Sudo && (sudo || c.Admin)
			if self {
				a.Logins = append(a.Logins, a.Own)
			}
		}
	}
	a.addGrants(c, grants, mapped, own, now)
	slices.Sort(a.Logins)
	a.Logins = slices.Compact(a.Logins)
	if len(a.Logins) == 0 && !p.Settings.StandingAccess {
		// The grants name only logins the profile no longer allows.
		a.Denied = DeniedStanding
	}
	return a
}

// addGrants adds the logins of the active grants, where the profile
// allows mapped logins and the user's own account, and notes the grants
// they depend on, and the logins of those that lapsed.
func (a *Access) addGrants(c Caller, grants []Grant, mapped, own bool, now time.Time) {
	standing, sudo := *a, a.Sudo
	for _, g := range grants {
		login, self := g.Login, g.Login == permissions.Self
		if self {
			login = c.Login
		}
		if _, taken := a.made[login]; self && !own || !self && (!mapped || taken || !permissions.ValidLogin(login)) {
			continue
		}
		may, maySudo := c.mayHave(g.Source, a.Host, a.Settings, g.Login)
		if !may {
			// The user may no longer have what they were given.
			continue
		}
		if !g.active(a.Settings, now) {
			if g.lapsed(a.Settings, now) {
				a.lapsed[g.ID] = login
			}
			continue
		}
		has, end := standing.Allows(login), g.end(a.Settings)
		if self {
			has, a.Own = standing.IsOwn(login), login
			if g.Sudo && maySudo && a.Settings.Sudo && !sudo {
				a.Sudo, a.grantedSudo = true, a.grantedSudo.last(g, end)
				a.full[login] = a.full[login] || g.Source == SourceBreakglass
			}
		}
		if !has {
			a.granted[login] = a.granted[login].last(g, end)
			a.full[login] = a.full[login] || g.Source == SourceBreakglass
		}
		a.Logins = append(a.Logins, login)
	}
}

// mayRequest reports whether the caller may ask for the login on a host
// whose profile has the settings, and for sudo with it (§7.35.6): an
// admin for any, and others for what a request_access entry names, or
// without standing access a host_logins entry.
func (c Caller) mayRequest(h Host, s config.HostProfileSettings, login string) (may, sudo bool) {
	if c.Admin {
		return true, login == permissions.Self
	}
	logins, self, sudo := c.Perms.RequestsOn(h.LabelMap(), s.StandingAccess)
	if login == permissions.Self {
		return self, sudo
	}
	return slices.Contains(logins, login), false
}

// Reachable lists the live hosts on which the user's permission sets or
// grants give a login now, ordered by name, at most limit.
func (s *Service) Reachable(ctx context.Context, userID string, limit int) ([]Access, error) {
	c, ok, err := s.creator(ctx, userID)
	if err != nil || !ok {
		return nil, err
	}
	hs, err := s.Hosts(ctx, c)
	if err != nil {
		return nil, err
	}
	profiles := map[string]Profile{}
	var out []Access
	for _, h := range hs {
		p, ok := profiles[h.ProfileID]
		if !ok {
			if p, err = s.hostProfile(ctx, s.st.ReadDB(), h); err != nil {
				return nil, err
			}
			profiles[h.ProfileID] = p
		}
		made, err := madeLogins(ctx, s.st.ReadDB(), h.ID)
		if err != nil {
			return nil, err
		}
		grants, err := grantsFor(ctx, s.st.ReadDB(), c.UserID, h)
		if err != nil {
			return nil, err
		}
		if a := accessOf(c, h, p, made, grants, s.clock.Now()); len(a.Logins) > 0 {
			if out = append(out, a); len(out) == limit {
				break
			}
		}
	}
	return out, nil
}

// Settings returns the settings in effect of the live host's profile, for
// the limits and the recording of its sessions. A profile with problems
// answers an error, as it allows nothing (§7.35.2).
func (s *Service) Settings(ctx context.Context, id string) (config.HostProfileSettings, error) {
	var out config.HostProfileSettings
	err := s.st.ReadTx(ctx, func(tx *sql.Tx) error {
		h, err := getHost(ctx, tx, id)
		if err != nil {
			return err
		}
		if h.State != StateActive {
			return ErrDeregistered
		}
		p, err := s.hostProfile(ctx, tx, h)
		if err != nil {
			return err
		}
		if len(p.Problems) > 0 {
			return fmt.Errorf("hosts: the profile %s of host %s has problems: %s", p.Name, h.Name, strings.Join(p.Problems, "; "))
		}
		out = p.Settings
		return nil
	})
	return out, err
}

// SessionSettings are the Settings of the host for a session of the user
// as login, with the recording their access asks for (Access.Recording),
// and glass says whether that is by break-glass. It fails when they may not
// log in as it any more.
func (s *Service) SessionSettings(ctx context.Context, userID, id, login string) (out config.HostProfileSettings, glass bool, err error) {
	a, err := s.Access(ctx, userID, id)
	if err != nil {
		return config.HostProfileSettings{}, false, err
	}
	if !a.Allows(login) {
		return config.HostProfileSettings{}, false, fmt.Errorf("hosts: user %s may not log in to host %s as %q now", userID, a.Host.Name, login)
	}
	out = a.Settings
	out.Recording = a.Recording(login)
	return out, a.Glass(login), nil
}

// OnAccess registers fn to be called after what users may do on a host
// may have changed: its labels, profile or address, or that it was
// deregistered, with its id, or "" when any host's may have, as when a
// profile version is published or the configuration is loaded again. Call
// it before serving.
func (s *Service) OnAccess(fn func(hostID string)) { s.onAccess = append(s.onAccess, fn) }

func (s *Service) accessChanged(hostID string) {
	for _, fn := range s.onAccess {
		fn(hostID)
	}
}

// ConfigReloaded tells the OnAccess functions that the settings profiles
// inherit may have changed.
func (s *Service) ConfigReloaded() { s.accessChanged("") }
