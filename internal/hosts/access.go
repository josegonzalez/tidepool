package hosts

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"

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
	// Logins are the logins the user's permission sets grant on the
	// host, sorted: accounts it has, and Own.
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
}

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
		a = accessOf(c, h, p, made)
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
// p, and the accounts made there, by login.
func accessOf(c Caller, h Host, p Profile, made map[string]string) Access {
	a := Access{Host: h, Settings: p.Settings, made: made}
	mapped := p.Settings.LoginMode == LoginMapped || p.Settings.LoginMode == LoginBoth
	own := (p.Settings.LoginMode == LoginCreated || p.Settings.LoginMode == LoginBoth) && h.Mode == ModeAgent
	switch {
	case len(p.Problems) > 0:
		// Settings that don't validate decide nothing.
		a.Settings, a.Denied = config.HostProfileSettings{}, DeniedProfile
		return a
	case !p.Settings.StandingAccess:
		a.Denied = DeniedStanding
		return a
	case !mapped && !own:
		a.Denied = DeniedAgent
		return a
	}
	a.AnyLogin = c.Admin && mapped
	granted, self, sudo := c.Perms.LoginsOn(h.LabelMap())
	for _, l := range granted {
		if _, taken := made[l]; mapped && !taken {
			a.Logins = append(a.Logins, l)
		}
	}
	// A login another user's account has there, as after an account was
	// renamed, is theirs.
	by, taken := made[c.Login]
	if own && (self || c.Admin) && permissions.ValidLogin(c.Login) && c.UID > 0 && c.GID > 0 && (!taken || by == c.UserID) {
		a.Own, a.Sudo = c.Login, p.Settings.Sudo && (sudo || c.Admin)
		if self {
			a.Logins = append(a.Logins, a.Own)
		}
	}
	slices.Sort(a.Logins)
	a.Logins = slices.Compact(a.Logins)
	return a
}

// Reachable lists the live hosts on which the user's permission sets
// grant a login now, ordered by name, at most limit.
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
		if a := accessOf(c, h, p, made); len(a.Logins) > 0 {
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
