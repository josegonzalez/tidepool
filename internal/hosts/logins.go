package hosts

import (
	"context"
	"database/sql"
	"slices"
	"strings"
	"time"

	"github.com/josegonzalez/tidepool/internal/permissions"
)

// CallerLogins are the logins a caller has on a host now, and those they
// may ask for (§7.35.6).
type CallerLogins struct {
	Logins []CallerLogin
	// Any is set for an admin who may use any account of the host.
	Any bool
	// Requests are the logins they may ask for and don't have for good,
	// their own account as permissions.Self, and AnyRequest is set for
	// an admin, who may ask for any account of the host.
	Requests   []CallerLogin
	AnyRequest bool
	// BreakGlass is set when they may give themselves what they may ask
	// for (§7.35.7).
	BreakGlass bool
}

// CallerLogin is a login on a host. Own is the user's own account there,
// the only one with Sudo, and EndsAt is zero for one that no grant's end
// takes away.
type CallerLogin struct {
	Login  string
	Own    bool
	Sudo   bool
	EndsAt time.Time
}

// CallerLogins returns what the caller may log in as, and ask for, on
// each of the hosts, which they can see. It is empty for one that is
// deregistered. The gateway goes by the user, so the logins are an admin's
// whatever their API token may do; asking goes by the token.
func (s *Service) CallerLogins(ctx context.Context, by Caller, hs []Host) ([]CallerLogins, error) {
	out := make([]CallerLogins, len(hs))
	rd := newReads()
	if err := s.people(ctx, rd, by.UserID); err != nil {
		return nil, err
	}
	c := rd.users[by.UserID]
	if c.UserID == "" || len(hs) == 0 {
		return out, nil
	}
	// A list reads each thing for all of its hosts at once.
	host, args := "", []any{}
	if len(hs) == 1 {
		host, args = ` AND host_id = ?`, []any{hs[0].ID}
	}
	profiles := map[string]Profile{}
	var made map[string]map[string]string
	var grants map[string][]Grant
	now := s.clock.Now()
	err := s.st.ReadTx(ctx, func(tx *sql.Tx) (err error) {
		for _, h := range hs {
			if _, ok := profiles[h.ProfileID]; ok || h.State != StateActive {
				continue
			}
			if profiles[h.ProfileID], err = s.hostProfile(ctx, tx, h); err != nil {
				return err
			}
		}
		if made, err = allMadeLogins(ctx, tx, `made_at IS NOT NULL`+host, args...); err != nil {
			return err
		}
		grants, err = userGrants(ctx, tx, `g.user_id = ? AND g.expires_at > ?`+host, append([]any{c.UserID, now.UTC()}, args...)...)
		return err
	})
	if err != nil {
		return nil, err
	}
	for i, h := range hs {
		if h.State == StateActive {
			out[i] = callerLogins(c, by.Admin, hostRead{h, profiles[h.ProfileID], made[h.ID]}, covering(grants[h.ID], h), now)
		}
	}
	return out, nil
}

// callerLogins works them out for one host. asAdmin is whether the caller
// acts as an admin, if they are one.
func callerLogins(c Caller, asAdmin bool, h hostRead, grants []Grant, now time.Time) CallerLogins {
	a := accessOf(c, h.Host, h.profile, h.made, grants, now)
	var out CallerLogins
	if a.Denied == "" {
		out.Any = a.AnyLogin
		names := slices.Clone(a.Logins)
		if a.Own != "" && !slices.Contains(names, a.Own) {
			names = append(names, a.Own)
		}
		slices.Sort(names)
		for _, l := range names {
			ends, _ := a.Ends(l, a.IsOwn(l) && a.Sudo)
			out.Logins = append(out.Logins, CallerLogin{Login: l, Own: a.IsOwn(l), Sudo: a.IsOwn(l) && a.Sudo, EndsAt: ends})
		}
	}
	// What they have without a grant needs no asking.
	standing := accessOf(c, h.Host, h.profile, h.made, nil, now)
	c.Admin = c.Admin && asAdmin
	ask := func(login string, sudo bool) bool {
		return lapsed(c, h, Request{Login: login, Sudo: sudo}, SourceJIT) == ""
	}
	names, _, _ := c.Perms.RequestsOn(h.LabelMap(), h.profile.Settings.StandingAccess)
	for _, l := range names {
		if ask(l, false) && !standing.Allows(l) {
			out.Requests = append(out.Requests, CallerLogin{Login: l})
		}
	}
	if sudo := ask(permissions.Self, true); (sudo && !standing.Sudo) || (standing.Own == "" && ask(permissions.Self, false)) {
		out.Requests = append(out.Requests, CallerLogin{Login: permissions.Self, Own: true, Sudo: sudo})
	}
	out.AnyRequest = c.Admin && !standing.AnyLogin && len(h.profile.Problems) == 0 && h.State == StateActive &&
		(h.profile.Settings.LoginMode == LoginMapped || h.profile.Settings.LoginMode == LoginBoth)
	out.BreakGlass = (len(out.Requests) > 0 || out.AnyRequest) && c.glass(h.profile.Settings)
	slices.SortFunc(out.Requests, func(a, b CallerLogin) int { return strings.Compare(a.Login, b.Login) })
	return out
}
