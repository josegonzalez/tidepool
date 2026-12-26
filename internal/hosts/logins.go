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
// each of the hosts, which they can see.
func (s *Service) CallerLogins(ctx context.Context, by Caller, hs []Host) ([]CallerLogins, error) {
	out := make([]CallerLogins, len(hs))
	c, err := s.whole(ctx, by)
	if err != nil || c.UserID == "" {
		return out, err
	}
	rd := newReads()
	return out, s.st.ReadTx(ctx, func(tx *sql.Tx) error {
		for i, h := range hs {
			r, err := s.readHost(ctx, tx, rd, h.ID)
			if err != nil {
				return err
			}
			grants, err := grantsFor(ctx, tx, c.UserID, r.Host)
			if err != nil {
				return err
			}
			out[i] = callerLogins(c, r, grants, s.clock.Now())
		}
		return nil
	})
}

func callerLogins(c Caller, h hostRead, grants []Grant, now time.Time) CallerLogins {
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
	ask := func(login string, sudo bool) bool {
		return lapsed(c, h, Request{Login: login, Sudo: sudo}) == ""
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
	slices.SortFunc(out.Requests, func(a, b CallerLogin) int { return strings.Compare(a.Login, b.Login) })
	return out
}
