package hosts

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/permissions"
)

// Sources of a grant.
const (
	SourceJIT        = "jit"
	SourceBreakglass = "breakglass"
)

// ExpiryContinue is the grant_expiry of a profile that lets the sessions
// that are open when a grant ends go on.
const ExpiryContinue = "continue"

// ErrGrantOver means the grant has ended, or was ended, on every host.
var ErrGrantOver = errors.New("hosts: the grant is over")

// Grant is a login on hosts for a limited time (§7.35.6), besides what
// the user's permission sets give (§7.35.5).
type Grant struct {
	ID     string
	UserID string
	// Login is an account the hosts have, or permissions.Self for the
	// user's own, the only one Sudo is for.
	Login string
	Sudo  bool
	// Selector are the labels of a grant for the hosts that matched them,
	// nil for one of a single host: a host that no longer matches isn't
	// covered.
	Selector permissions.Labels
	// Source is SourceJIT, for the request with RequestID, or
	// SourceBreakglass.
	Source    string
	RequestID string
	StartsAt  time.Time
	ExpiresAt time.Time
	// RevokedAt is when it was ended early, zero when it wasn't.
	RevokedAt time.Time
	// endedAt is when it was seen to have ended on the host it was read
	// for, zero before.
	endedAt time.Time
}

// end is when the grant ends on a host whose profile has the settings: a
// maximum duration that was shortened applies to the grants there are.
func (g Grant) end(s config.HostProfileSettings) time.Time {
	end := g.ExpiresAt
	if most := g.StartsAt.Add(s.JITMaxDuration.Std()); most.Before(end) {
		end = most
	}
	return end
}

// active reports whether the grant counts at now. One that was seen to have
// ended doesn't, also when the clock was set back since.
func (g Grant) active(s config.HostProfileSettings, now time.Time) bool {
	return g.RevokedAt.IsZero() && g.endedAt.IsZero() && !now.Before(g.StartsAt) && now.Before(g.end(s))
}

// lapsed reports whether the grant ended by itself on a host whose
// profile lets the open sessions go on.
func (g Grant) lapsed(s config.HostProfileSettings, now time.Time) bool {
	return g.RevokedAt.IsZero() && s.GrantExpiry == ExpiryContinue && (!g.endedAt.IsZero() || !now.Before(g.end(s)))
}

// grantsFor reads the user's grants that cover the host, those that ended
// by themselves included, for the sessions that go on.
func grantsFor(ctx context.Context, q querier, userID string, h Host) ([]Grant, error) {
	all, err := userGrants(ctx, q, `g.user_id = ? AND c.host_id = ?`, userID, h.ID)
	return covering(all[h.ID], h), err
}

// userGrants reads the grants that weren't revoked for which where holds,
// by the id of the host, which covering says whether they cover.
func userGrants(ctx context.Context, q querier, where string, args ...any) (map[string][]Grant, error) {
	rows, err := q.QueryContext(ctx, `SELECT `+grantColumns+`, c.ended_at, c.host_id FROM access_grants g JOIN access_grant_hosts c ON c.grant_id = g.id
		WHERE g.revoked_at IS NULL AND `+where+` ORDER BY g.id`, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := map[string][]Grant{}
	for rows.Next() {
		var ended sql.NullTime
		var host string
		g, err := scanGrant(rows, &ended, &host)
		if err != nil {
			return nil, err
		}
		g.endedAt = ended.Time
		out[host] = append(out[host], g)
	}
	return out, rows.Err()
}

// covering are those of the host's grants that cover it as it is now.
func covering(all []Grant, h Host) []Grant {
	return slices.DeleteFunc(all, func(g Grant) bool { return g.Selector != nil && !g.Selector.Matches(h.LabelMap()) })
}

const grantColumns = `g.id, g.user_id, g.login, g.sudo, g.label_selector, g.source, g.request_id, g.starts_at, g.expires_at, g.revoked_at`

func scanGrant(r interface{ Scan(...any) error }, more ...any) (Grant, error) {
	var g Grant
	var selector, request sql.NullString
	var revoked sql.NullTime
	if err := r.Scan(append([]any{&g.ID, &g.UserID, &g.Login, &g.Sudo, &selector, &g.Source, &request, &g.StartsAt, &g.ExpiresAt, &revoked}, more...)...); err != nil {
		return Grant{}, err
	}
	g.RequestID, g.RevokedAt = request.String, revoked.Time
	if selector.Valid {
		// A selector that can't be read must not widen the grant to
		// every host.
		if err := json.Unmarshal([]byte(selector.String), &g.Selector); err != nil || len(g.Selector) == 0 {
			return Grant{}, fmt.Errorf("hosts: the labels of grant %s can't be read: %q", g.ID, selector.String)
		}
	}
	return g, nil
}

// grantView describes a grant to the audit log.
func grantView(g Grant, hostIDs []string) map[string]any {
	v := map[string]any{"grant_id": g.ID, "user_id": g.UserID, "login": g.Login, "sudo": g.Sudo, "source": g.Source,
		"hosts": hostIDs, "starts_at": g.StartsAt.UTC().Format(time.RFC3339), "expires_at": g.ExpiresAt.UTC().Format(time.RFC3339)}
	if g.RequestID != "" {
		v["request_id"] = g.RequestID
	}
	if g.Selector != nil {
		v["labels"] = g.Selector
	}
	return v
}

func grantTarget(g Grant) audit.Target { return audit.Target{Type: "access_grant", ID: g.ID} }

// addGrantTx stores a grant from now for the hosts, whose access the
// caller has checked, and audits it. Once tx is committed, the caller
// tells the change of each host (accessChanged).
func (s *Service) addGrantTx(ctx context.Context, tx *sql.Tx, g Grant, hostIDs []string) (Grant, error) {
	switch {
	case g.Login != permissions.Self && (!permissions.ValidLogin(g.Login) || g.Sudo):
		return Grant{}, fmt.Errorf("hosts: a grant can't give the login %q, sudo %t", g.Login, g.Sudo)
	case len(hostIDs) == 0 || !g.ExpiresAt.After(s.clock.Now()):
		return Grant{}, errors.New("hosts: a grant needs hosts and an end that is ahead")
	case g.Selector != nil && len(g.Selector) == 0:
		return Grant{}, errors.New("hosts: a grant for labels needs one")
	}
	g.ID, g.StartsAt, g.ExpiresAt = newID(), s.clock.Now().UTC(), g.ExpiresAt.UTC()
	var selector any
	if g.Selector != nil {
		b, err := json.Marshal(g.Selector)
		if err != nil {
			return Grant{}, err
		}
		selector = string(b)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO access_grants (id, user_id, login, sudo, label_selector, source, request_id, starts_at, expires_at)
		VALUES (?, ?, ?, ?, ?, ?, NULLIF(?, ''), ?, ?)`, g.ID, g.UserID, g.Login, g.Sudo, selector, g.Source, g.RequestID, g.StartsAt, g.ExpiresAt); err != nil {
		return Grant{}, err
	}
	for _, id := range hostIDs {
		if _, err := tx.ExecContext(ctx, `INSERT INTO access_grant_hosts (grant_id, host_id) VALUES (?, ?)`, g.ID, id); err != nil {
			return Grant{}, err
		}
	}
	return g, s.rec.RecordTx(ctx, tx, audit.Entry{Action: "access.grant", Target: grantTarget(g), After: grantView(g, hostIDs)})
}

// grantHosts are the hosts the grant was given for, with how many of them
// it has ended on.
func grantHosts(ctx context.Context, q querier, id string) (ids []string, ended int, err error) {
	rows, err := q.QueryContext(ctx, `SELECT host_id, ended_at IS NOT NULL FROM access_grant_hosts WHERE grant_id = ? ORDER BY host_id`, id)
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var h string
		var over bool
		if err := rows.Scan(&h, &over); err != nil {
			return nil, 0, err
		}
		if ids = append(ids, h); over {
			ended++
		}
	}
	return ids, ended, rows.Err()
}

// RevokeGrant ends the grant early: its connections close at once, also
// those that go on after it lapsed. Its user may, an admin, and whoever
// may approve requests for all of its hosts. It answers ErrNotFound to
// anyone else.
func (s *Service) RevokeGrant(ctx context.Context, c Caller, id string) (Grant, error) {
	var g Grant
	var ids []string
	err := s.st.Tx(ctx, func(tx *sql.Tx) error {
		var err error
		if g, err = scanGrant(tx.QueryRowContext(ctx, `SELECT `+grantColumns+` FROM access_grants g WHERE g.id = ?`, id)); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		ended := 0
		if ids, ended, err = grantHosts(ctx, tx, id); err != nil {
			return err
		}
		if g.UserID != c.UserID && !c.Admin {
			ok, err := s.approvesAll(ctx, tx, c, ids)
			if err != nil {
				return err
			}
			if !ok {
				return ErrNotFound
			}
		}
		if !g.RevokedAt.IsZero() {
			return ErrGrantOver
		}
		// One that lapsed can still have sessions where the profile lets
		// them go on, so only the profiles say whether it is over.
		if ended == len(ids) {
			on, err := s.anyContinues(ctx, tx, ids)
			if err != nil {
				return err
			}
			if !on {
				return ErrGrantOver
			}
		}
		g.RevokedAt = s.clock.Now().UTC()
		if _, err := tx.ExecContext(ctx, `UPDATE access_grants SET revoked_at = ?, revoked_by = ? WHERE id = ?`, g.RevokedAt, c.UserID, g.ID); err != nil {
			return err
		}
		return s.rec.RecordTx(ctx, tx, audit.Entry{Action: "access.revoke", Target: grantTarget(g), Before: grantView(g, ids)})
	})
	if err != nil {
		return Grant{}, err
	}
	for _, h := range ids {
		s.accessChanged(h)
	}
	return g, nil
}

// EndedBy reports whether the caller ended the grant with the id early.
func (s *Service) EndedBy(ctx context.Context, c Caller, id string) (bool, error) {
	var ended bool
	err := s.st.ReadDB().QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM access_grants WHERE id = ? AND revoked_by = ?)`, id, c.UserID).Scan(&ended)
	return ended, err
}

// GrantView is a grant that runs, as its reader sees it.
type GrantView struct {
	Grant
	Username string
	// Hosts are those it counts on now, by name.
	Hosts []GrantHost
}

// GrantHost is a host a grant counts on, and when it ends there, which
// the profile's maximum duration can bring forward.
type GrantHost struct {
	ID, Name string
	EndsAt   time.Time
}

// Grants lists the grants that count on some host now, the newest first:
// the caller's own, those of everyone for an admin, and those that whoever
// may approve for all of their hosts may end.
func (s *Service) Grants(ctx context.Context, c Caller) ([]GrantView, error) {
	now := s.clock.Now()
	out := []GrantView{}
	var all []GrantView
	rows, err := s.st.ReadDB().QueryContext(ctx, `SELECT `+grantColumns+`, COALESCE(u.username, '') FROM access_grants g LEFT JOIN users u ON u.id = g.user_id
		WHERE g.revoked_at IS NULL AND g.expires_at > ? ORDER BY g.starts_at DESC, g.id`, now.UTC())
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var v GrantView
		if v.Grant, err = scanGrant(rows, &v.Username); err != nil {
			return nil, err
		}
		all = append(all, v)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return nil, err
	}
	rd := newReads()
	for _, v := range all {
		if err := s.people(ctx, rd, v.UserID); err != nil {
			return nil, err
		}
		err := s.st.ReadTx(ctx, func(tx *sql.Tx) error {
			ids, _, err := grantHosts(ctx, tx, v.ID)
			if err != nil {
				return err
			}
			if v.UserID != c.UserID && !c.Admin {
				if ok, err := s.approvesAll(ctx, tx, c, ids); err != nil || !ok {
					return err
				}
			}
			if v.Hosts, err = s.countsOn(ctx, tx, rd, v.Grant, ids); err == nil && len(v.Hosts) > 0 {
				out = append(out, v)
			}
			return err
		})
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}

// countsOn are the hosts of ids the grant gives its login on now.
func (s *Service) countsOn(ctx context.Context, q querier, rd reads, g Grant, ids []string) ([]GrantHost, error) {
	var out []GrantHost
	for _, id := range ids {
		h, err := s.readHost(ctx, q, rd, id)
		if err != nil {
			return nil, err
		}
		here, err := grantsFor(ctx, q, g.UserID, h.Host)
		if err != nil {
			return nil, err
		}
		i := slices.IndexFunc(here, func(o Grant) bool { return o.ID == g.ID })
		if i < 0 || !here[i].active(h.profile.Settings, s.clock.Now()) {
			continue
		}
		user, login := rd.users[g.UserID], g.Login
		if login == permissions.Self {
			login = user.Login
		}
		if may, _ := user.mayHave(g.Source, h.Host, h.profile.Settings, g.Login); !may {
			continue
		}
		// What the grant gives by itself.
		p := h.profile
		p.Settings.StandingAccess = false
		if h.State == StateActive && user.UserID != "" && accessOf(user, h.Host, p, h.made, []Grant{here[i]}, s.clock.Now()).Allows(login) {
			out = append(out, GrantHost{ID: h.ID, Name: h.Name, EndsAt: here[i].end(h.profile.Settings).UTC()})
		}
	}
	slices.SortFunc(out, func(a, b GrantHost) int { return strings.Compare(a.Name, b.Name) })
	return out, nil
}

// mayApprove reports whether the caller may approve requests for the host
// with the profile: as an admin or by their permission sets' labels, as
// the profile's approvers say.
func mayApprove(c Caller, h Host, p Profile) bool {
	if len(p.Problems) > 0 || h.State != StateActive {
		return false
	}
	return c.Admin && slices.Contains(p.Settings.Approvers, "admins") ||
		c.Perms.CanApprove(h.LabelMap()) && slices.Contains(p.Settings.Approvers, "label_approvers")
}

// approvesAll reports whether the caller may approve for all of the hosts
// that are still registered, and there are some.
func (s *Service) approvesAll(ctx context.Context, q querier, c Caller, ids []string) (some bool, err error) {
	for _, id := range ids {
		h, p, err := s.hostAndProfile(ctx, q, id)
		if err != nil {
			return false, err
		}
		if h.State != StateActive {
			// The grant gives nothing there any more.
			continue
		}
		if !mayApprove(c, h, p) {
			return false, nil
		}
		some = true
	}
	return some, nil
}

func (s *Service) anyContinues(ctx context.Context, q querier, ids []string) (bool, error) {
	for _, id := range ids {
		h, p, err := s.hostAndProfile(ctx, q, id)
		if err != nil {
			return false, err
		}
		if h.State == StateActive && p.Settings.GrantExpiry == ExpiryContinue {
			return true, nil
		}
	}
	return false, nil
}

// hostAndProfile reads the host with its profile, and a deregistered one
// without, whose profile may be deleted.
func (s *Service) hostAndProfile(ctx context.Context, q querier, id string) (Host, Profile, error) {
	h, err := getHost(ctx, q, id)
	if err != nil {
		return Host{}, Profile{}, err
	}
	if h.State != StateActive {
		return h, Profile{}, nil
	}
	p, err := s.hostProfile(ctx, q, h)
	return h, p, err
}

// EndGrants notes the grants that have ended on a host by themselves,
// audits each and tells the OnAccess functions, so that the accounts they
// gave are ended too. A grant's end never waits for it: Access goes by
// the time.
func (s *Service) EndGrants(ctx context.Context) error {
	type on struct{ grant, host string }
	var open []on
	rows, err := s.st.ReadDB().QueryContext(ctx, `SELECT c.grant_id, c.host_id FROM access_grant_hosts c JOIN access_grants g ON g.id = c.grant_id
		WHERE c.ended_at IS NULL AND g.revoked_at IS NULL ORDER BY g.expires_at, c.grant_id, c.host_id`)
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var o on
		if err := rows.Scan(&o.grant, &o.host); err != nil {
			return err
		}
		open = append(open, o)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return err
	}
	var failed error
	for _, o := range open {
		ended, err := s.endGrant(ctx, o.grant, o.host)
		// One that can't be read keeps no other from ending.
		failed = errors.Join(failed, err)
		if ended {
			s.accessChanged(o.host)
		}
	}
	return failed
}

// endGrant notes that the grant has ended on the host when it has.
func (s *Service) endGrant(ctx context.Context, id, hostID string) (ended bool, err error) {
	err = s.st.Tx(ctx, func(tx *sql.Tx) error {
		g, err := scanGrant(tx.QueryRowContext(ctx, `SELECT `+grantColumns+` FROM access_grants g JOIN access_grant_hosts c ON c.grant_id = g.id
			WHERE g.id = ? AND c.host_id = ? AND c.ended_at IS NULL AND g.revoked_at IS NULL`, id, hostID))
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		h, p, err := s.hostAndProfile(ctx, tx, hostID)
		if err != nil {
			return err
		}
		now, end := s.clock.Now().UTC(), g.ExpiresAt
		switch {
		case h.State != StateActive:
			// It ended with the host.
			end = minTime(end, now)
		case len(p.Problems) == 0:
			end = g.end(p.Settings)
		}
		if now.Before(end) {
			return nil
		}
		if _, err := tx.ExecContext(ctx, `UPDATE access_grant_hosts SET ended_at = ? WHERE grant_id = ? AND host_id = ?`, end.UTC(), id, hostID); err != nil {
			return err
		}
		ended = true
		return s.rec.RecordTx(ctx, tx, audit.Entry{Actor: &audit.System, Action: "access.expire", Target: hostTarget(h), Before: grantView(g, []string{hostID})})
	})
	return ended && err == nil, err
}

func minTime(a, b time.Time) time.Time {
	if b.Before(a) {
		return b
	}
	return a
}

// grantsEvery is how often RunGrants looks for grants that ended.
const grantsEvery = time.Minute

// RunGrants runs EndGrants, and closes the requests nobody decided on in
// time, each minute until ctx ends.
func (s *Service) RunGrants(ctx context.Context) {
	t := s.clock.NewTicker(grantsEvery)
	defer t.Stop()
	for {
		if err := errors.Join(s.EndGrants(ctx), s.expireRequests(ctx)); err != nil && ctx.Err() == nil {
			s.log.Error("hosts: ending grants", slog.String("error", err.Error()))
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C():
		}
	}
}
