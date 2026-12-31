package hosts

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/josegonzalez/tidepool/internal/activity"
	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/hostkeys"
	"github.com/josegonzalez/tidepool/internal/permissions"
	"github.com/josegonzalez/tidepool/internal/pki"
)

// The values of Enforcement.Policy, a profile's enforcement.
const (
	EnforceGatewayOnly   = "gateway_only"
	EnforceDirectAllowed = "direct_allowed"
)

// The values of Enforcement.Problem.
const (
	ProblemAgentless   = "agentless"
	ProblemProfile     = "profile_problems"
	ProblemUnconfirmed = "unconfirmed"
	ProblemHostKey     = "no_host_key"
	ProblemTrust       = "ca_not_trusted"
	ProblemMatch       = "match_block"
	ProblemWaiting     = "waiting"
	ProblemFailed      = "failed"
)

// staleAfter is how long after a host's agent was seen what it said last
// may no longer be so.
const staleAfter = 3 * HeartbeatEvery

// Enforcement is how users log in to a host (§7.35.4): what its profile
// asks for and what its agent said last.
type Enforcement struct {
	// Policy is the profile's, "" while the profile has problems.
	Policy string
	// InForce says that the gateway is the only way in.
	InForce bool
	// Closed says that the agent's settings for that are in place, also
	// while something undoes them.
	Closed bool
	// Problem is what stands between Policy and the host, "" for nothing.
	// Error is what the agent said is wrong, for admins only: for
	// ProblemFailed, and for a Closed host beside any other problem.
	Problem, Error string
	// ChangedAt is when the agent's report last changed, and ReportedAt
	// when it was last made. Stale says that the agent wasn't seen for
	// staleAfter, so the host may be otherwise by now.
	ChangedAt, ReportedAt time.Time
	Stale                 bool
	// ConfirmedAt and ConfirmedBy are the host's.
	ConfirmedAt time.Time
	ConfirmedBy string
	// HostKeys are the host's pinned keys, in authorized_keys form.
	HostKeys []string
	// KeysAccepted says that an admin accepted them all, so no other
	// host's report can put them on hold.
	KeysAccepted bool
	// Direct is whether the host takes direct logins, while there are any.
	Direct Direct
}

// ready reports whether nothing keeps the gateway from being the only way
// in, going by what the control server knows.
func (e Enforcement) ready() bool {
	return e.Problem == "" || e.Problem == ProblemWaiting || e.Problem == ProblemFailed
}

// Enforcements are the hosts' enforcement, in their order.
func (s *Service) Enforcements(ctx context.Context, hs []Host) ([]Enforcement, error) {
	out := make([]Enforcement, len(hs))
	err := s.st.ReadTx(ctx, func(tx *sql.Tx) error {
		profiles := map[string]Profile{}
		for i, h := range hs {
			p, ok := profiles[h.ProfileID]
			if !ok {
				var err error
				if p, err = s.hostProfile(ctx, tx, h); err != nil {
					return err
				}
				profiles[h.ProfileID] = p
			}
			keys, accepted, err := pinnedKeys(ctx, tx, h.ID)
			if err != nil {
				return err
			}
			out[i] = enforcementOf(h, p, keys, s.clock.Now())
			out[i].KeysAccepted = accepted
			if out[i].Direct = s.directOf(h, p, keys); s.direct == nil {
				out[i].Direct = Direct{Reason: DirectOff}
			}
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("hosts: reading how hosts are enforced: %w", err)
	}
	return out, nil
}

// pinnedKeys are the host's pinned SSH host keys (§7.11.7), in order, and
// whether there are some and an admin accepted them all.
func pinnedKeys(ctx context.Context, q querier, id string) (out []string, accepted bool, err error) {
	rows, err := q.QueryContext(ctx, `SELECT public_key, coalesce(decided_by, '') <> ? FROM host_keys WHERE target_kind = ? AND target_id = ?
		AND state = 'pinned' ORDER BY public_key`, hostkeys.SourceAgent, pki.KindHost, id)
	if err != nil {
		return nil, false, err
	}
	defer func() { _ = rows.Close() }()
	out, accepted = []string{}, true
	for rows.Next() {
		var k string
		var decided bool
		if err := rows.Scan(&k, &decided); err != nil {
			return nil, false, err
		}
		out, accepted = append(out, k), accepted && decided
	}
	return out, accepted && len(out) > 0, rows.Err()
}

func enforcementOf(h Host, p Profile, keys []string, now time.Time) Enforcement {
	e := Enforcement{Policy: p.Settings.Enforcement, InForce: h.GatewayOnly, Closed: h.EnforceClosed && !h.EnforceReportedAt.IsZero(), ChangedAt: h.EnforceChangedAt,
		ReportedAt: h.EnforceReportedAt, ConfirmedAt: h.ConfirmedAt, ConfirmedBy: h.ConfirmedBy, HostKeys: keys,
		Stale: stale(h, now)}
	bad := len(p.Problems) > 0
	if bad {
		e.Policy = ""
	}
	switch {
	case bad:
		e.Problem = ProblemProfile
	case h.Mode == ModeAgentless:
		if e.Policy == EnforceGatewayOnly {
			e.Problem = ProblemAgentless
		}
	case e.Policy == EnforceGatewayOnly && h.ConfirmedAt.IsZero():
		e.Problem = ProblemUnconfirmed
	case e.Policy == EnforceGatewayOnly && len(keys) == 0:
		e.Problem = ProblemHostKey
	case e.Policy == EnforceGatewayOnly && h.Trust != TrustOK:
		e.Problem = ProblemTrust
	case e.Policy == EnforceGatewayOnly && h.TrustMatchCA != "":
		e.Problem = ProblemMatch
	case h.EnforceError != "":
		e.Problem, e.Error = ProblemFailed, h.EnforceError
	case e.InForce != (e.Policy == EnforceGatewayOnly) || e.Closed && e.Policy == EnforceDirectAllowed:
		e.Problem = ProblemWaiting
	}
	if e.Closed {
		// Beside another problem too: nobody may get in to a closed host.
		e.Error = h.EnforceError
	}
	return e
}

// AgentPolicy is what a live host's agent is to enforce: the profile's
// policy, or "" to change nothing, as while the profile has problems or
// the gateway couldn't log in were it the only way in; with the pinned
// keys, one of which the host's sshd must present. ok is false when id is
// no live agent-enrolled host's.
func (s *Service) AgentPolicy(ctx context.Context, id string) (policy string, hostKeys []string, ok bool, err error) {
	h, err := getHost(ctx, s.st.ReadDB(), id)
	if errors.Is(err, ErrNotFound) || (err == nil && (h.State != StateActive || h.Mode != ModeAgent)) {
		return "", nil, false, nil
	}
	if err != nil {
		return "", nil, false, err
	}
	es, err := s.Enforcements(ctx, []Host{h})
	if err != nil {
		return "", nil, false, err
	}
	if e := es[0]; e.ready() {
		policy = e.Policy
	}
	return policy, es[0].HostKeys, true, nil
}

// maxOwnLogins bounds OwnLogins.
const maxOwnLogins = 200

// OwnLogins are the profile's login_mode and logins of users who may have
// an account of their own on the live host, those with one there first,
// then admins, at most maxOwnLogins of the first 1,000 users. The agent
// checks with them that the gateway can get in once the host's own ways
// in are closed, and what keeps it out of a closed one. Whether the
// profile lets anybody in now doesn't count, and one with problems tells
// only the accounts there are.
func (s *Service) OwnLogins(ctx context.Context, id string) (mode string, logins []string, err error) {
	logins = []string{}
	var users []string
	var h Host
	var p Profile
	var made map[string]string
	err = s.st.ReadTx(ctx, func(tx *sql.Tx) error {
		if h, err = getHost(ctx, tx, id); err != nil {
			return err
		}
		if p, err = s.hostProfile(ctx, tx, h); err != nil {
			return err
		}
		if made, err = madeLogins(ctx, tx, id); err != nil {
			return err
		}
		if m := p.Settings.LoginMode; len(p.Problems) > 0 || m != LoginCreated && m != LoginBoth {
			return nil
		}
		rows, err := tx.QueryContext(ctx, `SELECT u.id FROM users u LEFT JOIN host_accounts a ON a.user_id = u.id AND a.host_id = ? AND a.made_at IS NOT NULL
			ORDER BY a.user_id IS NULL, u.role <> 'admin', u.id LIMIT 1000`, id)
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var u string
			if err := rows.Scan(&u); err != nil {
				return err
			}
			users = append(users, u)
		}
		return rows.Err()
	})
	if err != nil {
		return "", nil, fmt.Errorf("hosts: reading the logins of %s: %w", id, err)
	}
	if len(p.Problems) > 0 {
		logins = append(logins, slices.Sorted(maps.Keys(made))...)
		return LoginBoth, logins[:min(len(logins), maxOwnLogins)], nil
	}
	p.Settings.StandingAccess = true
	for _, u := range users {
		c, ok, err := s.creator(ctx, u)
		if err != nil {
			return "", nil, fmt.Errorf("hosts: reading the logins of %s: %w", id, err)
		}
		if !ok || !c.sees(h) {
			continue
		}
		// Also one they could only have with a grant.
		now := s.clock.Now()
		could := []Grant{{Login: permissions.Self, Source: SourceJIT, StartsAt: now, ExpiresAt: now.Add(time.Hour)}}
		if own := accessOf(c, h, p, made, could, now).Own; own != "" {
			if logins = append(logins, own); len(logins) == maxOwnLogins {
				break
			}
		}
	}
	return p.Settings.LoginMode, logins, nil
}

// GatewaySSHD reports whether the host's profile has gateway_sshd, false
// while it has problems.
func (s *Service) GatewaySSHD(ctx context.Context, id string) (bool, error) {
	var p Profile
	err := s.st.ReadTx(ctx, func(tx *sql.Tx) error {
		h, err := getHost(ctx, tx, id)
		if err == nil {
			p, err = s.hostProfile(ctx, tx, h)
		}
		return err
	})
	if err != nil {
		return false, fmt.Errorf("hosts: reading the profile of %s: %w", id, err)
	}
	return p.Settings.GatewaySSHD && len(p.Problems) == 0, nil
}

// stale reports whether the host's agent wasn't seen for staleAfter.
func stale(h Host, now time.Time) bool {
	return h.Mode == ModeAgent && now.Sub(h.AgentLastSeenAt) > staleAfter
}

// closedTx reports whether deregistering the host would leave nobody a way
// in: its agent's settings are in place, as it said last, or it was told
// to put them there.
func (s *Service) closedTx(ctx context.Context, tx *sql.Tx, h Host) (bool, error) {
	if h.Mode != ModeAgent || h.EnforceClosed || h.GatewayOnly {
		return h.Mode == ModeAgent, nil
	}
	p, err := s.hostProfile(ctx, tx, h)
	if err != nil {
		return false, err
	}
	keys, _, err := pinnedKeys(ctx, tx, h.ID)
	if err != nil {
		return false, err
	}
	e := enforcementOf(h, p, keys, s.clock.Now())
	return e.Policy == EnforceGatewayOnly && e.ready(), nil
}

// ConfirmEnforcement records that an admin knows that logins with keys
// and passwords stop working on an agent-enrolled host once the gateway
// is the only way in, which it only then becomes. It lasts, whatever the
// host's profile, until the host is enrolled again or deregistered.
//
// It also accepts the SSH host keys its agent reported, which keys names
// (hostkeys.Service.Accept): only the gateway gets in to a closed host, so
// no other host's report may put its keys on hold (§7.11.7). A second
// confirmation accepts keys reported since, and otherwise changes nothing.
func (s *Service) ConfirmEnforcement(ctx context.Context, c Caller, id string, keys hostkeys.Confirm) (Host, error) {
	if !c.Admin {
		return Host{}, ErrForbidden
	}
	var h Host
	err := s.st.Tx(ctx, func(tx *sql.Tx) error {
		var err error
		if h, err = s.liveHost(ctx, tx, c, id); err != nil {
			return err
		}
		if h.Mode != ModeAgent {
			return ErrNoAgent
		}
		accepted, err := s.keys.AcceptReportedTx(ctx, tx, h.ID, keys)
		if err != nil {
			return err
		}
		if !h.ConfirmedAt.IsZero() {
			if !accepted {
				return errUnchanged
			}
			h, err = getHost(ctx, tx, h.ID)
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE hosts SET enforce_confirmed_at = ?, enforce_confirmed_by = ? WHERE id = ?`,
			s.clock.Now().UTC(), c.UserID, h.ID); err != nil {
			return err
		}
		if h, err = getHost(ctx, tx, h.ID); err != nil {
			return err
		}
		return s.rec.RecordTx(ctx, tx, audit.Entry{Action: "host.enforcement_confirm", Target: hostTarget(h)})
	})
	if errors.Is(err, errUnchanged) {
		audit.Skip(ctx)
		return h, nil
	}
	if err != nil {
		return Host{}, err
	}
	s.accessChanged(h.ID)
	return h, nil
}

// EnforcementReported keeps what a host's agent says of how users log in:
// whether the gateway is the only way in, whether its settings for that
// are in place (closed), and the problem, "" for none. A change is
// recorded too (recordEnforcement).
func (s *Service) EnforcementReported(ctx context.Context, id string, gatewayOnly, closed bool, problem string) error {
	problem = reported(problem)
	now := s.clock.Now().UTC()
	_, err := s.st.DB().ExecContext(ctx, `UPDATE hosts SET enforce_reported_at = ?, enforce_changed_at = CASE
		WHEN gateway_only IS NOT ? OR enforce_closed IS NOT ? OR coalesce(enforce_error, '') <> ? THEN ? ELSE enforce_changed_at END,
		gateway_only = ?, enforce_closed = ?, enforce_error = ? WHERE id = ? AND state = ?`,
		now, gatewayOnly, closed, problem, now, gatewayOnly, closed, problem, id, StateActive)
	if err != nil {
		return fmt.Errorf("hosts: keeping the enforcement report of %s: %w", id, err)
	}
	return s.recordEnforcement(ctx, id)
}

// unrecorded is that the audit log has another state of a host's
// enforcement than the hosts table.
const unrecorded = `coalesce(gateway_only, 0) || ':' || coalesce(enforce_error, '') <> coalesce(enforce_recorded, '0:')`

// recordEnforcement records how users log in to a host when it isn't what
// was recorded last, at the rate of recordTrust: audited as host.enforced,
// host.unenforced or host.enforce_failed, and shown in the admins' feed.
func (s *Service) recordEnforcement(ctx context.Context, id string) error {
	var pending bool
	err := s.st.ReadDB().QueryRowContext(ctx, `SELECT `+unrecorded+` FROM hosts WHERE id = ? AND state = ?`, id, StateActive).Scan(&pending)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && !pending) {
		return nil
	}
	if err == nil {
		if ok, _ := s.enforceReports.Take(pki.Identity{Kind: pki.KindHost, ID: id}, s.clock.Now()); !ok {
			return nil
		}
		err = s.st.Tx(ctx, func(tx *sql.Tx) error { return s.recordEnforcementTx(ctx, tx, id) })
	}
	if err != nil {
		return fmt.Errorf("hosts: recording the enforcement of %s: %w", id, err)
	}
	return nil
}

func (s *Service) recordEnforcementTx(ctx context.Context, tx *sql.Tx, id string) error {
	res, err := tx.ExecContext(ctx, `UPDATE hosts SET enforce_recorded = coalesce(gateway_only, 0) || ':' || coalesce(enforce_error, '')
		WHERE id = ? AND state = ? AND `+unrecorded, id, StateActive)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return nil
	}
	h, err := getHost(ctx, tx, id)
	if err != nil {
		return err
	}
	e := audit.Entry{Action: "host.unenforced", Target: hostTarget(h)}
	summary := "its own ways in are open again, besides the gateway"
	switch {
	case h.EnforceError != "":
		e.Action, e.Details = "host.enforce_failed", map[string]any{"gateway_only": h.GatewayOnly, "error": h.EnforceError}
		summary = "how users log in isn't as its profile says: " + h.EnforceError
	case h.GatewayOnly:
		e.Action, summary = "host.enforced", "the gateway is the only way in"
	}
	if err := s.rec.RecordTx(ctx, tx, e); err != nil || s.feed == nil {
		return err
	}
	a, err := s.feed.RecordTx(ctx, tx, activity.Entry{Kind: activity.KindLifecycle, Action: e.Action, ActorName: "agent",
		TargetType: "host", TargetID: h.ID, TargetName: h.Name, Summary: summary})
	if err == nil {
		s.st.AfterCommit(tx, func() { s.feed.Publish(a) })
	}
	return err
}

// OnPolicy adds a function called when what a host's agent is to enforce
// may have changed, with the host's id, or "" for every host.
func (s *Service) OnPolicy(fn func(hostID string)) {
	s.OnAccess(fn)
	s.onTrust = append(s.onTrust, fn)
}
