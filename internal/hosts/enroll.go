package hosts

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/josegonzalez/tidepool/internal/activity"
	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/enroll"
	"github.com/josegonzalez/tidepool/internal/permissions"
	"github.com/josegonzalez/tidepool/internal/pki"
)

// HeartbeatEvery is how often a host's agent sends a heartbeat, and
// minSeen the least time between two that are recorded.
const (
	HeartbeatEvery = 30 * time.Second
	minSeen        = 10 * time.Second
)

// EnrollHostTx implements enroll.HostEnroller (§7.35.1): it adds the
// host a join token enrolls, with the token's profile and labels and the
// labels its agent reports, or updates those of the host the token
// enrolls again. The token's creator must still be allowed to enroll it,
// as an admin or with an enroll_hosts entry that covers it. It is audited
// as host.enroll, by the host's agent.
func (s *Service) EnrollHostTx(ctx context.Context, tx *sql.Tx, t enroll.Token, f enroll.HostFacts) (enroll.EnrolledHost, error) {
	by, ok, err := s.creator(ctx, t.CreatedBy)
	if err != nil {
		return enroll.EnrolledHost{}, err
	}
	if !ok {
		return enroll.EnrolledHost{}, refused("its creator is gone or disabled")
	}
	if t.TargetID != "" {
		return s.enrollAgainTx(ctx, tx, by, t, f)
	}
	if !by.Admin && (t.HostName != "" || !by.Perms.CanEnroll(t.ProfileID, t.Labels)) {
		return enroll.EnrolledHost{}, refused("its creator may no longer enroll this host")
	}
	name := t.HostName
	if name == "" {
		name = f.Name
	}
	if !ValidHostName(name) {
		return enroll.EnrolledHost{}, enroll.ErrHostName
	}
	// The token's profile may have been deleted since.
	if ok, err := hasProfile(ctx, tx, t.ProfileID); err != nil || !ok {
		if err == nil {
			err = refused("its host profile is gone")
		}
		return enroll.EnrolledHost{}, err
	}
	now := s.clock.Now().UTC()
	h := Host{ID: newID(), Name: name, ProfileID: t.ProfileID, Mode: ModeAgent, Health: HealthUnknown, State: StateActive, EnrolledBy: t.CreatedBy,
		NamedByAdmin: by.Admin}
	_, err = tx.ExecContext(ctx, `INSERT INTO hosts (id, name, profile_id, mode, state, enrolled_by, enrolled_at, updated_at,
		named_by_admin, enrolled_by_admin) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, h.ID, h.Name, h.ProfileID, h.Mode, h.State,
		h.EnrolledBy, now, now, by.Admin, by.Admin)
	switch {
	case isUnique(err) && t.HostName != "":
		return enroll.EnrolledHost{}, enroll.ErrTokenNameTaken
	case isUnique(err):
		return enroll.EnrolledHost{}, enroll.ErrHostNameTaken
	case err != nil:
		return enroll.EnrolledHost{}, err
	}
	if _, err := putLabels(ctx, tx, h.ID, nil, t.Labels, LabelEnrollment); err != nil {
		return enroll.EnrolledHost{}, err
	}
	if h.Labels, err = putAgentLabels(ctx, tx, h.ID, f); err != nil {
		return enroll.EnrolledHost{}, err
	}
	confirmed, err := s.confirmEnrolled(ctx, tx, h.ID, by, t)
	if err != nil {
		return enroll.EnrolledHost{}, err
	}
	return enroll.EnrolledHost{ID: h.ID, Name: h.Name}, s.recordEnroll(ctx, tx, h, t, f, nil, confirmed)
}

// refused is ErrTokenInvalid with why, for the audit log: the agent
// isn't told.
func refused(why string) error { return fmt.Errorf("%w: %s", enroll.ErrTokenInvalid, why) }

// confirmEnrolled confirms that the host just enrolled may be closed when
// t says so and its creator, by, is still an admin, and otherwise takes
// back what was confirmed before: the machine may be another one.
func (s *Service) confirmEnrolled(ctx context.Context, tx *sql.Tx, id string, by Caller, t enroll.Token) (bool, error) {
	at, who := sql.NullTime{}, sql.NullString{}
	ok := t.ConfirmEnforcement && by.Admin
	if ok {
		at, who = sql.NullTime{Time: s.clock.Now().UTC(), Valid: true}, sql.NullString{String: t.CreatedBy, Valid: true}
	}
	_, err := tx.ExecContext(ctx, `UPDATE hosts SET enforce_confirmed_at = ?, enforce_confirmed_by = ? WHERE id = ?`, at, who, id)
	return ok, err
}

func hasProfile(ctx context.Context, tx *sql.Tx, id string) (bool, error) {
	var n int
	err := tx.QueryRowContext(ctx, `SELECT count(*) FROM host_profiles WHERE id = ?`, id).Scan(&n)
	return n > 0, err
}

// replacedCert is a certificate that enrolling a host again revokes, and
// the address it was issued to.
type replacedCert struct {
	Serial   string `json:"serial"`
	ClientIP string `json:"client_ip,omitempty"`
}

// enrollAgainTx enrolls the host t names again, which must be live and
// agent-enrolled, with the profile it has now, not the token's.
func (s *Service) enrollAgainTx(ctx context.Context, tx *sql.Tx, by Caller, t enroll.Token, f enroll.HostFacts) (enroll.EnrolledHost, error) {
	h, err := getHost(ctx, tx, t.TargetID)
	switch {
	case errors.Is(err, ErrNotFound) || (err == nil && (h.State != StateActive || h.Mode != ModeAgent)):
		return enroll.EnrolledHost{}, refused("its host isn't a live agent-enrolled one")
	case err != nil:
		return enroll.EnrolledHost{}, err
	case !by.covers(h):
		return enroll.EnrolledHost{}, refused("its creator may no longer enroll this host")
	}
	if ok, err := hasProfile(ctx, tx, h.ProfileID); err != nil || !ok {
		if err == nil {
			err = refused("the host's profile is gone")
		}
		return enroll.EnrolledHost{}, err
	}
	replaced := []replacedCert{}
	rows, err := tx.QueryContext(ctx, `SELECT serial, coalesce(client_ip, '') FROM agent_certs WHERE agent_kind = ? AND agent_id = ?
		AND revoked_at IS NULL ORDER BY issued_at, serial`, pki.KindHost, h.ID)
	if err != nil {
		return enroll.EnrolledHost{}, err
	}
	for rows.Next() {
		var c replacedCert
		// Both columns are text, so Scan can't fail.
		_ = rows.Scan(&c.Serial, &c.ClientIP)
		replaced = append(replaced, c)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return enroll.EnrolledHost{}, err
	}
	if h.Labels, err = putAgentLabels(ctx, tx, h.ID, f); err != nil {
		return enroll.EnrolledHost{}, err
	}
	// The machine is now the one whoever made this token enrolled, and the
	// name stays that of who enrolled the host first.
	if _, err := tx.ExecContext(ctx, `UPDATE hosts SET enrolled_by_admin = ?, agent_enrolled_by = ? WHERE id = ?`, by.Admin, by.UserID, h.ID); err != nil {
		return enroll.EnrolledHost{}, err
	}
	if err := s.touch(ctx, tx, &h); err != nil {
		return enroll.EnrolledHost{}, err
	}
	// What the agent before said may be of another machine. That its
	// settings are in place stays for closedTx, but isn't told
	// (enforcementOf) until this agent says so.
	if _, err := tx.ExecContext(ctx, `UPDATE hosts SET gateway_only = 0, enforce_error = NULL, enforce_reported_at = NULL, enforce_changed_at = NULL,
		enforce_recorded = NULL WHERE id = ?`, h.ID); err != nil {
		return enroll.EnrolledHost{}, err
	}
	confirmed, err := s.confirmEnrolled(ctx, tx, h.ID, by, t)
	if err != nil {
		return enroll.EnrolledHost{}, err
	}
	// Its agent's labels may have changed.
	s.st.AfterCommit(tx, func() { go s.accessChanged(h.ID) })
	return enroll.EnrolledHost{ID: h.ID, Name: h.Name}, s.recordEnroll(ctx, tx, h, t, f, replaced, confirmed)
}

// recordEnroll reserves the accounts the agent reported (reserveAccounts)
// and audits host.enroll; replaced are the certificates that a
// host enrolled again had, or nil for a new host, and confirmed says that
// t confirmed that the host may be closed.
func (s *Service) recordEnroll(ctx context.Context, tx *sql.Tx, h Host, t enroll.Token, f enroll.HostFacts, replaced []replacedCert, confirmed bool) error {
	kept, err := s.reserveAccounts(ctx, tx, h.ID, f.Accounts)
	if err != nil {
		return err
	}
	id := pki.Identity{Kind: pki.KindHost, ID: h.ID}
	ctx = audit.WithActor(ctx, audit.Actor{Kind: audit.KindAgent, ID: h.ID, Name: id.String()})
	d := map[string]any{"join_token": t.ID, "token_created_by": t.CreatedBy, "again": replaced != nil}
	if t.ConfirmEnforcement {
		d["enforcement_confirmed"] = confirmed
	}
	if kept > 0 {
		d["accounts"] = kept
	}
	if replaced != nil {
		d["replaced_certs"] = replaced
	}
	return s.rec.RecordTx(ctx, tx, audit.Entry{Action: "host.enroll", Target: hostTarget(h), After: hostView(h), Details: d})
}

// putAgentLabels replaces the labels the agent reported with those of
// its facts, and leaves a key that has another source as it is.
func putAgentLabels(ctx context.Context, tx *sql.Tx, id string, f enroll.HostFacts) ([]Label, error) {
	if _, err := tx.ExecContext(ctx, `DELETE FROM host_labels WHERE host_id = ? AND source = ?`, id, LabelAgent); err != nil {
		return nil, err
	}
	facts := factLabels(f)
	for _, k := range slices.Sorted(maps.Keys(facts)) {
		if _, err := tx.ExecContext(ctx, `INSERT INTO host_labels (host_id, key, value, source) VALUES (?, ?, ?, ?)
			ON CONFLICT (host_id, key) DO NOTHING`, id, k, facts[k], LabelAgent); err != nil {
			return nil, err
		}
	}
	hs := []Host{{ID: id}}
	err := labels(ctx, tx, hs)
	return hs[0].Labels, err
}

// factLabels are the labels an agent's facts make, without those that
// can't be a label's value.
func factLabels(f enroll.HostFacts) map[string]string {
	out := map[string]string{}
	for k, v := range map[string]string{"os": f.OS, "arch": f.Arch, "hostname": f.Hostname} {
		if v != "" && v != permissions.Any && permissions.CheckLabels("labels", map[string]string{k: v}) == nil {
			out[k] = v
		}
	}
	return out
}

// Heartbeat records that a live host's agent was seen (§7.35.10), unless
// it was within minSeen, and records its trust in the SSH CA and how it is
// enforced if the limit kept a report from being recorded.
func (s *Service) Heartbeat(ctx context.Context, id string) error {
	var seen sql.NullTime
	err := s.st.ReadDB().QueryRowContext(ctx, `SELECT agent_last_seen_at FROM hosts WHERE id = ? AND state = ?`, id, StateActive).Scan(&seen)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	now := s.clock.Now().UTC()
	if err == nil && seen.Valid && now.Sub(seen.Time) < minSeen {
		return nil
	}
	if err == nil {
		_, err = s.st.DB().ExecContext(ctx, `UPDATE hosts SET agent_last_seen_at = ? WHERE id = ? AND state = ?`, now, id, StateActive)
	}
	if err != nil {
		return fmt.Errorf("hosts: recording the heartbeat of %s: %w", id, err)
	}
	return errors.Join(s.recordTrust(ctx, id), s.recordEnforcement(ctx, id), s.recordNames(ctx, id))
}

// agentVersionRE is a version an agent may name.
var agentVersionRE = regexp.MustCompile(`^[0-9A-Za-z.+_-]{1,64}$`)

// AgentConnected records that a live host's agent opened its tunnel, and
// its version; one that isn't a version is left out.
func (s *Service) AgentConnected(ctx context.Context, id, version string) error {
	if !agentVersionRE.MatchString(version) {
		version = ""
	}
	now := s.clock.Now().UTC()
	// This agent has yet to say that sshd takes the host's name: another
	// release may not know of it.
	s.namesMu.Lock()
	defer s.namesMu.Unlock()
	s.namesOpened[id]++
	delete(s.namesLogin, id)
	s.directPushes.forget(id)
	if _, err := s.st.DB().ExecContext(ctx, `UPDATE hosts SET agent_last_seen_at = ?, agent_version = nullif(?, ''),
		names_applied = 0, names_error = '', names_opened_at = ?, direct_ready = 0, direct_error = '' WHERE id = ? AND state = ?`, now, version, now, id, StateActive); err != nil {
		return fmt.Errorf("hosts: recording the agent of %s: %w", id, err)
	}
	return nil
}

const (
	// trustReports is how many changes of a host's trust are recorded at
	// once; then one more each hour.
	trustReports = 4
	// maxProblem bounds what is kept of a reported problem.
	maxProblem = 1 << 10
)

// TrustReported keeps what a host's agent says of its sshd's trust in the
// SSH CA (§7.35.1): the problem that keeps sshd from the CA's keys, or ""
// when nothing does, but for the logins of a Match block that names the
// file matchCA. warning is what may keep the gateway out all the same, ""
// for nothing. A change of the problem is recorded too (recordTrust).
func (s *Service) TrustReported(ctx context.Context, id, problem, matchCA, warning string) error {
	problem, matchCA, warning = reported(problem), reported(matchCA), reported(warning)
	res, err := s.st.DB().ExecContext(ctx, `UPDATE hosts SET trust_error = ?, trust_match_ca = ?, sshd_warning = ?, trust_changed_at = ?
		WHERE id = ? AND state = ? AND (trust_error IS NOT ? OR coalesce(trust_match_ca, '') <> ? OR sshd_warning <> ?)`,
		problem, matchCA, warning, s.clock.Now().UTC(), id, StateActive, problem, matchCA, warning)
	if err != nil {
		return fmt.Errorf("hosts: keeping the trust report of %s: %w", id, err)
	}
	if n, _ := res.RowsAffected(); n > 0 {
		for _, fn := range s.onTrust {
			fn(id)
		}
	}
	return s.recordTrust(ctx, id)
}

// reported is text from an agent, bounded and printable.
func reported(text string) string {
	text = strings.ToValidUTF8(text, "")
	if len(text) > maxProblem {
		text = strings.ToValidUTF8(text[:maxProblem], "") + "..."
	}
	return strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) {
			return r
		}
		return ' '
	}, text)
}

// recordTrust records a host's trust in the SSH CA when it isn't what was
// recorded last: audited as host.trust_failed or host.trust_restored, and
// shown in the admins' feed. A host gets trustReports of them at once and
// one more an hour. Past that its state is recorded by a later report or
// heartbeat, as it is by then.
func (s *Service) recordTrust(ctx context.Context, id string) error {
	var pending bool
	err := s.st.ReadDB().QueryRowContext(ctx, `SELECT coalesce(trust_error, '') <> coalesce(trust_recorded, '') FROM hosts
		WHERE id = ? AND state = ?`, id, StateActive).Scan(&pending)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && !pending) {
		return nil
	}
	if err == nil {
		if ok, _ := s.reports.Take(pki.Identity{Kind: pki.KindHost, ID: id}, s.clock.Now()); !ok {
			return nil
		}
		err = s.st.Tx(ctx, func(tx *sql.Tx) error { return s.recordTrustTx(ctx, tx, id) })
	}
	if err != nil {
		return fmt.Errorf("hosts: recording the trust of %s: %w", id, err)
	}
	return nil
}

// recordTrustTx is recordTrust's change, unless another attempt at the
// same time made it, or a report took the reason for it away.
func (s *Service) recordTrustTx(ctx context.Context, tx *sql.Tx, id string) error {
	res, err := tx.ExecContext(ctx, `UPDATE hosts SET trust_recorded = trust_error WHERE id = ? AND state = ?
		AND coalesce(trust_error, '') <> coalesce(trust_recorded, '')`, id, StateActive)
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
	e := audit.Entry{Action: "host.trust_restored", Target: hostTarget(h)}
	summary := "sshd follows the SSH CA's keys again"
	if h.Trust == TrustFailed {
		e.Action, e.Details = "host.trust_failed", map[string]any{"error": h.TrustError}
		summary = "sshd doesn't follow the SSH CA's keys: " + h.TrustError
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
