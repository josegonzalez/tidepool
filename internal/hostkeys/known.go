package hostkeys

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/pki"
)

// One SSH host key belongs to one machine. A certificate for a registered
// host names only the login (§7.35.3), so whoever runs one host and has
// any account on another could report the other's key as their own, relay
// their tunnel to it and be let in there with the logins they have on the
// first. So the keys a registered host's agent reports are compared with
// every key Tidepool knows of another live machine, and held back until
// an admin decides when one is known (PRD §7.11.7).

// auditHeld is a host whose agent's keys aren't pinned, or no longer are,
// because another machine has one of them.
const auditHeld = "host_key.held"

// Known is a key as Tidepool knows it of another machine.
type Known struct {
	Fingerprint string
	// State is the key's state there; a retired key was replaced or
	// dismissed.
	State string
	// Kind is pki.KindVM or pki.KindHost, and ID and Name are the
	// machine's.
	Kind, ID, Name string
	// By is the username of the server's owner, or of the user who
	// registered or enrolled the host, and ByAdmin whether they did so as
	// an admin.
	By      string
	ByAdmin bool
	// decided is set for a pinned key an admin accepted or pasted, rather
	// than one only the machine's agent reported.
	decided bool
}

// agentPinned reports whether the key is pinned for a host on its agent's
// word alone.
func (k Known) agentPinned() bool {
	return k.Kind == pki.KindHost && k.State == StatePinned && !k.decided
}

// SharedError refuses to accept keys that are pinned for other hosts too
// (AcceptShared).
type SharedError struct {
	Hosts []Known
}

// Names are the hosts' names, each once.
func (e *SharedError) Names() []string {
	var out []string
	for _, k := range e.Hosts {
		if !slices.Contains(out, k.Name) {
			out = append(out, k.Name)
		}
	}
	return out
}

func (e *SharedError) Error() string {
	return "hostkeys: the key is pinned for other hosts too: " + strings.Join(e.Names(), ", ")
}

// machine is a live machine whose agent may report keys.
type machine struct {
	kind, id, name string
	// byAdmin is set for a host an admin registered or enrolled last.
	byAdmin bool
	// agentless is set for a host without an agent.
	agentless bool
}

func (m machine) target() audit.Target { return audit.Target{Type: m.kind, ID: m.id, Name: m.name} }

// live returns the machine with the identity, and false when there is no
// such server or host, or it is terminated or deregistered.
func live(ctx context.Context, tx *sql.Tx, id pki.Identity) (machine, bool, error) {
	m := machine{kind: id.Kind, id: id.ID}
	var err error
	switch id.Kind {
	case pki.KindHost:
		var mode string
		err = tx.QueryRowContext(ctx, `SELECT name, enrolled_by_admin, mode FROM hosts WHERE id = ? AND deregistered_at IS NULL`,
			id.ID).Scan(&m.name, &m.byAdmin, &mode)
		m.agentless = mode == "agentless"
	default:
		// A server's entries have no name, as before hosts had keys.
		var name string
		err = tx.QueryRowContext(ctx, `SELECT name FROM vms WHERE id = ? AND terminated_at IS NULL`, id.ID).Scan(&name)
	}
	if errors.Is(err, sql.ErrNoRows) {
		return m, false, nil
	}
	return m, err == nil, err
}

// known returns what Tidepool knows of the keys at live machines other
// than the one with kind and id, in any state.
func known(ctx context.Context, q querier, kind, id string, fps []string) ([]Known, error) {
	if len(fps) == 0 {
		return nil, nil
	}
	args := []any{kind, id, SourceAgent}
	for _, fp := range fps {
		args = append(args, fp)
	}
	rows, err := q.QueryContext(ctx, `SELECT k.fingerprint, k.state, k.target_kind, k.target_id, coalesce(h.name, v.name),
		coalesce(u.username, ''), coalesce(h.enrolled_by_admin, 0), k.state = 'pinned' AND coalesce(k.decided_by, '') <> ?3
		FROM host_keys k
		LEFT JOIN hosts h ON k.target_kind = 'host' AND h.id = k.target_id AND h.deregistered_at IS NULL
		LEFT JOIN vms v ON k.target_kind = 'vm' AND v.id = k.target_id AND v.terminated_at IS NULL
		LEFT JOIN users u ON u.id = coalesce(h.agent_enrolled_by, h.enrolled_by, v.owner_id)
		WHERE NOT (k.target_kind = ?1 AND k.target_id = ?2) AND coalesce(h.id, v.id) IS NOT NULL
		AND k.fingerprint IN (?`+strings.Repeat(", ?", len(fps)-1)+`) ORDER BY k.target_kind, 5, k.target_id, k.fingerprint`, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []Known
	for rows.Next() {
		var k Known
		if err := rows.Scan(&k.Fingerprint, &k.State, &k.Kind, &k.ID, &k.Name, &k.By, &k.ByAdmin, &k.decided); err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	return out, rows.Err()
}

// judge decides about a host whose agent reports keys that others are
// known for. hold says that none of what it reports is pinned, and rivals
// are the hosts that lose the keys their agents reported.
//
// Only a key an admin pasted or accepted holds against another host. A
// host an admin enrolled takes a key from one that another user enrolled.
// Between any other two hosts neither has it: the first to report a key
// needn't be the one that owns it, and whoever is root on a host needn't
// be the admin who enrolled it. A server never loses its keys: a certificate for one is of no
// use anywhere else (vms.Principal).
func judge(m machine, others []Known) (hold bool, rivals []Known) {
	for _, k := range others {
		switch {
		case k.Kind != pki.KindHost:
			hold = hold || !m.byAdmin
		case k.decided:
			hold = true
		case m.byAdmin == k.ByAdmin:
			hold = true
			rivals = append(rivals, k)
		case m.byAdmin:
			rivals = append(rivals, k)
		default:
			hold = true
		}
	}
	return hold, rivals
}

// contest holds back the keys that agents reported for the rivals which
// have one pinned, because m has the key too. The rivals' open connections
// are checked again, and close (Service.Held).
func (s *Service) contest(ctx context.Context, tx *sql.Tx, m machine, rivals []Known, now time.Time) error {
	done := map[string]bool{}
	for _, r := range rivals {
		if !r.agentPinned() || done[r.ID] {
			continue
		}
		done[r.ID] = true
		pinned, err := keys(ctx, tx, pki.KindHost, r.ID, StatePinned)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE host_keys SET state = ?, decided_at = ? WHERE target_kind = ? AND target_id = ?
			AND state = ? AND decided_by = ?`, StatePending, now, pki.KindHost, r.ID, StatePinned, SourceAgent); err != nil {
			return err
		}
		if err := relabel(ctx, tx, pki.KindHost, r.ID); err != nil {
			return err
		}
		if err := s.rec.RecordTx(ctx, tx, audit.Entry{Action: auditHeld, Outcome: audit.OutcomeFailure, Actor: &audit.System,
			Target: audit.Target{Type: pki.KindHost, ID: r.ID, Name: r.Name}, Details: map[string]any{
				"held": agentPins(pinned), "known": []map[string]any{knownDetails(Known{Fingerprint: r.Fingerprint, Kind: m.kind, ID: m.id,
					Name: m.name, ByAdmin: m.byAdmin}, enrolledBy(ctx, tx, m))}}}); err != nil {
			return err
		}
		s.changed(tx, pki.Identity{Kind: pki.KindHost, ID: r.ID})
	}
	return nil
}

// agentPins are the fingerprints of the keys pinned on an agent's word.
func agentPins(pinned []Key) []string {
	out := []string{}
	for _, k := range pinned {
		if k.DecidedBy == SourceAgent {
			out = append(out, k.Fingerprint)
		}
	}
	return out
}

// enrolledBy is the username of who registered or enrolled the host m,
// or owns the server, "" when they are gone.
func enrolledBy(ctx context.Context, tx *sql.Tx, m machine) string {
	var name string
	_ = tx.QueryRowContext(ctx, `SELECT username FROM users WHERE id = (SELECT coalesce(agent_enrolled_by, enrolled_by) FROM hosts WHERE id = ?)`, m.id).Scan(&name)
	return name
}

func knownDetails(k Known, by string) map[string]any {
	d := map[string]any{"fingerprint": k.Fingerprint, "type": k.Kind, "id": k.ID, "name": k.Name, "by_admin": k.ByAdmin}
	if by != "" {
		d["by"] = by
	}
	return d
}

func allDetails(ks []Known) []map[string]any {
	out := make([]map[string]any, len(ks))
	for i, k := range ks {
		out[i] = knownDetails(k, k.By)
	}
	return out
}

// relabel sets whether a machine's waiting keys are pending, as nothing is
// pinned for it, or changed.
func relabel(ctx context.Context, tx *sql.Tx, kind, id string) error {
	_, err := tx.ExecContext(ctx, `UPDATE host_keys SET state = CASE WHEN EXISTS (SELECT 1 FROM host_keys p WHERE p.target_kind = ?1
		AND p.target_id = ?2 AND p.state = 'pinned') THEN 'changed' ELSE 'pending' END
		WHERE target_kind = ?1 AND target_id = ?2 AND state IN ('pending', 'changed')`, kind, id)
	return err
}

// OnChange registers fn to be called after the keys pinned for a machine
// changed, once that is stored, on a goroutine of its own. Call it before
// serving.
func (s *Service) OnChange(fn func(id pki.Identity)) { s.onChange = append(s.onChange, fn) }

// changed calls the OnChange functions once tx commits.
func (s *Service) changed(tx *sql.Tx, id pki.Identity) {
	s.st.AfterCommit(tx, func() {
		fns := s.onChange
		go func() {
			for _, fn := range fns {
				fn(id)
			}
		}()
	})
}

// Held reports whether the key with the fingerprint, which the gateway
// took from the machine as pinned, waits for an admin's decision now:
// another machine has it, so an open connection may not go to where it
// should. A key that was replaced meanwhile isn't held, and connections
// made with it go on.
func (s *Service) Held(ctx context.Context, id pki.Identity, fingerprint string) (bool, error) {
	var n int
	err := s.st.ReadDB().QueryRowContext(ctx, `SELECT count(*) FROM host_keys WHERE target_kind = ? AND target_id = ? AND fingerprint = ?
		AND state IN ('pending', 'changed')`, id.Kind, id.ID, fingerprint).Scan(&n)
	return n > 0, err
}
