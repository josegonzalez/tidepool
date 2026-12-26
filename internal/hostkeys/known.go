package hostkeys

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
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
// every key Tidepool knows of another machine, and held back until an
// admin decides when one is known (PRD §7.11.7). A deregistered host counts
// too: its sshd may trust the SSH CA still.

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
	// Deregistered is set for a host that was deregistered.
	Deregistered bool
	// decided is set for a pinned key an admin accepted or pasted, rather
	// than one only the machine's agent reported.
	decided bool
}

// agentPinned reports whether the key is pinned for a host on its agent's
// word alone.
func (k Known) agentPinned() bool {
	return k.Kind == pki.KindHost && !k.Deregistered && k.State == StatePinned && !k.decided
}

// SharedError refuses to pin a host's keys because other machines have one
// of them, and the admin didn't confirm these machines.
type SharedError struct {
	// Known are the keys at the other machines, all of them.
	Known []Known
	// Sharing is what confirms them.
	Sharing string
}

// Names are the machines' names, each once, the first maxNames of them,
// with how many there are.
func (e *SharedError) Names() ([]string, int) {
	ms := machines(e.Known)
	var out []string
	for _, k := range ms[:min(len(ms), maxNames)] {
		out = append(out, k.Name)
	}
	return out, len(ms)
}

func (e *SharedError) Error() string {
	names, n := e.Names()
	return fmt.Sprintf("hostkeys: %d other machines have the key: %s", n, strings.Join(names, ", "))
}

// maxNames is the most machines a message names.
const maxNames = 5

// machines are the entries of ks with each machine once.
func machines(ks []Known) []Known {
	seen := map[pki.Identity]bool{}
	var out []Known
	for _, k := range ks {
		id := pki.Identity{Kind: k.Kind, ID: k.ID}
		if !seen[id] {
			seen[id] = true
			out = append(out, k)
		}
	}
	return out
}

// sharing names which machines have which of a host's keys, for an admin
// to confirm: it changes with any of them. It is "" when none has.
func sharing(ks []Known) string {
	if len(ks) == 0 {
		return ""
	}
	var all []string
	for _, k := range ks {
		all = append(all, k.Kind+" "+k.ID+" "+k.Fingerprint)
	}
	slices.Sort(all)
	sum := sha256.Sum256([]byte(strings.Join(all, "\n")))
	return hex.EncodeToString(sum[:16])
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
func live(ctx context.Context, tx querier, id pki.Identity) (machine, bool, error) {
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

// known returns what Tidepool knows of the keys at machines other than the
// one with kind and id, in any state.
func known(ctx context.Context, q querier, kind, id string, fps []string) ([]Known, error) {
	byFP, err := knownKeys(ctx, q, fps)
	var out []Known
	for _, fp := range slices.Sorted(maps.Keys(byFP)) {
		out = append(out, others(byFP[fp], kind, id)...)
	}
	return out, err
}

// others are the entries of ks but the machine's own.
func others(ks []Known, kind, id string) []Known {
	return slices.DeleteFunc(slices.Clone(ks), func(k Known) bool { return k.Kind == kind && k.ID == id })
}

// knownKeys returns which machines have each of the keys, by fingerprint:
// servers that aren't terminated, and hosts, deregistered ones too.
func knownKeys(ctx context.Context, q querier, fps []string) (map[string][]Known, error) {
	if len(fps) == 0 {
		return nil, nil
	}
	args := []any{SourceAgent}
	for _, fp := range fps {
		args = append(args, fp)
	}
	rows, err := q.QueryContext(ctx, `SELECT k.fingerprint, k.state, k.target_kind, k.target_id, coalesce(h.name, v.name),
		coalesce(u.username, ''), coalesce(h.enrolled_by_admin, 0), h.deregistered_at IS NOT NULL,
		k.state = 'pinned' AND coalesce(k.decided_by, '') <> ?1
		FROM host_keys k
		LEFT JOIN hosts h ON k.target_kind = 'host' AND h.id = k.target_id
		LEFT JOIN vms v ON k.target_kind = 'vm' AND v.id = k.target_id AND v.terminated_at IS NULL
		LEFT JOIN users u ON u.id = coalesce(h.agent_enrolled_by, h.enrolled_by, v.owner_id)
		WHERE coalesce(h.id, v.id) IS NOT NULL
		AND k.fingerprint IN (?`+strings.Repeat(", ?", len(fps)-1)+`) ORDER BY k.target_kind, 5, k.target_id`, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := map[string][]Known{}
	for rows.Next() {
		var k Known
		if err := rows.Scan(&k.Fingerprint, &k.State, &k.Kind, &k.ID, &k.Name, &k.By, &k.ByAdmin, &k.Deregistered, &k.decided); err != nil {
			return nil, err
		}
		out[k.Fingerprint] = append(out[k.Fingerprint], k)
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
// be the admin who enrolled it. A deregistered host may be the machine the
// key belongs to, still trusting the SSH CA, so it ranks as a live one,
// but has nothing left to lose. A server never loses its keys: a certificate for one is
// of no use anywhere else (vms.Principal).
func judge(m machine, others []Known) (hold bool, rivals []Known) {
	for _, k := range others {
		switch {
		case k.Kind != pki.KindHost:
			hold = hold || !m.byAdmin
		case k.decided:
			hold = true
		case k.Deregistered:
			hold = hold || !m.byAdmin || k.ByAdmin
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

// speaking are the entries of ks that count when a host reports the keys,
// of which it has those of pinned pinned already. A deregistered host counts
// only for a key that isn't: were it otherwise, whoever reports another
// host's key and then has their own deregistered would take that host's pin.
// While its host was live it was judged already.
func speaking(ks []Known, pinned []Key) []Known {
	fps := fingerprints(pinned)
	return slices.DeleteFunc(ks, func(k Known) bool { return k.Deregistered && slices.Contains(fps, k.Fingerprint) })
}

// contest holds back the keys that agents reported for the rivals which
// have one pinned, because m has the key too. The rivals' open connections
// are checked again, and close (Service.Held), also those made with a key
// that a rival has replaced since: they may have gone to m all along.
func (s *Service) contest(ctx context.Context, tx *sql.Tx, m machine, rivals []Known, now time.Time) error {
	done := map[string]bool{}
	for _, r := range rivals {
		if r.Kind == pki.KindHost && !r.Deregistered && r.State != StatePinned {
			res, err := tx.ExecContext(ctx, `UPDATE host_keys SET contested = 1 WHERE target_kind = ? AND target_id = ?
				AND fingerprint = ? AND contested = 0`, pki.KindHost, r.ID, r.Fingerprint)
			if err != nil {
				return err
			}
			if n, _ := res.RowsAffected(); n > 0 {
				s.changed(tx, pki.Identity{Kind: pki.KindHost, ID: r.ID})
			}
			continue
		}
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
	if k.Deregistered {
		d["deregistered"] = true
	}
	if by != "" {
		d["by"] = by
	}
	return d
}

// maxDetails is the most machines an audit entry names.
const maxDetails = 50

func allDetails(ks []Known) []map[string]any {
	ks = ks[:min(len(ks), maxDetails)]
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

// Held reports whether an open connection may not go to where it should,
// for the key with the fingerprint, which the gateway took from the machine
// as pinned: the machine's agent reported it and it waits for an admin's
// decision now, or another machine turned out to have it after it was
// replaced here (contest). A key that was only replaced isn't held, though
// the machine presents it again, and connections made with it go on.
func (s *Service) Held(ctx context.Context, id pki.Identity, fingerprint string) (bool, error) {
	var n int
	err := s.st.ReadDB().QueryRowContext(ctx, `SELECT count(*) FROM host_keys WHERE target_kind = ? AND target_id = ? AND fingerprint = ?
		AND (state IN ('pending', 'changed') AND source = ? OR state <> 'pinned' AND contested)`, id.Kind, id.ID, fingerprint, SourceAgent).Scan(&n)
	return n > 0, err
}
