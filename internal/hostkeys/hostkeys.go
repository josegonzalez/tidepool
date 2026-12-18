// Package hostkeys pins the SSH host keys of the servers the gateway
// connects to and checks the key each one presents (PRD §7.11.7).
//
// A server's agent reports its sshd host keys over its mTLS channel, at
// bootstrap and whenever they change, and the reported set replaces the
// pinned one, audited as host_key.update. The gateway's hop checks the
// key the server's sshd presents against the pinned keys: a key that
// equals one of them passes; any other is refused before the gateway
// presents its certificate, recorded (pending when nothing is pinned,
// changed otherwise), audited once as host_key.mismatch and shown on
// "Needs attention" until an admin accepts it (host_key.accept) or
// dismisses it (host_key.dismiss).
package hostkeys

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/pki"
	"github.com/josegonzalez/tidepool/internal/store"
)

// States of a key.
const (
	StatePinned  = "pinned"
	StatePending = "pending"
	StateChanged = "changed"
	StateRetired = "retired"
)

// Sources of a key.
const (
	SourceAgent    = "agent"
	SourceFirstUse = "first_use"
)

// Limits.
const (
	// MaxReported is the most keys one report may name.
	MaxReported = 16
	// MaxOpen is the most pending or changed keys kept for one machine,
	// so a machine in the middle presenting a new key on each
	// connection can't fill the table; past it, connections are still
	// refused, and only logged.
	MaxOpen = 8
	// ListLimit is the most keys Attention answers.
	ListLimit = 500
	// MaxRetired is the most retired keys kept for one machine, the
	// newest; older ones are deleted, so an agent reporting new keys
	// over and over can't fill the table.
	MaxRetired = 32
	// ReportInterval is how often an agent's report may change a
	// machine's pinned keys. A change sooner is ignored, and the agent
	// sends its keys again later (§7.11.7), so the changes an agent can
	// make, and their audit entries, stay few.
	ReportInterval = time.Minute
)

// Audit actions.
const (
	auditUpdate   = "host_key.update"
	auditMismatch = "host_key.mismatch"
	auditAccept   = "host_key.accept"
	auditDismiss  = "host_key.dismiss"
)

// Errors.
var (
	// ErrNotFound means no such key, or not of that machine.
	ErrNotFound = errors.New("hostkeys: no such key")
	// ErrState means the key isn't pending or changed, so there is
	// nothing to decide.
	ErrState = errors.New("hostkeys: the key isn't waiting for a decision")
	// ErrBadReport means an agent's report breaks the rules.
	ErrBadReport = errors.New("hostkeys: the report isn't valid")
)

// Mismatch is a key a machine presented that isn't pinned. The gateway
// refuses the connection with it.
type Mismatch struct {
	// Pending says nothing was pinned for the machine.
	Pending bool
	// Fingerprint is the presented key's SHA256 fingerprint.
	Fingerprint string
}

func (m *Mismatch) Error() string {
	if m.Pending {
		return "hostkeys: the machine presented " + m.Fingerprint + " and has no pinned key"
	}
	return "hostkeys: the machine presented " + m.Fingerprint + ", which doesn't match its pinned keys"
}

// Key is a key of a machine.
type Key struct {
	ID          string
	TargetKind  string
	TargetID    string
	Algorithm   string
	PublicKey   string
	Fingerprint string
	Source      string
	State       string
	SeenAt      time.Time
	DecidedBy   string
	DecidedAt   *time.Time
}

// Options configures a Service.
type Options struct {
	Store    *store.Store
	Recorder *audit.Recorder
	// Version is the control server's version: agents report their keys
	// only to a control server of their own version.
	Version string
	Clock   clock.Clock
	Logger  *slog.Logger
}

// Service pins and checks host keys.
type Service struct {
	st      *store.Store
	rec     *audit.Recorder
	version string
	clock   clock.Clock
	log     *slog.Logger
}

// New returns a Service.
func New(o Options) *Service {
	s := &Service{st: o.Store, rec: o.Recorder, version: o.Version, clock: o.Clock, log: o.Logger}
	if s.clock == nil {
		s.clock = clock.New()
	}
	if s.log == nil {
		s.log = slog.Default()
	}
	return s
}

// keyTypes are the host key types Tidepool pins, in the order the hop
// prefers them, with the signature algorithms each offers.
type keyType struct {
	typ  string
	algs []string
}

var keyTypes = []keyType{
	{ssh.KeyAlgoED25519, []string{ssh.KeyAlgoED25519}},
	{ssh.KeyAlgoECDSA256, []string{ssh.KeyAlgoECDSA256}},
	{ssh.KeyAlgoECDSA384, []string{ssh.KeyAlgoECDSA384}},
	{ssh.KeyAlgoECDSA521, []string{ssh.KeyAlgoECDSA521}},
	{ssh.KeyAlgoRSA, []string{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256}},
}

// Supported reports whether Tidepool pins keys of the type.
func Supported(typ string) bool {
	return slices.ContainsFunc(keyTypes, func(k keyType) bool { return k.typ == typ })
}

// Fingerprint is key's SHA256 fingerprint in OpenSSH's form.
func Fingerprint(key ssh.PublicKey) string { return ssh.FingerprintSHA256(key) }

// authorized is key in authorized_keys form, without a newline.
func authorized(key ssh.PublicKey) string {
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key)))
}

func newID() string { return strings.ToLower(rand.Text()) }

const keyColumns = `id, target_kind, target_id, algorithm, public_key, fingerprint, source, state, seen_at,
	coalesce(decided_by, ''), decided_at`

type scanner interface{ Scan(dest ...any) error }

func scanKey(r scanner) (Key, error) {
	var k Key
	var decided sql.NullTime
	if err := r.Scan(&k.ID, &k.TargetKind, &k.TargetID, &k.Algorithm, &k.PublicKey, &k.Fingerprint, &k.Source, &k.State,
		&k.SeenAt, &k.DecidedBy, &decided); err != nil {
		return Key{}, err
	}
	if decided.Valid {
		t := decided.Time
		k.DecidedAt = &t
	}
	return k, nil
}

type querier interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

// keys reads a machine's keys in the states given, oldest first.
func keys(ctx context.Context, q querier, kind, id string, states ...string) ([]Key, error) {
	args := []any{kind, id}
	marks := make([]string, len(states))
	for i, st := range states {
		marks[i] = "?"
		args = append(args, st)
	}
	rows, err := q.QueryContext(ctx, `SELECT `+keyColumns+` FROM host_keys WHERE target_kind = ? AND target_id = ?
		AND state IN (`+strings.Join(marks, ", ")+`) ORDER BY seen_at, fingerprint`, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []Key
	for rows.Next() {
		k, err := scanKey(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	return out, rows.Err()
}

// parsed is a pinned key's wire form, for comparing.
func parsed(k Key) []byte {
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(k.PublicKey))
	if err != nil {
		return nil
	}
	return pub.Marshal()
}

// matches reports whether presented equals one of pinned, comparing
// every one in constant time.
func matches(pinned []Key, presented []byte) bool {
	found := 0
	for _, k := range pinned {
		found |= subtle.ConstantTimeCompare(parsed(k), presented)
	}
	return found == 1
}

func fingerprints(ks []Key) []string {
	out := make([]string, 0, len(ks))
	for _, k := range ks {
		out = append(out, k.Fingerprint)
	}
	return out
}

// Algorithms are the host key algorithms the hop offers the machine's
// sshd, in order: those of its pinned keys first, so a machine with
// several keys presents one Tidepool pinned, then the other types
// Tidepool pins. Certificates are never offered.
func (s *Service) Algorithms(ctx context.Context, id pki.Identity) ([]string, error) {
	pinned, err := keys(ctx, s.st.ReadDB(), id.Kind, id.ID, StatePinned)
	if err != nil {
		return nil, err
	}
	var first, rest []string
	for _, kt := range keyTypes {
		if slices.ContainsFunc(pinned, func(k Key) bool { return k.Algorithm == kt.typ }) {
			first = append(first, kt.algs...)
		} else {
			rest = append(rest, kt.algs...)
		}
	}
	return append(first, rest...), nil
}

// Check verifies the key a machine presented against its pinned keys. A
// key that isn't pinned is recorded and answered with a *Mismatch.
func (s *Service) Check(ctx context.Context, id pki.Identity, key ssh.PublicKey) error {
	if _, ok := key.(*ssh.Certificate); ok {
		// The hop never offers certificate algorithms.
		return &Mismatch{Fingerprint: Fingerprint(key.(*ssh.Certificate).Key)}
	}
	presented := key.Marshal()
	pinned, err := keys(ctx, s.st.ReadDB(), id.Kind, id.ID, StatePinned)
	if err != nil {
		return err
	}
	if matches(pinned, presented) {
		return nil
	}
	return s.mismatch(ctx, id, key)
}

// mismatch records a presented key that isn't pinned, checking again in
// the write transaction, since the agent may have reported it meanwhile.
func (s *Service) mismatch(ctx context.Context, id pki.Identity, key ssh.PublicKey) error {
	ctx = context.WithoutCancel(ctx)
	fp := Fingerprint(key)
	now := s.clock.Now().UTC()
	var result error
	err := s.st.Tx(ctx, func(tx *sql.Tx) error {
		pinned, err := keys(ctx, tx, id.Kind, id.ID, StatePinned)
		if err != nil {
			return err
		}
		if matches(pinned, key.Marshal()) {
			result = nil
			return nil
		}
		state := StateChanged
		if len(pinned) == 0 {
			state = StatePending
		}
		result = &Mismatch{Pending: state == StatePending, Fingerprint: fp}
		var rowID, was string
		err = tx.QueryRowContext(ctx, `SELECT id, state FROM host_keys WHERE target_kind = ? AND target_id = ? AND fingerprint = ?`,
			id.Kind, id.ID, fp).Scan(&rowID, &was)
		if err == nil && was != StateRetired {
			// Seen before: only when it was last seen changes.
			_, err = tx.ExecContext(ctx, `UPDATE host_keys SET seen_at = ?, state = ? WHERE id = ?`, now, state, rowID)
			return err
		}
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		// A key that waits again, new or retired before, counts against
		// the machine's waiting keys.
		var open int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM host_keys WHERE target_kind = ? AND target_id = ?
			AND state IN (?, ?)`, id.Kind, id.ID, StatePending, StateChanged).Scan(&open); err != nil {
			return err
		}
		if open >= MaxOpen {
			s.log.Warn("hostkeys: not recording another presented key; the machine has too many waiting", slog.String("target", id.String()),
				slog.String("fingerprint", fp))
			return nil
		}
		if rowID != "" {
			_, err = tx.ExecContext(ctx, `UPDATE host_keys SET seen_at = ?, state = ?, source = ?, decided_by = NULL,
				decided_at = NULL WHERE id = ?`, now, state, SourceFirstUse, rowID)
		} else {
			_, err = tx.ExecContext(ctx, `INSERT INTO host_keys (id, target_kind, target_id, algorithm, public_key, fingerprint, source,
				state, seen_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`, newID(), id.Kind, id.ID, key.Type(), authorized(key), fp,
				SourceFirstUse, state, now)
		}
		if err != nil {
			return err
		}
		return s.rec.RecordTx(ctx, tx, audit.Entry{Action: auditMismatch, Outcome: audit.OutcomeFailure, Code: state,
			Actor: &audit.System, Target: audit.Target{Type: id.Kind, ID: id.ID},
			Details: map[string]any{"presented": fp, "algorithm": key.Type(), "pinned": fingerprints(pinned), "state": state}})
	})
	if err != nil {
		return err
	}
	if result != nil {
		s.log.Warn("hostkeys: a machine presented a host key that isn't pinned", slog.String("target", id.String()),
			slog.String("fingerprint", fp))
	}
	return result
}

// Report takes the host keys a machine's agent reported, in
// authorized_keys form, as its pinned keys: a set that differs from the
// pinned one replaces it, audited as host_key.update with the agent as
// actor. A waiting key the report names is pinned; a pending one it
// doesn't name becomes changed, since something is pinned now. A report
// for a server that is terminated is ignored.
func (s *Service) Report(ctx context.Context, id pki.Identity, reported []string) error {
	if len(reported) == 0 || len(reported) > MaxReported {
		return fmt.Errorf("%w: a report names 1 to %d keys", ErrBadReport, MaxReported)
	}
	byFP := map[string]ssh.PublicKey{}
	for _, line := range reported {
		pub, _, _, rest, err := ssh.ParseAuthorizedKey([]byte(line))
		if err != nil || len(bytes.TrimSpace(rest)) > 0 {
			return fmt.Errorf("%w: a key isn't one authorized_keys line", ErrBadReport)
		}
		if !Supported(pub.Type()) {
			return fmt.Errorf("%w: keys of type %q aren't pinned", ErrBadReport, pub.Type())
		}
		byFP[Fingerprint(pub)] = pub
	}
	newFPs := make([]string, 0, len(byFP))
	for fp := range byFP {
		newFPs = append(newFPs, fp)
	}
	slices.Sort(newFPs)
	// The agent sends its keys again now and then, unchanged: that is
	// answered from a read, with no write.
	pinned, err := keys(ctx, s.st.ReadDB(), id.Kind, id.ID, StatePinned)
	if err != nil {
		return err
	}
	if sameSet(pinned, newFPs) {
		return nil
	}
	now := s.clock.Now().UTC()
	actor := audit.Actor{Kind: audit.KindAgent, ID: id.ID, Name: id.String()}
	ctx = audit.WithActor(context.WithoutCancel(ctx), actor)
	return s.st.Tx(ctx, func(tx *sql.Tx) error {
		// Only a live server's agent pins keys: a report for an id no
		// server has, or a terminated one's, is ignored.
		var terminated sql.NullTime
		err := tx.QueryRowContext(ctx, `SELECT terminated_at FROM vms WHERE id = ?`, id.ID).Scan(&terminated)
		switch {
		case errors.Is(err, sql.ErrNoRows) || err == nil && terminated.Valid:
			return nil
		case err != nil:
			return err
		}
		pinned, err := keys(ctx, tx, id.Kind, id.ID, StatePinned)
		if err != nil {
			return err
		}
		if sameSet(pinned, newFPs) {
			return nil
		}
		old := fingerprints(pinned)
		slices.Sort(old)
		// A change within ReportInterval of the agent's last is ignored;
		// the agent's next resend makes it.
		var last sql.NullTime
		err = tx.QueryRowContext(ctx, `SELECT decided_at FROM host_keys WHERE target_kind = ? AND target_id = ? AND decided_by = ?
			ORDER BY decided_at DESC LIMIT 1`, id.Kind, id.ID, SourceAgent).Scan(&last)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if last.Valid && len(pinned) > 0 && now.Before(last.Time.Add(ReportInterval)) {
			s.log.Info("hostkeys: an agent changed its host keys again too soon; waiting for its next report",
				slog.String("target", id.String()))
			return nil
		}
		for _, k := range pinned {
			if _, ok := byFP[k.Fingerprint]; ok {
				continue
			}
			if _, err := tx.ExecContext(ctx, `UPDATE host_keys SET state = ?, decided_by = ?, decided_at = ? WHERE id = ?`,
				StateRetired, SourceAgent, now, k.ID); err != nil {
				return err
			}
		}
		for _, fp := range newFPs {
			pub := byFP[fp]
			if _, err := tx.ExecContext(ctx, `INSERT INTO host_keys (id, target_kind, target_id, algorithm, public_key, fingerprint,
				source, state, seen_at, decided_by, decided_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
				ON CONFLICT (target_kind, target_id, fingerprint) DO UPDATE SET source = excluded.source, state = excluded.state,
				seen_at = excluded.seen_at, decided_by = excluded.decided_by, decided_at = excluded.decided_at`,
				newID(), id.Kind, id.ID, pub.Type(), authorized(pub), fp, SourceAgent, StatePinned, now, SourceAgent, now); err != nil {
				return err
			}
		}
		if _, err := tx.ExecContext(ctx, `UPDATE host_keys SET state = ? WHERE target_kind = ? AND target_id = ? AND state = ?`,
			StateChanged, id.Kind, id.ID, StatePending); err != nil {
			return err
		}
		if err := pruneRetired(ctx, tx, id.Kind, id.ID); err != nil {
			return err
		}
		return s.rec.RecordTx(ctx, tx, audit.Entry{Action: auditUpdate, Target: audit.Target{Type: id.Kind, ID: id.ID},
			Details: map[string]any{"old": old, "new": newFPs}})
	})
}

// sameSet reports whether the pinned keys are the fingerprints, sorted.
func sameSet(pinned []Key, fps []string) bool {
	old := fingerprints(pinned)
	slices.Sort(old)
	return slices.Equal(old, fps)
}

// pruneRetired deletes a machine's retired keys past the newest
// MaxRetired.
func pruneRetired(ctx context.Context, tx *sql.Tx, kind, id string) error {
	_, err := tx.ExecContext(ctx, `DELETE FROM host_keys WHERE id IN (SELECT id FROM host_keys WHERE target_kind = ?
		AND target_id = ? AND state = ? ORDER BY decided_at DESC, seen_at DESC, id LIMIT -1 OFFSET ?)`,
		kind, id, StateRetired, MaxRetired)
	return err
}

// List is a machine's keys that aren't retired: its pinned keys, then
// those waiting for a decision, oldest first.
func (s *Service) List(ctx context.Context, kind, id string) ([]Key, error) {
	pinned, err := keys(ctx, s.st.ReadDB(), kind, id, StatePinned)
	if err != nil {
		return nil, err
	}
	waiting, err := keys(ctx, s.st.ReadDB(), kind, id, StatePending, StateChanged)
	if err != nil {
		return nil, err
	}
	return append(pinned, waiting...), nil
}

// decide moves a waiting key of a machine, under the admin in ctx.
func (s *Service) decide(ctx context.Context, kind, id, keyID string, fn func(tx *sql.Tx, k Key, by string, now time.Time) error) (Key, error) {
	actor := audit.ActorFrom(ctx)
	now := s.clock.Now().UTC()
	var out Key
	err := s.st.Tx(ctx, func(tx *sql.Tx) error {
		k, err := scanKey(tx.QueryRowContext(ctx, `SELECT `+keyColumns+` FROM host_keys WHERE id = ? AND target_kind = ? AND target_id = ?`,
			keyID, kind, id))
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if k.State != StatePending && k.State != StateChanged {
			return ErrState
		}
		if err := fn(tx, k, actor.ID, now); err != nil {
			return err
		}
		if err := pruneRetired(ctx, tx, kind, id); err != nil {
			return err
		}
		out, err = scanKey(tx.QueryRowContext(ctx, `SELECT `+keyColumns+` FROM host_keys WHERE id = ?`, keyID))
		return err
	})
	return out, err
}

// Accept pins a key a machine presented that is waiting for a decision,
// in place of every key pinned before, which are retired: a machine
// whose key changed is no longer vouched for by its old keys. Audited as
// host_key.accept, naming the key and the keys it replaced.
func (s *Service) Accept(ctx context.Context, kind, id, keyID string) (Key, error) {
	return s.decide(ctx, kind, id, keyID, func(tx *sql.Tx, k Key, by string, now time.Time) error {
		pinned, err := keys(ctx, tx, kind, id, StatePinned)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE host_keys SET state = ?, decided_by = ?, decided_at = ? WHERE target_kind = ?
			AND target_id = ? AND state = ?`, StateRetired, by, now, kind, id, StatePinned); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE host_keys SET state = ?, decided_by = ?, decided_at = ? WHERE id = ?`,
			StatePinned, by, now, k.ID); err != nil {
			return err
		}
		return s.rec.RecordTx(ctx, tx, audit.Entry{Action: auditAccept, Target: audit.Target{Type: kind, ID: id},
			Details: map[string]any{"fingerprint": k.Fingerprint, "algorithm": k.Algorithm, "was": k.State,
				"replaced": fingerprints(pinned)}})
	})
}

// Dismiss drops a key a machine presented that is waiting for a
// decision without pinning it, as one an admin found was an attempt to
// stand in for the machine. Audited as host_key.dismiss.
func (s *Service) Dismiss(ctx context.Context, kind, id, keyID string) (Key, error) {
	return s.decide(ctx, kind, id, keyID, func(tx *sql.Tx, k Key, by string, now time.Time) error {
		if _, err := tx.ExecContext(ctx, `UPDATE host_keys SET state = ?, decided_by = ?, decided_at = ? WHERE id = ?`,
			StateRetired, by, now, k.ID); err != nil {
			return err
		}
		return s.rec.RecordTx(ctx, tx, audit.Entry{Action: auditDismiss, Target: audit.Target{Type: kind, ID: id},
			Details: map[string]any{"fingerprint": k.Fingerprint, "algorithm": k.Algorithm, "was": k.State}})
	})
}

// ForgetTx deletes every key of a machine, inside tx: for a server id an
// adopted instance takes over, whose agent joins afresh and reports its
// own keys.
func ForgetTx(ctx context.Context, tx *sql.Tx, kind, id string) error {
	_, err := tx.ExecContext(ctx, `DELETE FROM host_keys WHERE target_kind = ? AND target_id = ?`, kind, id)
	return err
}

// Waiting is a key waiting for an admin's decision, with its server.
type Waiting struct {
	Key
	// VMName and Owner name the server.
	VMName, Owner string
	// Pinned are the server's pinned fingerprints.
	Pinned []string
	// AgentVersion is the version the server's agent last said hello
	// with, empty when it never did, and AgentCurrent says it is the
	// control server's: an agent of another version doesn't report its
	// keys until it upgrades (§7.11.7).
	AgentVersion string
	AgentCurrent bool
}

// Attention is the keys waiting for a decision, of servers that aren't
// terminated, the oldest ListLimit, with their total.
func (s *Service) Attention(ctx context.Context) ([]Waiting, int, error) {
	const from = ` FROM host_keys k JOIN vms v ON k.target_kind = 'vm' AND v.id = k.target_id
		LEFT JOIN users u ON u.id = v.owner_id
		WHERE k.state IN ('pending', 'changed') AND v.terminated_at IS NULL`
	var total int
	if err := s.st.ReadDB().QueryRowContext(ctx, `SELECT count(*)`+from).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := s.st.ReadDB().QueryContext(ctx, `SELECT k.id, k.target_kind, k.target_id, k.algorithm, k.public_key, k.fingerprint,
		k.source, k.state, k.seen_at, coalesce(k.decided_by, ''), k.decided_at, v.name, coalesce(u.username, ''), coalesce(v.agent_version, '')`+from+`
		ORDER BY k.seen_at, k.id LIMIT ?`, ListLimit)
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = rows.Close() }()
	var out []Waiting
	for rows.Next() {
		var w Waiting
		var decided sql.NullTime
		if err := rows.Scan(&w.ID, &w.TargetKind, &w.TargetID, &w.Algorithm, &w.PublicKey, &w.Fingerprint, &w.Source, &w.State,
			&w.SeenAt, &w.DecidedBy, &decided, &w.VMName, &w.Owner, &w.AgentVersion); err != nil {
			return nil, 0, err
		}
		w.AgentCurrent = w.AgentVersion != "" && w.AgentVersion == s.version
		out = append(out, w)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	_ = rows.Close()
	for i := range out {
		pinned, err := keys(ctx, s.st.ReadDB(), out[i].TargetKind, out[i].TargetID, StatePinned)
		if err != nil {
			return nil, 0, err
		}
		out[i].Pinned = fingerprints(pinned)
	}
	return out, total, nil
}
