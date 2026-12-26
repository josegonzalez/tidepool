// Package hostkeys pins the SSH host keys of the servers and registered
// hosts the gateway connects to and checks the key each one presents (PRD
// §7.11.7).
//
// A machine's agent reports its sshd host keys over its mTLS channel, at
// bootstrap and whenever they change, and the reported set replaces the
// pinned one, audited as host_key.update. The gateway's hop checks the
// key the machine's sshd presents against the pinned keys: a key that
// equals one of them passes; any other is refused before the gateway
// presents its certificate, recorded (pending when nothing is pinned,
// changed otherwise), audited once as host_key.mismatch and shown on
// "Needs attention" until an admin accepts it (host_key.accept) or
// dismisses it (host_key.dismiss). An admin pastes the key of a host
// without an agent (host_key.pin). The keys a host's agent reports aren't
// pinned when another machine is known to have one of them
// (host_key.held, known.go).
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
	"maps"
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
	// SourcePasted is a key an admin pasted for an agentless host
	// (§7.35.1).
	SourcePasted = "pasted"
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
	// ListLimit is the most machines Attention answers.
	ListLimit = 100
	// MaxKnown is the most other machines named for one key.
	MaxKnown = 5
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
	// ErrKeysChanged means the keys that accepting one pins aren't those
	// the admin confirmed.
	ErrKeysChanged = errors.New("hostkeys: the host's keys changed since they were shown")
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
	// onChange are OnChange's functions.
	onChange []func(id pki.Identity)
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
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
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
			AND state IN (?, ?) AND source <> ?`, id.Kind, id.ID, StatePending, StateChanged, SourceAgent).Scan(&open); err != nil {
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
		m, ok, err := live(ctx, tx, id)
		if err != nil {
			return err
		}
		if ok && id.Kind == pki.KindHost {
			// The key is known for this host now, so one that another
			// host's agent reported as its own is looked at again.
			others, err := known(ctx, tx, id.Kind, id.ID, []string{fp})
			if err != nil {
				return err
			}
			_, rivals := judge(m, others)
			if err := s.contest(ctx, tx, m, rivals, now); err != nil {
				return err
			}
		}
		return s.rec.RecordTx(ctx, tx, audit.Entry{Action: auditMismatch, Outcome: audit.OutcomeFailure, Code: state,
			Actor: &audit.System, Target: m.target(),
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
// doesn't name becomes changed, since something is pinned now. When
// another machine is known to have one of the keys a registered host
// reports, or an admin dismissed one, none of them is pinned and all wait
// for an admin (judge), but for those an admin accepted before. A report
// for a machine that is gone, or for a host without an agent, is ignored.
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
	// The agent sends its keys again now and then, unchanged: that is
	// answered from a read, with no write.
	pinned, err := keys(ctx, s.st.ReadDB(), id.Kind, id.ID, StatePinned)
	if err != nil {
		return err
	}
	if sameSet(pinned, slices.Sorted(maps.Keys(byFP))) {
		if ok, err := settled(ctx, s.st.ReadDB(), id, pinned); err != nil || ok {
			return err
		}
	}
	actor := audit.Actor{Kind: audit.KindAgent, ID: id.ID, Name: id.String()}
	ctx = audit.WithActor(context.WithoutCancel(ctx), actor)
	return s.st.Tx(ctx, func(tx *sql.Tx) error { return s.reportTx(ctx, tx, id, byFP) })
}

// settled reports whether nothing speaks against the keys pinned for a
// machine: a host that was enrolled again keeps its keys, but whoever
// enrolled it now may count for less than before.
func settled(ctx context.Context, q querier, id pki.Identity, pinned []Key) (bool, error) {
	if id.Kind != pki.KindHost {
		return true, nil
	}
	m, _, err := live(ctx, q, id)
	if err != nil {
		return false, err
	}
	others, err := known(ctx, q, id.Kind, id.ID, agentPins(pinned))
	hold, rivals := judge(m, speaking(others, pinned))
	return !hold && !slices.ContainsFunc(rivals, Known.agentPinned), err
}

// reportTx is Report's change, with the reported keys by fingerprint.
func (s *Service) reportTx(ctx context.Context, tx *sql.Tx, id pki.Identity, byFP map[string]ssh.PublicKey) error {
	now := s.clock.Now().UTC()
	fps := slices.Sorted(maps.Keys(byFP))
	// Only a live machine's agent pins keys: a report for an id none has,
	// or a terminated server's, is ignored.
	m, ok, err := live(ctx, tx, id)
	if err != nil || !ok || m.agentless {
		return err
	}
	pinned, err := keys(ctx, tx, id.Kind, id.ID, StatePinned)
	if err != nil {
		return err
	}
	if sameSet(pinned, fps) && id.Kind != pki.KindHost {
		return nil
	}
	old := fingerprints(pinned)
	slices.Sort(old)
	// keep are the reported keys an admin accepted for the host, which
	// stay as they are.
	keep := map[string]bool{}
	var hold bool
	var others, rivals []Known
	if id.Kind == pki.KindHost {
		for _, k := range pinned {
			keep[k.Fingerprint] = byFP[k.Fingerprint] != nil && k.DecidedBy != SourceAgent
		}
		asked := slices.DeleteFunc(slices.Clone(fps), func(fp string) bool { return keep[fp] })
		if others, err = known(ctx, tx, id.Kind, id.ID, asked); err != nil {
			return err
		}
		others = speaking(others, pinned)
		hold, rivals = judge(m, others)
	}
	mine, err := agentKeys(ctx, tx, id)
	if err != nil {
		return err
	}
	for fp := range byFP {
		hold = hold || mine[fp].dismissed && !keep[fp]
	}
	if !hold && sameSet(pinned, fps) || hold && heldAlready(pinned, mine, fps, keep) {
		// Nothing changes here, but a host that was enrolled again may now
		// speak against another.
		return s.contest(ctx, tx, m, rivals, now)
	}
	// A change within ReportInterval of the agent's last is ignored;
	// the agent's next resend makes it.
	var last sql.NullTime
	err = tx.QueryRowContext(ctx, `SELECT decided_at FROM host_keys WHERE target_kind = ? AND target_id = ? AND decided_by = ?
		ORDER BY decided_at DESC LIMIT 1`, id.Kind, id.ID, SourceAgent).Scan(&last)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if last.Valid && (len(pinned) > 0 || id.Kind == pki.KindHost) && now.Before(last.Time.Add(ReportInterval)) {
		s.log.Info("hostkeys: an agent changed its host keys again too soon; waiting for its next report",
			slog.String("target", id.String()))
		return nil
	}
	// What the agent no longer reports isn't its machine's any more.
	for _, k := range pinned {
		if byFP[k.Fingerprint] == nil {
			mine[k.Fingerprint] = agentKey{waits: true}
		}
	}
	for fp, k := range mine {
		if byFP[fp] != nil || !k.waits {
			continue
		}
		if _, err := tx.ExecContext(ctx, `UPDATE host_keys SET state = ?, decided_by = ?, decided_at = ? WHERE target_kind = ?
			AND target_id = ? AND fingerprint = ?`, StateRetired, SourceAgent, now, id.Kind, id.ID, fp); err != nil {
			return err
		}
	}
	state := StatePinned
	if hold {
		state = StatePending
	}
	var set []string
	for _, fp := range fps {
		if keep[fp] || hold && mine[fp].dismissed {
			continue
		}
		set = append(set, fp)
		pub := byFP[fp]
		if _, err := tx.ExecContext(ctx, `INSERT INTO host_keys (id, target_kind, target_id, algorithm, public_key, fingerprint,
			source, state, seen_at, decided_by, decided_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT (target_kind, target_id, fingerprint) DO UPDATE SET source = excluded.source, state = excluded.state,
			seen_at = excluded.seen_at, decided_by = excluded.decided_by, decided_at = excluded.decided_at, contested = 0`,
			newID(), id.Kind, id.ID, pub.Type(), authorized(pub), fp, SourceAgent, state, now, SourceAgent, now); err != nil {
			return err
		}
	}
	if err := relabel(ctx, tx, id.Kind, id.ID); err != nil {
		return err
	}
	if err := s.contest(ctx, tx, m, rivals, now); err != nil {
		return err
	}
	if err := pruneRetired(ctx, tx, id.Kind, id.ID); err != nil {
		return err
	}
	s.changed(tx, id)
	if hold {
		return s.rec.RecordTx(ctx, tx, audit.Entry{Action: auditHeld, Outcome: audit.OutcomeFailure, Target: m.target(),
			Details: map[string]any{"old": old, "held": append([]string{}, set...), "known": allDetails(others)}})
	}
	return s.rec.RecordTx(ctx, tx, audit.Entry{Action: auditUpdate, Target: m.target(),
		Details: map[string]any{"old": old, "new": fps}})
}

// agentKey is a key of a machine that its agent reported, waiting for an
// admin, or that an admin dismissed when it did.
type agentKey struct{ waits, dismissed bool }

// agentKeys are a machine's keys of the kind agentKey says, by their
// fingerprints.
func agentKeys(ctx context.Context, tx *sql.Tx, id pki.Identity) (map[string]agentKey, error) {
	rows, err := tx.QueryContext(ctx, `SELECT fingerprint, source = ? AND state IN ('pending', 'changed'), dismissed FROM host_keys
		WHERE target_kind = ? AND target_id = ?`, SourceAgent, id.Kind, id.ID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := map[string]agentKey{}
	for rows.Next() {
		var fp string
		var k agentKey
		if err := rows.Scan(&fp, &k.waits, &k.dismissed); err != nil {
			return nil, err
		}
		if k.waits || k.dismissed {
			out[fp] = k
		}
	}
	return out, rows.Err()
}

// heldAlready reports whether a machine's keys are as a report that is
// held back leaves them: only the keys in keep are pinned, and the others
// of the report, and no more, wait or were dismissed.
func heldAlready(pinned []Key, mine map[string]agentKey, fps []string, keep map[string]bool) bool {
	for _, k := range pinned {
		if !keep[k.Fingerprint] {
			return false
		}
	}
	for _, fp := range fps {
		if !keep[fp] && !mine[fp].waits && !mine[fp].dismissed {
			return false
		}
	}
	for fp, k := range mine {
		if k.waits && !slices.Contains(fps, fp) {
			return false
		}
	}
	return true
}

// sameSet reports whether the pinned keys are the fingerprints, sorted.
func sameSet(pinned []Key, fps []string) bool {
	old := fingerprints(pinned)
	slices.Sort(old)
	return slices.Equal(old, fps)
}

// pruneRetired deletes a machine's retired keys past the newest
// MaxRetired, but for those an admin dismissed, which would be pinned from
// a report once forgotten.
func pruneRetired(ctx context.Context, tx *sql.Tx, kind, id string) error {
	_, err := tx.ExecContext(ctx, `DELETE FROM host_keys WHERE id IN (SELECT id FROM host_keys WHERE target_kind = ?
		AND target_id = ? AND state = ? AND NOT dismissed ORDER BY decided_at DESC, seen_at DESC, id LIMIT -1 OFFSET ?)`,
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

// decide moves a waiting key of a machine, under the admin in ctx, or with
// confirm one pinned for a registered host on its agent's word.
func (s *Service) decide(ctx context.Context, kind, id, keyID string, confirm bool, fn func(tx *sql.Tx, m machine, k Key, by string, now time.Time) error) (Key, error) {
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
		if k.State != StatePending && k.State != StateChanged && (!confirm || !k.agentPinned()) {
			return ErrState
		}
		// A key of a machine that is gone can still be decided.
		m, _, err := live(ctx, tx, pki.Identity{Kind: kind, ID: id})
		if err != nil {
			return err
		}
		if err := fn(tx, m, k, actor.ID, now); err != nil {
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

// Confirm is what an admin saw of a registered host's keys when they
// decided to accept them.
type Confirm struct {
	// Fingerprints are all the keys that are accepted at once.
	Fingerprints []string
	// Sharing confirms the other machines that have one of them
	// (Decision.Sharing), "" for none.
	Sharing string
}

// Accept pins a key a machine presented that is waiting for a decision,
// in place of every key pinned before, which are retired: a machine
// whose key changed is no longer vouched for by its old keys. Audited as
// host_key.accept, naming the key and the keys it replaced. A key that a
// host's agent reported and that was held back is pinned with the others
// the agent reported, beside those pinned already.
//
// For a host, c must be what is accepted: ErrKeysChanged when the keys are
// others, as when the agent reported one more meanwhile, and a *SharedError
// when other machines have one of them and c doesn't confirm exactly
// these. Whoever is root on one of the hosts can then reach the others with
// the logins Tidepool grants on the first. The admin vouches for the shared
// keys at every host that has them pinned.
//
// It also takes a key pinned for a host on its agent's word: the keys the
// agent reported stay pinned, as the admin's decision now, so no other
// host's report puts them on hold.
func (s *Service) Accept(ctx context.Context, kind, id, keyID string, c Confirm) (Key, error) {
	return s.decide(ctx, kind, id, keyID, true, func(tx *sql.Tx, m machine, k Key, by string, now time.Time) error {
		set, replaced := []Key{k}, []Key(nil)
		var err error
		if k.Source == SourceAgent {
			set, err = reportedKeys(ctx, tx, kind, id)
		} else {
			replaced, err = keys(ctx, tx, kind, id, StatePinned)
		}
		if err != nil {
			return err
		}
		return s.acceptTx(ctx, tx, m, k, set, replaced, c, by, now)
	})
}

// AcceptReportedTx accepts, inside tx and as Accept does, the keys that a
// live registered host's agent reported and no admin decided on. It reports
// whether there were any; without, c must name none.
func (s *Service) AcceptReportedTx(ctx context.Context, tx *sql.Tx, id string, c Confirm) (bool, error) {
	set, err := reportedKeys(ctx, tx, pki.KindHost, id)
	if err != nil {
		return false, err
	}
	if len(set) == 0 {
		if len(c.Fingerprints) > 0 {
			return false, ErrKeysChanged
		}
		return false, nil
	}
	m, ok, err := live(ctx, tx, pki.Identity{Kind: pki.KindHost, ID: id})
	if err == nil && !ok {
		err = ErrNotFound
	}
	if err != nil {
		return false, err
	}
	return true, s.acceptTx(ctx, tx, m, set[0], set, nil, c, audit.ActorFrom(ctx).ID, s.clock.Now().UTC())
}

// acceptTx pins the keys in set for m under the admin by, in place of
// those replaced, once c confirms them for a host. k names the decision.
func (s *Service) acceptTx(ctx context.Context, tx *sql.Tx, m machine, k Key, set, replaced []Key, c Confirm, by string, now time.Time) error {
	kind, id := m.kind, m.id
	var also []Known
	if kind == pki.KindHost {
		confirmed := slices.Compact(slices.Sorted(slices.Values(c.Fingerprints)))
		if !sameSet(set, confirmed) {
			return ErrKeysChanged
		}
		var err error
		if also, err = known(ctx, tx, kind, id, confirmed); err != nil {
			return err
		}
		if code := sharing(also); code != c.Sharing {
			return &SharedError{Known: also, Sharing: code}
		}
	}
	for _, r := range replaced {
		if err := setState(ctx, tx, r.ID, StateRetired, by, now); err != nil {
			return err
		}
	}
	for _, a := range set {
		if err := setState(ctx, tx, a.ID, StatePinned, by, now); err != nil {
			return err
		}
	}
	for _, a := range also {
		if !a.agentPinned() {
			continue
		}
		if _, err := tx.ExecContext(ctx, `UPDATE host_keys SET decided_by = ?, decided_at = ? WHERE target_kind = ? AND target_id = ?
			AND fingerprint = ?`, by, now, a.Kind, a.ID, a.Fingerprint); err != nil {
			return err
		}
	}
	if err := relabel(ctx, tx, kind, id); err != nil {
		return err
	}
	s.changed(tx, pki.Identity{Kind: kind, ID: id})
	d := map[string]any{"fingerprint": k.Fingerprint, "algorithm": k.Algorithm, "was": k.State, "replaced": fingerprints(replaced)}
	if len(set) > 1 {
		d["accepted"] = fingerprints(set)
	}
	SharedDetails(d, also)
	return s.rec.RecordTx(ctx, tx, audit.Entry{Action: auditAccept, Target: m.target(), Details: d})
}

// SharedDetails adds the other machines an admin confirmed to the details
// of an audit entry.
func SharedDetails(d map[string]any, also []Known) {
	if len(also) > 0 {
		d["shared_with"], d["shared_total"] = allDetails(also), len(machines(also))
	}
}

// agentPinned reports whether the key is pinned for a registered host on
// its agent's word alone.
func (k Key) agentPinned() bool {
	return k.TargetKind == pki.KindHost && k.State == StatePinned && k.DecidedBy == SourceAgent
}

// reportedKeys are the keys a machine's agent reported that no admin
// decided on: those that wait, and a registered host's pinned ones.
func reportedKeys(ctx context.Context, tx *sql.Tx, kind, id string) ([]Key, error) {
	ks, err := keys(ctx, tx, kind, id, StatePending, StateChanged, StatePinned)
	return slices.DeleteFunc(ks, func(k Key) bool { return k.Source != SourceAgent || k.State == StatePinned && !k.agentPinned() }), err
}

// heldKeys are the keys a machine's agent reported that wait for an admin.
func heldKeys(ctx context.Context, tx *sql.Tx, kind, id string) ([]Key, error) {
	ks, err := keys(ctx, tx, kind, id, StatePending, StateChanged)
	return slices.DeleteFunc(ks, func(k Key) bool { return k.Source != SourceAgent }), err
}

func setState(ctx context.Context, tx *sql.Tx, keyID, state, by string, now time.Time) error {
	_, err := tx.ExecContext(ctx, `UPDATE host_keys SET state = ?, decided_by = ?, decided_at = ?,
		dismissed = dismissed AND ?1 <> 'pinned', contested = contested AND ?1 <> 'pinned' WHERE id = ?`, state, by, now, keyID)
	return err
}

// Dismiss drops a key a machine presented that is waiting for a
// decision without pinning it, as one an admin found was an attempt to
// stand in for the machine. Audited as host_key.dismiss. A key a host's
// agent reported is dismissed with the others it reported, and its reports
// don't pin them again.
func (s *Service) Dismiss(ctx context.Context, kind, id, keyID string) (Key, error) {
	return s.dismiss(ctx, kind, id, keyID, nil)
}

// DismissShown is Dismiss for an admin who saw the keys with the
// fingerprints: ErrKeysChanged when it would dismiss another, as one the
// agent reported meanwhile.
func (s *Service) DismissShown(ctx context.Context, kind, id, keyID string, fingerprints []string) (Key, error) {
	return s.dismiss(ctx, kind, id, keyID, append([]string{}, fingerprints...))
}

// dismiss is Dismiss, for the keys in shown alone unless it is nil.
func (s *Service) dismiss(ctx context.Context, kind, id, keyID string, shown []string) (Key, error) {
	return s.decide(ctx, kind, id, keyID, false, func(tx *sql.Tx, m machine, k Key, by string, now time.Time) error {
		set := []Key{k}
		if k.Source == SourceAgent {
			var err error
			if set, err = heldKeys(ctx, tx, kind, id); err != nil {
				return err
			}
		}
		if shown != nil && slices.ContainsFunc(set, func(a Key) bool { return !slices.Contains(shown, a.Fingerprint) }) {
			return ErrKeysChanged
		}
		for _, a := range set {
			if err := setState(ctx, tx, a.ID, StateRetired, by, now); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `UPDATE host_keys SET dismissed = dismissed OR source = ? WHERE id = ?`, SourceAgent, a.ID); err != nil {
				return err
			}
		}
		d := map[string]any{"fingerprint": k.Fingerprint, "algorithm": k.Algorithm, "was": k.State}
		if len(set) > 1 {
			d["dismissed"] = fingerprints(set)
		}
		return s.rec.RecordTx(ctx, tx, audit.Entry{Action: auditDismiss, Target: m.target(), Details: d})
	})
}

// ForgetTx deletes every key of a machine, inside tx: for a server id an
// adopted instance takes over, whose agent joins afresh and reports its
// own keys.
func ForgetTx(ctx context.Context, tx *sql.Tx, kind, id string) error {
	_, err := tx.ExecContext(ctx, `DELETE FROM host_keys WHERE target_kind = ? AND target_id = ?`, kind, id)
	return err
}

// Decision is what an admin decides about a machine's keys at once: a key
// it presented, or all those a registered host's agent reported.
type Decision struct {
	// Key names the decision, and Keys are all that accepting it pins.
	Key  Key
	Keys []Key
	// Known are the other machines that have one of Keys, at most MaxKnown
	// for each, and Totals how many have each, by fingerprint.
	Known  []Known
	Totals map[string]int
	// Sharing confirms these machines (Confirm), "" for none.
	Sharing string
}

// At are the other machines in Known that have the key.
func (d Decision) At(fingerprint string) []Known {
	return slices.DeleteFunc(slices.Clone(d.Known), func(k Known) bool { return k.Fingerprint != fingerprint })
}

// Waits reports whether one of the keys waits for the decision, rather than
// all being pinned on the agent's word.
func (d Decision) Waits() bool {
	return slices.ContainsFunc(d.Keys, func(k Key) bool { return k.State != StatePinned })
}

// decisions are the decisions about a machine's keys ks, those pinned and
// waiting. byFP is where each key is known.
func decisions(kind, id string, ks []Key, byFP map[string][]Known) []Decision {
	var out []Decision
	var reported []Key
	for _, k := range ks {
		switch {
		case k.State == StatePinned && !k.agentPinned():
		case k.Source == SourceAgent:
			reported = append(reported, k)
		default:
			out = append(out, Decision{Key: k, Keys: []Key{k}})
		}
	}
	if len(reported) > 0 {
		out = slices.Insert(out, 0, Decision{Key: reported[0], Keys: reported})
	}
	if kind != pki.KindHost {
		return out
	}
	for i := range out {
		d := &out[i]
		var all []Known
		d.Totals = map[string]int{}
		for _, k := range d.Keys {
			at := others(byFP[k.Fingerprint], kind, id)
			all = append(all, at...)
			d.Totals[k.Fingerprint] = len(at)
			d.Known = append(d.Known, at[:min(len(at), MaxKnown)]...)
		}
		d.Sharing = sharing(all)
	}
	return out
}

// Decisions are what an admin can decide about a registered host's keys:
// those that wait, and those pinned on its agent's word, which accepting
// protects (Accept).
func (s *Service) Decisions(ctx context.Context, id string) ([]Decision, error) {
	q := s.st.ReadDB()
	ks, err := keys(ctx, q, pki.KindHost, id, StatePinned, StatePending, StateChanged)
	if err != nil {
		return nil, err
	}
	byFP, err := knownKeys(ctx, q, fingerprints(ks))
	return decisions(pki.KindHost, id, ks, byFP), err
}

// Waiting is a machine with keys that wait for an admin's decision.
type Waiting struct {
	TargetKind, TargetID string
	// Name is the server's or host's name, and Owner the username of the
	// server's owner or of who registered or enrolled the host, as an
	// admin when ByAdmin is set.
	Name, Owner string
	ByAdmin     bool
	// Agentless is set for a host without an agent, whose keys only an
	// admin decides about.
	Agentless bool
	// Pinned are the machine's pinned fingerprints.
	Pinned []string
	// Decisions are those to make: the one about the keys the host's agent
	// reported first, then one for each key the machine presented.
	Decisions []Decision
	// Dismissed is set when an admin dismissed a key the host's agent
	// reported, which can hold back the others (Report).
	Dismissed bool
	// AgentVersion is the version the machine's agent last said hello
	// with, empty when it never did, and AgentCurrent says it is the
	// control server's: an agent of another version doesn't report its
	// keys until it upgrades (§7.11.7).
	AgentVersion string
	AgentCurrent bool
}

// Attention is the machines with keys waiting for a decision, servers that
// aren't terminated and hosts that aren't deregistered, at most ListLimit,
// with their total. Those whose key changed come first, and among them, and
// the rest, each owner's oldest before anyone's second, so the hosts of one
// user can't push another's off the list.
func (s *Service) Attention(ctx context.Context) ([]Waiting, int, error) {
	const from = ` FROM (SELECT target_kind, target_id, max(state = 'changed') AS changed, min(seen_at) AS seen FROM host_keys
			WHERE state IN ('pending', 'changed') GROUP BY target_kind, target_id) k
		LEFT JOIN vms v ON k.target_kind = 'vm' AND v.id = k.target_id AND v.terminated_at IS NULL
		LEFT JOIN hosts h ON k.target_kind = 'host' AND h.id = k.target_id AND h.deregistered_at IS NULL
		LEFT JOIN users u ON u.id = coalesce(h.agent_enrolled_by, h.enrolled_by, v.owner_id)
		WHERE coalesce(h.id, v.id) IS NOT NULL`
	q := s.st.ReadDB()
	var total int
	if err := q.QueryRowContext(ctx, `SELECT count(*)`+from).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := q.QueryContext(ctx, `SELECT k.target_kind, k.target_id, coalesce(h.name, v.name), coalesce(u.username, ''),
		coalesce(h.enrolled_by_admin, 0), coalesce(h.mode, '') = 'agentless', coalesce(h.agent_version, v.agent_version, '')`+from+`
		ORDER BY k.changed DESC, row_number() OVER (PARTITION BY k.changed, coalesce(h.agent_enrolled_by, h.enrolled_by, v.owner_id)
			ORDER BY k.seen, k.target_id), k.seen, k.target_id LIMIT ?`, ListLimit)
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = rows.Close() }()
	var out []Waiting
	for rows.Next() {
		var w Waiting
		if err := rows.Scan(&w.TargetKind, &w.TargetID, &w.Name, &w.Owner, &w.ByAdmin, &w.Agentless, &w.AgentVersion); err != nil {
			return nil, 0, err
		}
		w.AgentCurrent = w.AgentVersion != "" && w.AgentVersion == s.version
		out = append(out, w)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	_ = rows.Close()
	// Each machine's keys are read once, and then where all of them are
	// known, also once.
	ks := make([][]Key, len(out))
	fps := map[string]bool{}
	for i := range out {
		w := &out[i]
		if ks[i], err = keys(ctx, q, w.TargetKind, w.TargetID, StatePinned, StatePending, StateChanged); err != nil {
			return nil, 0, err
		}
		if err := q.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM host_keys WHERE target_kind = ? AND target_id = ? AND dismissed)`,
			w.TargetKind, w.TargetID).Scan(&w.Dismissed); err != nil {
			return nil, 0, err
		}
		for _, k := range ks[i] {
			fps[k.Fingerprint] = true
		}
	}
	byFP, err := knownKeys(ctx, q, slices.Sorted(maps.Keys(fps)))
	if err != nil {
		return nil, 0, err
	}
	for i := range out {
		w := &out[i]
		w.Pinned = pinned(ks[i])
		// Pinned keys an admin could accept don't need attention.
		w.Decisions = slices.DeleteFunc(decisions(w.TargetKind, w.TargetID, ks[i], byFP), func(d Decision) bool { return !d.Waits() })
	}
	return out, total, nil
}

// OfHost is a live registered host's keys as Attention has them, whether
// or not one waits, with every decision an admin can make (Decisions).
func (s *Service) OfHost(ctx context.Context, id string) (Waiting, error) {
	w := Waiting{TargetKind: pki.KindHost, TargetID: id}
	q := s.st.ReadDB()
	err := q.QueryRowContext(ctx, `SELECT h.name, coalesce(u.username, ''), h.enrolled_by_admin, h.mode = 'agentless', coalesce(h.agent_version, ''),
		EXISTS (SELECT 1 FROM host_keys WHERE target_kind = ? AND target_id = h.id AND dismissed)
		FROM hosts h LEFT JOIN users u ON u.id = coalesce(h.agent_enrolled_by, h.enrolled_by) WHERE h.id = ? AND h.deregistered_at IS NULL`,
		pki.KindHost, id).Scan(&w.Name, &w.Owner, &w.ByAdmin, &w.Agentless, &w.AgentVersion, &w.Dismissed)
	if errors.Is(err, sql.ErrNoRows) {
		return Waiting{}, ErrNotFound
	}
	if err != nil {
		return Waiting{}, err
	}
	w.AgentCurrent = w.AgentVersion != "" && w.AgentVersion == s.version
	ks, err := keys(ctx, q, pki.KindHost, id, StatePinned, StatePending, StateChanged)
	if err != nil {
		return Waiting{}, err
	}
	byFP, err := knownKeys(ctx, q, fingerprints(ks))
	w.Pinned, w.Decisions = pinned(ks), decisions(pki.KindHost, id, ks, byFP)
	return w, err
}

// pinned are the fingerprints of the pinned keys in ks.
func pinned(ks []Key) []string {
	var out []string
	for _, k := range ks {
		if k.State == StatePinned {
			out = append(out, k.Fingerprint)
		}
	}
	return out
}
