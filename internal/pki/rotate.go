package pki

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/josegonzalez/tidepool/internal/audit"
)

// The states of a key's generation (§8.7.4).
const (
	// StateNext is published and trusted, and signs nothing yet.
	StateNext = "next"
	// StateActive signs everything new.
	StateActive = "active"
	// StateRetiring is still trusted and signs nothing.
	StateRetiring = "retiring"
	// StateRetired is no longer trusted; its file is deleted.
	StateRetired = "retired"
)

// The audit actions of rotation (§8.7.4).
const (
	ActionRotate   = "pki_key.rotate"
	ActionActivate = "pki_key.activate"
	ActionRetire   = "pki_key.retire"
	ActionCancel   = "pki_key.cancel"
)

// Key is one generation of a key, as pki_keys records it.
type Key struct {
	// Name is the key's name, such as ssh-ca.key.
	Name string
	// Generation counts the key's generations from 1.
	Generation int
	// File is its file in the keys.Source.
	File string
	// Fingerprint is the hex SHA-256 of its public key.
	Fingerprint string
	State       string
	CreatedAt   time.Time
	// ActivateAt is when a next key may become active.
	ActivateAt time.Time
	// ActivatedAt is when it became active.
	ActivatedAt time.Time
	// RetireAt is when a retiring key may be retired.
	RetireAt time.Time
	// RetiredAt is when it was retired.
	RetiredAt time.Time
	// PublicKey is a published SSH CA generation's public key in
	// authorized_keys form, which agentless hosts trust (§8.7.4).
	PublicKey string
}

// AgentlessHostsWarning is what a step that moves the SSH CA's signing to
// a new key warns: agentless hosts, which no agent keeps in step, refuse
// the gateway until an admin adds the new key (§7.35.1, §8.7.4). Hosts
// can't be counted yet, so it is given whether or not there are any.
const AgentlessHostsWarning = "Agentless hosts refuse the gateway until an admin adds the new SSH CA public key to their TrustedUserCAKeys."

// Policy says when a rotated key's steps are allowed (§8.7.4).
type Policy struct {
	// Publish is how long a next key is trusted before it may sign.
	Publish time.Duration
	// Retire is how long after the new key becomes active the old one
	// may be retired: once nothing it issued can still be valid.
	Retire time.Duration
	// Immediate reports whether the key may take every step at once,
	// as for a compromised key.
	Immediate bool
}

// immediate says which rotatable keys may take every step at once. The
// TLS CA can't: every agent holding a certificate of the old CA would
// be cut off.
var immediate = map[string]bool{SSHCAKey: true, TLSCAKey: false, OIDCKey: true}

// Policy returns the key's policy under the current keys.rotation.
func (p *PKI) Policy(name string) (Policy, bool) {
	imm, ok := immediate[name]
	if !ok {
		return Policy{}, false
	}
	r := p.rotation()
	k := r.OIDC
	switch name {
	case SSHCAKey:
		k = r.SSHCA
	case TLSCAKey:
		k = r.TLSCA
	}
	return Policy{Publish: k.Publish.Std(), Retire: k.RetireAfter.Std(), Immediate: imm}, true
}

// Errors of rotation.
var (
	// ErrUnknownKey means the name isn't a key that can be rotated.
	ErrUnknownKey = errors.New("pki: no such rotatable key")
	// ErrRotationInProgress means the key already has a next or a
	// retiring generation.
	ErrRotationInProgress = errors.New("pki: a rotation of the key is already in progress")
	// ErrNoImmediate means the key can't skip the rotation's waits.
	ErrNoImmediate = errors.New("pki: the TLS CA can't be rotated immediately, since every agent holding a certificate of the old CA would be cut off")
	// ErrNoNextKey means there is no next key to activate or cancel.
	ErrNoNextKey = errors.New("pki: the key has no next generation")
	// ErrNoRetiringKey means there is no retiring key to retire.
	ErrNoRetiringKey = errors.New("pki: the key has no retiring generation")
	// ErrTooEarly means a step isn't allowed yet; the error is a
	// *TooEarlyError naming when it is.
	ErrTooEarly = errors.New("pki: the step isn't allowed yet")
)

// TooEarlyError is a step asked for before it is allowed.
type TooEarlyError struct {
	// Step is "activate" or "retire".
	Step string
	// At is when the step is allowed.
	At time.Time
}

func (e *TooEarlyError) Error() string {
	return fmt.Sprintf("pki: the key can't %s until %s", e.Step, e.At.Format(time.RFC3339))
}

// Is makes errors.Is(err, ErrTooEarly) true.
func (e *TooEarlyError) Is(target error) bool { return target == ErrTooEarly }

// Rotatable reports whether a key can be rotated.
func Rotatable(name string) bool {
	_, ok := immediate[name]
	return ok
}

// OnChange registers f to be called after a key's trusted or signing
// generations change: a rotation starts, a key becomes active or is
// retired, or a next key is cancelled. f gets the key's name and runs
// on the goroutine that made the change.
func (p *PKI) OnChange(f func(name string)) {
	p.mu.Lock()
	p.changed = append(p.changed, f)
	p.mu.Unlock()
}

// notify calls the OnChange functions.
func (p *PKI) notify(name string) {
	p.mu.RLock()
	fs := append([]func(string){}, p.changed...)
	p.mu.RUnlock()
	for _, f := range fs {
		f(name)
	}
}

// keyColumns are pki_keys' columns, in Key's order.
const keyColumns = `name, generation, file, fingerprint, state, created_at, activate_at, activated_at, retire_at, retired_at`

// readKeys reads a key's generations, oldest first, the retired ones
// too when retired is set.
func (p *PKI) readKeys(ctx context.Context, name string, retired bool) ([]Key, error) {
	q := `SELECT ` + keyColumns + ` FROM pki_keys WHERE name = ?`
	if !retired {
		q += ` AND state != 'retired'`
	}
	rows, err := p.st.ReadDB().QueryContext(ctx, q+` ORDER BY generation`, name)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []Key
	for rows.Next() {
		var k Key
		var activateAt, activatedAt, retireAt, retiredAt sql.NullTime
		if err := rows.Scan(&k.Name, &k.Generation, &k.File, &k.Fingerprint, &k.State, &k.CreatedAt,
			&activateAt, &activatedAt, &retireAt, &retiredAt); err != nil {
			return nil, err
		}
		k.CreatedAt = k.CreatedAt.UTC()
		k.ActivateAt, k.ActivatedAt = activateAt.Time.UTC(), activatedAt.Time.UTC()
		k.RetireAt, k.RetiredAt = retireAt.Time.UTC(), retiredAt.Time.UTC()
		out = append(out, k)
	}
	return out, rows.Err()
}

// Keys lists the rotatable keys' generations, retired ones included,
// by name and then oldest first.
func (p *PKI) Keys(ctx context.Context) ([]Key, error) {
	var out []Key
	for _, name := range []string{SSHCAKey, TLSCAKey, OIDCKey} {
		ks, err := p.readKeys(ctx, name, true)
		if err != nil {
			return nil, fmt.Errorf("pki: reading the keys: %w", err)
		}
		out = append(out, ks...)
	}
	for i := range out {
		out[i].PublicKey = p.sshPublicKey(out[i])
	}
	return out, nil
}

// sshPublicKey returns a published SSH CA generation's public key in
// authorized_keys form, or "".
func (p *PKI) sshPublicKey(k Key) string {
	if k.Name != SSHCAKey {
		return ""
	}
	for _, g := range p.published(SSHCAKey) {
		if g.Generation == k.Generation {
			b := ssh.MarshalAuthorizedKey(g.sshCA.PublicKey())
			return string(b[:len(b)-1])
		}
	}
	return ""
}

// Rotate starts a rotation of the key: it makes a new generation in
// next state, published beside the active one, which Activate may make
// active once the key's publish period has passed. With immediate, for
// a key whose policy allows it, a key still retiring from an earlier
// rotation is retired first, the new key is active at once and the one
// it replaces retired at once. Each step is audited as its own entry, as
// the context's actor.
func (p *PKI) Rotate(ctx context.Context, name string, immediate bool) (Key, error) {
	pol, ok := p.Policy(name)
	if !ok {
		return Key{}, ErrUnknownKey
	}
	if immediate && !pol.Immediate {
		return Key{}, ErrNoImmediate
	}
	p.rot.Lock()
	defer p.rot.Unlock()
	var retiring *generation
	p.mu.RLock()
	for _, g := range p.keys[name] {
		if g.State == StateNext || (g.State == StateRetiring && !immediate) {
			p.mu.RUnlock()
			return Key{}, ErrRotationInProgress
		}
		if g.State == StateRetiring {
			retiring = g
		}
	}
	p.mu.RUnlock()
	if retiring != nil {
		// Replacing a compromised active key at once: the key it
		// replaced earlier goes first.
		if err := p.retire(ctx, nil, name, retiring, p.clock.Now().UTC(), false); err != nil {
			return Key{}, err
		}
	}
	k, _ := kindOf(name)
	var last int
	if err := p.st.ReadDB().QueryRowContext(ctx, `SELECT COALESCE(MAX(generation), 0) FROM pki_keys WHERE name = ?`, name).Scan(&last); err != nil {
		return Key{}, fmt.Errorf("pki: reading the %s's generations: %w", k.label, err)
	}
	number := last + 1
	file := fmt.Sprintf("%s.%d.key", strings.TrimSuffix(name, ".key"), number)
	data, err := p.generate(k)
	if err != nil {
		return Key{}, fmt.Errorf("pki: making the %s: %w", k.label, err)
	}
	err = p.src.Create(file, data)
	if errors.Is(err, fs.ErrExist) {
		// Left by a rotation that stopped before recording it, so
		// nothing was issued with it.
		if err = p.src.Remove(file); err == nil {
			err = p.src.Create(file, data)
		}
	}
	if err != nil {
		return Key{}, fmt.Errorf("pki: writing the %s: %w", k.label, err)
	}
	g, err := p.parse(k, file, data, "")
	if err != nil {
		_ = p.src.Remove(file)
		return Key{}, err
	}
	now := p.clock.Now().UTC()
	g.Key = Key{Name: name, Generation: number, File: file, Fingerprint: g.Fingerprint, State: StateNext,
		CreatedAt: now, ActivateAt: now.Add(pol.Publish)}
	if _, err := p.st.DB().ExecContext(ctx, `INSERT INTO pki_keys (`+keyColumns+`) VALUES (?, ?, ?, ?, 'next', ?, ?, NULL, NULL, NULL)`,
		name, number, file, g.Fingerprint, now, g.ActivateAt); err != nil {
		_ = p.src.Remove(file)
		return Key{}, fmt.Errorf("pki: recording the %s: %w", k.label, err)
	}
	p.mu.Lock()
	p.keys[name] = append(p.keys[name], g)
	p.mu.Unlock()
	// An immediate rotation's steps are separate entries, so the request
	// isn't left to the rotate step alone.
	p.audit(ctx, nil, ActionRotate, g.Key, map[string]any{"immediate": immediate}, !immediate)
	p.log.Info("pki: rotating a key", slog.String("key", name), slog.String("fingerprint", g.Fingerprint),
		slog.Time("activate_at", g.ActivateAt), slog.Bool("immediate", immediate))
	p.notify(name)
	if immediate {
		if err := p.activate(ctx, nil, name, g, now, false); err != nil {
			return g.Key, err
		}
		if err := p.retire(ctx, nil, name, p.inState(name, StateRetiring), now, false); err != nil {
			return g.Key, err
		}
	}
	out := g.Key
	out.PublicKey = p.sshPublicKey(out)
	return out, nil
}

// Cancel deletes a key's next generation, before it signs anything.
func (p *PKI) Cancel(ctx context.Context, name string) (Key, error) {
	if !Rotatable(name) {
		return Key{}, ErrUnknownKey
	}
	p.rot.Lock()
	defer p.rot.Unlock()
	g := p.inState(name, StateNext)
	if g == nil {
		return Key{}, ErrNoNextKey
	}
	if _, err := p.st.DB().ExecContext(ctx, `DELETE FROM pki_keys WHERE name = ? AND generation = ? AND state = 'next'`,
		name, g.Generation); err != nil {
		return Key{}, fmt.Errorf("pki: deleting the next key: %w", err)
	}
	p.mu.Lock()
	p.keys[name] = without(p.keys[name], g)
	p.mu.Unlock()
	if err := p.src.Remove(g.File); err != nil {
		p.log.Error("pki: removing a cancelled key's file", slog.String("file", p.src.Describe(g.File)), slog.String("error", err.Error()))
	}
	p.audit(ctx, nil, ActionCancel, g.Key, nil, true)
	p.notify(name)
	return g.Key, nil
}

// inState returns a key's generation in a state, or nil.
func (p *PKI) inState(name, state string) *generation {
	p.mu.RLock()
	defer p.mu.RUnlock()
	for _, g := range p.keys[name] {
		if g.State == state {
			return g
		}
	}
	return nil
}

// without returns gens without g.
func without(gens []*generation, g *generation) []*generation {
	out := make([]*generation, 0, len(gens))
	for _, x := range gens {
		if x != g {
			out = append(out, x)
		}
	}
	return out
}

// Activate moves signing to the key's next generation, once its
// publish period has passed; the active one becomes retiring, trusted
// until Retire. It is audited as the context's actor.
func (p *PKI) Activate(ctx context.Context, name string) (Key, error) {
	if !Rotatable(name) {
		return Key{}, ErrUnknownKey
	}
	p.rot.Lock()
	defer p.rot.Unlock()
	g := p.inState(name, StateNext)
	if g == nil {
		return Key{}, ErrNoNextKey
	}
	now := p.clock.Now().UTC()
	if now.Before(g.ActivateAt) {
		return g.Key, &TooEarlyError{Step: "activate", At: g.ActivateAt}
	}
	if err := p.activate(ctx, nil, name, g, now, true); err != nil {
		return g.Key, err
	}
	out := g.Key
	out.PublicKey = p.sshPublicKey(out)
	return out, nil
}

// Retire retires the key's retiring generation once its retire delay
// has passed, and deletes its file. It is audited as the context's
// actor.
func (p *PKI) Retire(ctx context.Context, name string) (Key, error) {
	if !Rotatable(name) {
		return Key{}, ErrUnknownKey
	}
	p.rot.Lock()
	defer p.rot.Unlock()
	g := p.inState(name, StateRetiring)
	if g == nil {
		return Key{}, ErrNoRetiringKey
	}
	now := p.clock.Now().UTC()
	if now.Before(g.RetireAt) {
		return g.Key, &TooEarlyError{Step: "retire", At: g.RetireAt}
	}
	if err := p.retire(ctx, nil, name, g, now, true); err != nil {
		return g.Key, err
	}
	return g.Key, nil
}

// activate makes the next generation g active and the active one
// retiring, with p.rot held.
func (p *PKI) activate(ctx context.Context, actor *audit.Actor, name string, g *generation, now time.Time, asked bool) error {
	old := p.inState(name, StateActive)
	pol, _ := p.Policy(name)
	retireAt := now.Add(pol.Retire)
	err := p.st.Tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `UPDATE pki_keys SET state = 'retiring', retire_at = ? WHERE name = ? AND generation = ?`,
			retireAt, name, old.Generation); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `UPDATE pki_keys SET state = 'active', activated_at = ? WHERE name = ? AND generation = ?`,
			now, name, g.Generation)
		return err
	})
	if err != nil {
		return fmt.Errorf("pki: activating the %s's generation %d: %w", name, g.Generation, err)
	}
	p.mu.Lock()
	old.State, old.RetireAt = StateRetiring, retireAt
	g.State, g.ActivatedAt = StateActive, now
	p.mu.Unlock()
	p.audit(ctx, actor, ActionActivate, g.Key, map[string]any{"replaces": old.Fingerprint, "retire_at": retireAt}, asked)
	p.log.Info("pki: a rotated key is active", slog.String("key", name), slog.String("fingerprint", g.Fingerprint),
		slog.String("replaces", old.Fingerprint), slog.Time("retire_at", retireAt))
	p.notify(name)
	return nil
}

// retire retires the retiring generation g and deletes its file, with
// p.rot held.
func (p *PKI) retire(ctx context.Context, actor *audit.Actor, name string, g *generation, now time.Time, asked bool) error {
	if _, err := p.st.DB().ExecContext(ctx, `UPDATE pki_keys SET state = 'retired', retired_at = ? WHERE name = ? AND generation = ?`,
		now, name, g.Generation); err != nil {
		return fmt.Errorf("pki: retiring the %s's generation %d: %w", name, g.Generation, err)
	}
	p.mu.Lock()
	p.keys[name] = without(p.keys[name], g)
	g.State, g.RetiredAt = StateRetired, now
	p.mu.Unlock()
	if err := p.src.Remove(g.File); err != nil {
		// The row says retired, so the file is never read again.
		p.log.Error("pki: removing a retired key's file", slog.String("file", p.src.Describe(g.File)), slog.String("error", err.Error()))
	}
	p.audit(ctx, actor, ActionRetire, g.Key, nil, asked)
	p.log.Info("pki: a rotated key is retired", slog.String("key", name), slog.String("fingerprint", g.Fingerprint))
	p.notify(name)
	return nil
}

// audit records a rotation step, as actor or, when nil, as the
// context's actor. The step a write request asked for (asked) annotates
// the request's own entry; the others are entries of their own.
func (p *PKI) audit(ctx context.Context, actor *audit.Actor, action string, k Key, details map[string]any, asked bool) {
	d := map[string]any{"fingerprint": k.Fingerprint, "generation": k.Generation, "state": k.State}
	for key, v := range details {
		d[key] = v
	}
	target := audit.Target{Type: "pki_key", ID: k.Name, Name: k.Name}
	if actor == nil && asked && audit.InWriteRequest(ctx) {
		// The request's own entry is the record of what the admin asked.
		audit.Annotate(ctx, action, target, d)
		return
	}
	if p.rec == nil {
		return
	}
	if err := p.rec.Record(context.WithoutCancel(ctx), audit.Entry{Actor: actor, Action: action, Target: target, Details: d}); err != nil {
		p.log.Error("pki: auditing a rotation step", slog.String("action", action), slog.String("error", err.Error()))
	}
}
