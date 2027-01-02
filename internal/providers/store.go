package providers

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/store"
)

// Providers managed through the API and the admin pages are rows of the
// providers table (§7.25.1). A provider the configuration file declares
// isn't stored, can't be changed through them, and hides a stored one of
// the same name, which can then only be deleted.
//
// A browser admin chooses only among what the operator put in place: the
// script is a file in the scripts folder (scripts.go), an OpenTofu
// provider's module a folder in it (modules.go), and the
// environment can only set the variables providers_allowed_env names,
// never one that makes an interpreter or the loader run other code
// (config.DangerousEnv). Variables of the server's own environment
// (pass_env) are for declared providers only.

// Provider sources.
const (
	SourceConfig   = "config"
	SourceDatabase = "database"
)

// ConfigIDPrefix starts the id of a provider the configuration file
// declares; the rest is its name in lower case.
const ConfigIDPrefix = "config:"

var (
	// ErrNotFound means no provider has the id.
	ErrNotFound = errors.New("providers: no such provider")
	// ErrNameTaken means another provider has the name, in any case, in
	// the database or the configuration file.
	ErrNameTaken = errors.New("providers: name taken")
	// ErrConfigManaged means the provider is declared in the
	// configuration file, or hidden by one that is, and can't be changed
	// through the API.
	ErrConfigManaged = errors.New("providers: the provider is managed in the configuration file")
	// ErrInUse means templates name the provider, or something it made
	// needs it, so it can't be deleted.
	ErrInUse = errors.New("providers: the provider is in use")

	errUnchanged = errors.New("providers: unchanged")
)

// InputError is a field of a provider's input that isn't valid.
type InputError struct {
	Field string
	Msg   string
}

func (e *InputError) Error() string { return e.Field + " " + e.Msg }

// Needs are what a provider made, as an admin finds them: without it
// nothing can end or delete them.
type Needs struct {
	// Servers, Volumes and Snapshots aren't terminated or deleted, and
	// Instances are ones no server records that a job is to destroy.
	Servers, Volumes, Snapshots, Instances []string
	// Left are the volumes and snapshots that the provider said it can't
	// delete. They don't need it, or it could never be deleted, and may be
	// there for good.
	Left []string
}

// any reports whether something keeps the provider from being deleted.
func (n Needs) any() bool {
	return len(n.Servers)+len(n.Volumes)+len(n.Snapshots)+len(n.Instances) > 0
}

// InUseError names the templates that use a provider and what needs it; it
// is ErrInUse.
type InUseError struct {
	Templates []string
	Needs
	// Hidden means a declared provider of the same name gets the calls.
	Hidden bool
}

func (e *InUseError) Error() string { return "providers: " + e.Message() }

// maxNamed is how many of a kind Message names.
const maxNamed = 10

// Message says what uses the provider and what to do, safe to show.
func (e *InUseError) Message() string {
	var parts []string
	if len(e.Templates) > 0 {
		parts = append(parts, "Templates use this provider: "+Named(e.Templates)+". Change them to use another provider first.")
	}
	if e.any() {
		parts = append(parts, e.needed())
	}
	if len(e.Left) > 0 {
		parts = append(parts, "It said it can't delete these, so they don't keep it and may stay at the provider: "+Named(e.Left)+".")
	}
	return strings.Join(parts, " ")
}

// needed says what needs the provider and how to end it.
func (e *InUseError) needed() string {
	msg := "This provider is still needed."
	for _, k := range []struct {
		kind  string
		names []string
	}{{"Servers", e.Servers}, {"Volumes", e.Volumes}, {"Snapshots", e.Snapshots}, {"Instances being destroyed", e.Instances}} {
		if len(k.names) > 0 {
			msg += " " + k.kind + ": " + Named(k.names) + "."
		}
	}
	if e.Hidden {
		msg += " The configuration file declares a provider of the same name, which gets the calls for them: take that one out of the file first."
	}
	return msg + " Terminate the servers, delete the volumes and snapshots, and wait until the instances are destroyed: nothing else can reach them at the provider."
}

// Named lists names, at most maxNamed of them and how many more there are.
func Named(names []string) string {
	if n := len(names) - maxNamed; n > 0 {
		return strings.Join(names[:maxNamed], ", ") + fmt.Sprintf(" and %d more", n)
	}
	return strings.Join(names, ", ")
}

// Is makes the error ErrInUse.
func (e *InUseError) Is(target error) bool { return target == ErrInUse }

// HiddenError is a change to a database provider that a declared
// provider of the same name hides; it is ErrConfigManaged.
type HiddenError struct {
	Name string
}

func (e *HiddenError) Error() string {
	return fmt.Sprintf("providers: the configuration file declares a provider named %s, which is used instead of this one; this one can only be deleted", e.Name)
}

// Is makes the error ErrConfigManaged.
func (e *HiddenError) Is(target error) bool { return target == ErrConfigManaged }

// Input is a new provider, or a change to one where nil fields stay. The
// name and type are only set when it is made.
type Input struct {
	Name *string
	// Type is ProviderTypeScript, the default, or ProviderTypeOpenTofu.
	Type *string
	// Script is the file name of a script provider's script in the
	// scripts folder. A new script clears the values of the provider's
	// variables, which must be given again for it.
	Script *string
	// Module is the name of an OpenTofu provider's module folder in the
	// scripts folder; a new one clears the values as a new script does.
	Module *string
	// Timeout is how long a call may run; 0 is the default.
	Timeout *time.Duration
	// Env sets each variable to its value; a nil value removes it.
	Env map[string]*string
}

// record is a stored provider. Its environment stays sealed until it is
// needed (Service.openEnv). Script is a script provider's script, or an
// OpenTofu provider's module folder: both are names in the scripts
// folder, kept in the script_path column.
type record struct {
	ID, Name, Type, Script string
	Timeout                time.Duration
	sealed                 string
	CreatedAt, UpdatedAt   time.Time
}

// decl is the declaration a stored provider runs as, with env, its
// script unresolved.
func (r record) decl(env map[string]string) config.Provider {
	d := config.Provider{Name: r.Name, Type: r.Type, Env: config.EnvFromMap(env)}
	if r.Type == config.ProviderTypeOpenTofu {
		d.Module = config.ProviderModule{Path: r.Script, Timeout: config.Duration(r.timeout()), Strict: true}
	} else {
		d.Script = config.ProviderScript{Path: r.Script, Timeout: config.Duration(r.timeout())}
	}
	return d
}

func (r record) timeout() time.Duration {
	if r.Timeout == 0 {
		return config.DefaultProviderTimeout.Std()
	}
	return r.Timeout
}

func target(r record) audit.Target {
	return audit.Target{Type: "provider", ID: r.ID, Name: r.Name}
}

// view is the audit log's view of a provider: its variables' names,
// never their values.
func view(r record, env map[string]string) map[string]any {
	names := slices.Sorted(maps.Keys(env))
	if names == nil {
		names = []string{}
	}
	v := map[string]any{"id": r.ID, "name": r.Name, "type": r.Type, "script": r.Script,
		"timeout": config.FormatDuration(r.Timeout), "env": names}
	if r.Type == config.ProviderTypeOpenTofu {
		delete(v, "script")
		v["module"] = r.Script
	}
	return v
}

const columns = `id, name, type, script_path, timeout, env, created_at, updated_at`

// Querier reads the database, in a transaction or not.
type Querier interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

type scanner interface{ Scan(dest ...any) error }

func scan(sc scanner) (record, error) {
	var r record
	var timeout int64
	err := sc.Scan(&r.ID, &r.Name, &r.Type, &r.Script, &timeout, &r.sealed, &r.CreatedAt, &r.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return record{}, ErrNotFound
	}
	if err != nil {
		return record{}, err
	}
	r.Timeout = time.Duration(timeout)
	return r, nil
}

func listRecords(ctx context.Context, q Querier) ([]record, error) {
	rows, err := q.QueryContext(ctx, `SELECT `+columns+` FROM providers ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []record
	for rows.Next() {
		r, err := scan(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func getRecord(ctx context.Context, q Querier, id string) (record, error) {
	return scan(q.QueryRowContext(ctx, `SELECT `+columns+` FROM providers WHERE id = ?`, id))
}

func findRecord(ctx context.Context, q Querier, name string) (record, error) {
	return scan(q.QueryRowContext(ctx, `SELECT `+columns+` FROM providers WHERE name = ?`, name))
}

// ConfigID is the id of the provider the configuration file declares as
// name.
func ConfigID(name string) string { return ConfigIDPrefix + strings.ToLower(name) }

// EnvProblem returns why a provider in the database can't set the
// variable under the configuration c, or "" when it can: the name must
// be valid, not one Tidepool sets, not one that makes the script run
// other code, and one providers_allowed_env lists.
func EnvProblem(c *config.Config, name string) string {
	switch {
	case config.ProviderEnvProblem(name) != "":
		return config.ProviderEnvProblem(name)
	case config.DangerousEnv(name):
		return fmt.Sprintf("%q can make the script run other code, so providers in the database can't set it", name)
	case !slices.Contains(c.ProvidersAllowedEnv, name):
		return fmt.Sprintf("%q isn't one the configuration file lets providers in the database set (providers_allowed_env)", name)
	}
	return ""
}

// check validates the fields in is given for a provider of the type,
// under the configuration c.
func (in Input) check(c *config.Config, typ string) error {
	if in.Name != nil && !config.ValidProviderName(*in.Name) {
		return &InputError{Field: "name", Msg: "must be 1-64 letters, digits and . _ -, starting with a letter or digit"}
	}
	if !slices.Contains(config.ProviderTypes, typ) {
		return &InputError{Field: "type", Msg: "must be script or opentofu"}
	}
	switch {
	case typ == config.ProviderTypeScript && in.Module != nil:
		return &InputError{Field: "module", Msg: "is for opentofu providers; a script provider has a script"}
	case typ == config.ProviderTypeOpenTofu && in.Script != nil:
		return &InputError{Field: "script", Msg: "is for script providers; an opentofu provider has a module"}
	}
	if in.Script != nil {
		if _, err := ResolveScript(ScriptDir(c.Storage.DataDir), *in.Script); err != nil {
			se, _ := errors.AsType[*ScriptError](err)
			return &InputError{Field: "script.path", Msg: se.Msg}
		}
	}
	if in.Module != nil {
		if _, err := ResolveModule(ScriptDir(c.Storage.DataDir), *in.Module); err != nil {
			se, _ := errors.AsType[*ScriptError](err)
			return &InputError{Field: "module.path", Msg: se.Msg}
		}
	}
	if in.Timeout != nil && *in.Timeout < 0 {
		field := "script.timeout"
		if typ == config.ProviderTypeOpenTofu {
			field = "module.timeout"
		}
		return &InputError{Field: field, Msg: "must not be negative"}
	}
	for _, name := range slices.Sorted(maps.Keys(in.Env)) {
		// A variable can always be removed, even one no longer allowed.
		v := in.Env[name]
		if v == nil {
			continue
		}
		if p := EnvProblem(c, name); p != "" {
			return &InputError{Field: "env", Msg: p}
		}
		switch {
		case strings.ContainsRune(*v, 0):
			return &InputError{Field: "env", Msg: fmt.Sprintf("%q's value can't contain a NUL character", name)}
		case len(*v) > MaxEnvValue:
			return &InputError{Field: "env", Msg: fmt.Sprintf("%q's value can be at most %d KiB", name, MaxEnvValue>>10)}
		}
	}
	return nil
}

// MaxEnvValue is the longest value a database provider's variable can
// have, in bytes.
const MaxEnvValue = 128 << 10

// HasSealedEnv reports whether a database provider has variables, a user
// has home credentials, or a secret store has a stored credential, sealed
// with the environment key, so the server needs the key they were sealed
// with (LoadEnvKey).
func HasSealedEnv(ctx context.Context, st *store.Store) (bool, error) {
	var n int
	err := st.DB().QueryRowContext(ctx, `SELECT (SELECT count(*) FROM providers WHERE env <> '') +
		(SELECT count(*) FROM home_credentials) +
		(SELECT count(*) FROM secret_stores WHERE credential IS NOT NULL)`).Scan(&n)
	return n > 0, err
}

// envChange is what a write did to a provider's variables, by name.
type envChange struct {
	set, removed, cleared []string
	// reset is set when the stored environment couldn't be opened with
	// the key, and was replaced.
	reset bool
}

func (c envChange) empty() bool { return len(c.set)+len(c.removed)+len(c.cleared) == 0 && !c.reset }

// details are the audit entry's details: the names, never the values.
func (c envChange) details() map[string]any {
	d := map[string]any{}
	for k, v := range map[string][]string{"env_set": c.set, "env_removed": c.removed, "env_cleared": c.cleared} {
		if len(v) > 0 {
			d[k] = v
		}
	}
	if c.reset {
		d["env_reset"] = true
	}
	if len(d) == 0 {
		return nil
	}
	return d
}

// apply changes r and its environment env by in. A new script or module
// clears every value first: they were given for the old one.
func (in Input) apply(r *record, env map[string]string) envChange {
	var c envChange
	path := in.Script
	if in.Module != nil {
		path = in.Module
	}
	if path != nil && *path != r.Script {
		r.Script = *path
		for _, name := range slices.Sorted(maps.Keys(env)) {
			if env[name] != "" {
				env[name] = ""
				c.cleared = append(c.cleared, name)
			}
		}
	}
	if in.Timeout != nil {
		r.Timeout = *in.Timeout
	}
	for _, name := range slices.Sorted(maps.Keys(in.Env)) {
		v := in.Env[name]
		old, had := env[name]
		switch {
		case v == nil && had:
			delete(env, name)
			c.removed = append(c.removed, name)
		case v != nil && (!had || old != *v):
			env[name] = *v
			c.set = append(c.set, name)
		}
	}
	c.cleared = slices.DeleteFunc(c.cleared, func(name string) bool {
		v, ok := env[name]
		return !ok || v != ""
	})
	return c
}

func isUnique(err error) bool {
	return err != nil && strings.Contains(err.Error(), "UNIQUE constraint failed")
}

// Create adds a database provider.
func (s *Service) Create(ctx context.Context, in Input) (Info, error) {
	if in.Name == nil {
		return Info{}, &InputError{Field: "name", Msg: "is required"}
	}
	typ := config.ProviderTypeScript
	if in.Type != nil {
		typ = *in.Type
	}
	switch {
	case typ == config.ProviderTypeScript && in.Script == nil:
		return Info{}, &InputError{Field: "script.path", Msg: "is required"}
	case typ == config.ProviderTypeOpenTofu && in.Module == nil:
		return Info{}, &InputError{Field: "module.path", Msg: "is required"}
	}
	for _, v := range in.Env {
		if v == nil {
			return Info{}, &InputError{Field: "env", Msg: "values must be strings"}
		}
	}
	c := s.cfg()
	if err := in.check(c, typ); err != nil {
		return Info{}, err
	}
	if _, ok := c.Providers.Find(*in.Name); ok {
		return Info{}, ErrNameTaken
	}
	now := s.clock.Now().UTC()
	r := record{ID: rand.Text(), Name: *in.Name, Type: typ, CreatedAt: now, UpdatedAt: now}
	env := map[string]string{}
	change := in.apply(&r, env)
	r.sealed = sealEnv(s.envKey, r.ID, env)
	err := s.st.Tx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO providers (`+columns+`) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
			r.ID, r.Name, r.Type, r.Script, int64(r.Timeout), r.sealed, now, now)
		if isUnique(err) {
			return ErrNameTaken
		}
		if err != nil {
			return err
		}
		return s.rec.RecordTx(ctx, tx, audit.Entry{Action: "provider.create", Target: target(r), After: view(r, env),
			Details: change.details()})
	})
	if err != nil {
		return Info{}, err
	}
	return s.dbInfo(r), nil
}

// Update changes a database provider. Providers the configuration file
// declares answer ErrConfigManaged, and those it hides a *HiddenError.
func (s *Service) Update(ctx context.Context, id string, in Input) (Info, error) {
	if in.Name != nil || in.Type != nil {
		field := "name"
		if in.Name == nil {
			field = "type"
		}
		return Info{}, &InputError{Field: field, Msg: "can't be changed; make another provider"}
	}
	var r record
	err := s.st.Tx(ctx, func(tx *sql.Tx) error {
		var err error
		if r, err = s.getForWrite(ctx, tx, id); err != nil {
			return err
		}
		c := s.cfg()
		if d, hidden := c.Providers.Find(r.Name); hidden {
			return &HiddenError{Name: d.Name}
		}
		if err := in.check(c, r.Type); err != nil {
			return err
		}
		// An environment the key doesn't open is unusable: it is
		// replaced by what this write sets, and the audit entry says so.
		env, err := s.openEnv(r)
		reset := err != nil
		if reset {
			env = map[string]string{}
		}
		bv := view(r, env)
		change := in.apply(&r, env)
		change.reset = reset
		av := view(r, env)
		if change.empty() && sameView(bv, av) {
			return errUnchanged
		}
		r.UpdatedAt = s.clock.Now().UTC()
		r.sealed = sealEnv(s.envKey, r.ID, env)
		if _, err := tx.ExecContext(ctx, `UPDATE providers SET script_path = ?, timeout = ?, env = ?, updated_at = ? WHERE id = ?`,
			r.Script, int64(r.Timeout), r.sealed, r.UpdatedAt, r.ID); err != nil {
			return err
		}
		return s.rec.RecordTx(ctx, tx, audit.Entry{Action: "provider.update", Target: target(r), Before: bv, After: av,
			Details: change.details()})
	})
	if errors.Is(err, errUnchanged) {
		audit.Skip(ctx)
		err = nil
	}
	if err != nil {
		return Info{}, err
	}
	return s.dbInfo(r), nil
}

// Delete deletes a database provider and the state blobs it stored. One
// the configuration file hides can be deleted; one it declares answers
// ErrConfigManaged, and one that templates use, or that something it made
// needs, an *InUseError.
func (s *Service) Delete(ctx context.Context, id string) error {
	var forget string
	err := s.st.Tx(ctx, func(tx *sql.Tx) error {
		r, err := s.getForWrite(ctx, tx, id)
		if err != nil {
			return err
		}
		var users []string
		_, hidden := s.cfg().Providers.Find(r.Name)
		if !hidden {
			// The templates naming it use this one, not a declared one.
			// The writer is held, so no template can start naming it
			// before the delete commits.
			if users, err = s.inUse(ctx, r.Name); err != nil {
				return err
			}
			forget = r.Name
		}
		needs, err := s.needed(ctx, tx, r.ID)
		if err != nil {
			return err
		}
		if len(users) > 0 || needs.any() {
			return &InUseError{Templates: users, Needs: needs, Hidden: hidden}
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM providers WHERE id = ?`, r.ID); err != nil {
			return err
		}
		prefix := StatePrefix(r.ID)
		if _, err := tx.ExecContext(ctx, `DELETE FROM provider_state WHERE substr(resource_key, 1, ?) = ?`, len(prefix), prefix); err != nil {
			return err
		}
		// The names in the log come from the row; a sealed environment
		// that no longer opens doesn't stop a delete.
		env, _ := s.openEnv(r)
		return s.rec.RecordTx(ctx, tx, audit.Entry{Action: "provider.delete", Target: target(r), Before: view(r, env),
			Details: left(needs)})
	})
	if err == nil && forget != "" {
		s.forget(forget)
	}
	return err
}

// left are the audit details of a delete: what it leaves at the provider.
func left(n Needs) map[string]any {
	if len(n.Left) == 0 {
		return nil
	}
	return map[string]any{"left": n.Left}
}

// Needs returns what the provider with the id made that needs it, and what
// a delete would leave at the provider.
func (s *Service) Needs(ctx context.Context, id string) (Needs, error) {
	return s.needed(ctx, s.st.ReadDB(), id)
}

// getForWrite returns the stored provider with the id; a declared
// provider's id answers ErrConfigManaged.
func (s *Service) getForWrite(ctx context.Context, q Querier, id string) (record, error) {
	if name, ok := strings.CutPrefix(id, ConfigIDPrefix); ok {
		if d, found := s.cfg().Providers.Find(name); found && ConfigID(d.Name) == id {
			return record{}, ErrConfigManaged
		}
		return record{}, ErrNotFound
	}
	return getRecord(ctx, q, id)
}

func sameView(a, b map[string]any) bool {
	ja, _ := json.Marshal(a)
	jb, _ := json.Marshal(b)
	return bytes.Equal(ja, jb)
}
