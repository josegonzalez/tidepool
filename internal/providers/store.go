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
	"sort"
	"strings"
	"time"

	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/config"
)

// Providers managed through the API and the admin pages are rows of the
// providers table (§7.25.1). A provider the configuration file declares
// isn't stored, can't be changed through them, and hides a stored one of
// the same name, which can then only be deleted.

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
	// ErrInUse means templates name the provider, so it can't be deleted.
	ErrInUse = errors.New("providers: templates use the provider")

	errUnchanged = errors.New("providers: unchanged")
)

// InputError is a field of a provider's input that isn't valid.
type InputError struct {
	Field string
	Msg   string
}

func (e *InputError) Error() string { return e.Field + " " + e.Msg }

// InUseError names the templates that use a provider; it is ErrInUse.
type InUseError struct {
	Templates []string
}

func (e *InUseError) Error() string {
	return fmt.Sprintf("providers: templates use the provider: %s", strings.Join(e.Templates, ", "))
}

// Is makes the error ErrInUse.
func (e *InUseError) Is(target error) bool { return target == ErrInUse }

// Input is a new provider, or a change to one where nil fields stay. The
// name and type are only set when it is made.
type Input struct {
	Name *string
	// Type is ProviderTypeScript, the default.
	Type *string
	// Script is the file name of the script in the scripts folder.
	Script *string
	// Timeout is how long a call may run; 0 is the default.
	Timeout *time.Duration
	// Env sets each variable to its value; a nil value removes it.
	Env map[string]*string
	// PassEnv replaces the names of the control server's variables the
	// script gets too.
	PassEnv *[]string
}

// record is a stored provider.
type record struct {
	ID, Name, Type, Script string
	Timeout                time.Duration
	Env                    map[string]string
	PassEnv                []string
	CreatedAt, UpdatedAt   time.Time
}

// decl is the declaration a stored provider runs as, its script
// unresolved.
func (r record) decl() config.Provider {
	return config.Provider{Name: r.Name, Type: r.Type, Env: config.EnvFromMap(r.Env), PassEnv: slices.Clone(r.PassEnv),
		Script: config.ProviderScript{Path: r.Script, Timeout: config.Duration(r.timeout())}}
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
func view(r record) map[string]any {
	env := slices.Sorted(maps.Keys(r.Env))
	if env == nil {
		env = []string{}
	}
	pass := r.PassEnv
	if pass == nil {
		pass = []string{}
	}
	return map[string]any{"id": r.ID, "name": r.Name, "type": r.Type, "script": r.Script,
		"timeout": config.FormatDuration(r.Timeout), "env": env, "pass_env": pass}
}

const columns = `id, name, type, script_path, timeout, env, pass_env, created_at, updated_at`

type querier interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

type scanner interface{ Scan(dest ...any) error }

func scan(sc scanner) (record, error) {
	var r record
	var env, pass string
	var timeout int64
	err := sc.Scan(&r.ID, &r.Name, &r.Type, &r.Script, &timeout, &env, &pass, &r.CreatedAt, &r.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return record{}, ErrNotFound
	}
	if err != nil {
		return record{}, err
	}
	r.Timeout = time.Duration(timeout)
	if err := json.Unmarshal([]byte(env), &r.Env); err != nil {
		return record{}, fmt.Errorf("providers: the env of %s: %w", r.Name, err)
	}
	if err := json.Unmarshal([]byte(pass), &r.PassEnv); err != nil {
		return record{}, fmt.Errorf("providers: the pass_env of %s: %w", r.Name, err)
	}
	return r, nil
}

func listRecords(ctx context.Context, q querier) ([]record, error) {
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

func getRecord(ctx context.Context, q querier, id string) (record, error) {
	return scan(q.QueryRowContext(ctx, `SELECT `+columns+` FROM providers WHERE id = ?`, id))
}

func findRecord(ctx context.Context, q querier, name string) (record, error) {
	return scan(q.QueryRowContext(ctx, `SELECT `+columns+` FROM providers WHERE name = ?`, name))
}

// ConfigID is the id of the provider the configuration file declares as
// name.
func ConfigID(name string) string { return ConfigIDPrefix + strings.ToLower(name) }

// check validates the fields in is given, for a provider whose scripts
// are in dir.
func (in Input) check(dir string) error {
	if in.Name != nil && !config.ValidProviderName(*in.Name) {
		return &InputError{Field: "name", Msg: "must be 1-64 letters, digits and . _ -, starting with a letter or digit"}
	}
	if in.Type != nil && *in.Type != config.ProviderTypeScript {
		return &InputError{Field: "type", Msg: "must be script"}
	}
	if in.Script != nil {
		if _, err := ResolveScript(dir, *in.Script); err != nil {
			se, _ := errors.AsType[*ScriptError](err)
			return &InputError{Field: "script.path", Msg: se.Msg}
		}
	}
	if in.Timeout != nil && *in.Timeout < 0 {
		return &InputError{Field: "script.timeout", Msg: "must not be negative"}
	}
	for _, name := range slices.Sorted(maps.Keys(in.Env)) {
		if p := config.ProviderEnvProblem(name); p != "" {
			return &InputError{Field: "env", Msg: p}
		}
	}
	if in.PassEnv != nil {
		for _, name := range *in.PassEnv {
			if p := config.ProviderEnvProblem(name); p != "" {
				return &InputError{Field: "pass_env", Msg: p}
			}
		}
	}
	return nil
}

// apply changes r by in, returning the variables whose values were set
// to something new and the ones removed.
func (in Input) apply(r *record) (set, removed []string) {
	if in.Script != nil {
		r.Script = *in.Script
	}
	if in.Timeout != nil {
		r.Timeout = *in.Timeout
	}
	if r.Env == nil {
		r.Env = map[string]string{}
	}
	for _, name := range slices.Sorted(maps.Keys(in.Env)) {
		v := in.Env[name]
		old, had := r.Env[name]
		switch {
		case v == nil && had:
			delete(r.Env, name)
			removed = append(removed, name)
		case v != nil && (!had || old != *v):
			r.Env[name] = *v
			set = append(set, name)
		}
	}
	if in.PassEnv != nil {
		r.PassEnv = slices.Clone(*in.PassEnv)
		sort.Strings(r.PassEnv)
		r.PassEnv = slices.Compact(r.PassEnv)
	}
	return set, removed
}

func encode(r record) (env, pass string) {
	e, _ := json.Marshal(r.Env)
	if r.PassEnv == nil {
		r.PassEnv = []string{}
	}
	p, _ := json.Marshal(r.PassEnv)
	return string(e), string(p)
}

func envDetails(set, removed []string) map[string]any {
	d := map[string]any{}
	if len(set) > 0 {
		d["env_set"] = set
	}
	if len(removed) > 0 {
		d["env_removed"] = removed
	}
	if len(d) == 0 {
		return nil
	}
	return d
}

func isUnique(err error) bool {
	return err != nil && strings.Contains(err.Error(), "UNIQUE constraint failed")
}

// Create adds a database provider.
func (s *Service) Create(ctx context.Context, in Input) (Info, error) {
	if in.Name == nil {
		return Info{}, &InputError{Field: "name", Msg: "is required"}
	}
	if in.Script == nil {
		return Info{}, &InputError{Field: "script.path", Msg: "is required"}
	}
	for _, v := range in.Env {
		if v == nil {
			return Info{}, &InputError{Field: "env", Msg: "values must be strings"}
		}
	}
	if err := in.check(s.scriptDir()); err != nil {
		return Info{}, err
	}
	if _, ok := s.cfg().Providers.Find(*in.Name); ok {
		return Info{}, ErrNameTaken
	}
	now := s.clock.Now().UTC()
	r := record{ID: rand.Text(), Name: *in.Name, Type: config.ProviderTypeScript, CreatedAt: now, UpdatedAt: now}
	set, _ := in.apply(&r)
	env, pass := encode(r)
	err := s.st.Tx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO providers (`+columns+`) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			r.ID, r.Name, r.Type, r.Script, int64(r.Timeout), env, pass, now, now)
		if isUnique(err) {
			return ErrNameTaken
		}
		if err != nil {
			return err
		}
		return s.rec.RecordTx(ctx, tx, audit.Entry{Action: "provider.create", Target: target(r), After: view(r),
			Details: envDetails(set, nil)})
	})
	if err != nil {
		return Info{}, err
	}
	return s.dbInfo(r), nil
}

// Update changes a database provider. Providers the configuration file
// declares or hides answer ErrConfigManaged.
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
		if _, hidden := s.cfg().Providers.Find(r.Name); hidden {
			return ErrConfigManaged
		}
		if err := in.check(s.scriptDir()); err != nil {
			return err
		}
		before := r
		before.Env = maps.Clone(r.Env)
		set, removed := in.apply(&r)
		bv, av := view(before), view(r)
		if len(set)+len(removed) == 0 && sameView(bv, av) {
			return errUnchanged
		}
		r.UpdatedAt = s.clock.Now().UTC()
		env, pass := encode(r)
		if _, err := tx.ExecContext(ctx, `UPDATE providers SET script_path = ?, timeout = ?, env = ?, pass_env = ?, updated_at = ?
			WHERE id = ?`, r.Script, int64(r.Timeout), env, pass, r.UpdatedAt, r.ID); err != nil {
			return err
		}
		return s.rec.RecordTx(ctx, tx, audit.Entry{Action: "provider.update", Target: target(r), Before: bv, After: av,
			Details: envDetails(set, removed)})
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

// Delete deletes a database provider. One the configuration file hides
// can be deleted; one it declares answers ErrConfigManaged, and one
// templates use an *InUseError. The state blobs it stored stay, for a
// provider made again with its name.
func (s *Service) Delete(ctx context.Context, id string) error {
	var forget string
	err := s.st.Tx(ctx, func(tx *sql.Tx) error {
		r, err := s.getForWrite(ctx, tx, id)
		if err != nil {
			return err
		}
		if _, hidden := s.cfg().Providers.Find(r.Name); !hidden {
			// The templates naming it use this one, not a declared one.
			// The writer is held, so no template can start naming it
			// before the delete commits.
			users, err := s.inUse(ctx, r.Name)
			if err != nil {
				return err
			}
			if len(users) > 0 {
				return &InUseError{Templates: users}
			}
			forget = r.Name
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM providers WHERE id = ?`, r.ID); err != nil {
			return err
		}
		return s.rec.RecordTx(ctx, tx, audit.Entry{Action: "provider.delete", Target: target(r), Before: view(r)})
	})
	if err == nil && forget != "" {
		s.forget(forget)
	}
	return err
}

// getForWrite returns the stored provider with the id; a declared
// provider's id answers ErrConfigManaged.
func (s *Service) getForWrite(ctx context.Context, q querier, id string) (record, error) {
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
