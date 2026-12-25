// Package secretstores keeps secret stores and users' secret refs (PRD
// §7.19.2): where secrets are and how they map onto a server, never
// their values. Stores are rows of the secret_stores table, or declared
// in the configuration file, which wins: a declared store isn't stored,
// can't be changed through the API, and hides a stored one of the same
// name, which can then only be deleted. A template's refs live in its
// versions; a user's own are rows of secret_refs. Every write is
// audited, with keys that name the store and the ref.
package secretstores

import (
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
	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/secrets"
	"github.com/josegonzalez/tidepool/internal/store"
)

// Store sources.
const (
	SourceConfig   = "config"
	SourceDatabase = "database"
)

// ConfigIDPrefix starts the id of a store the configuration file
// declares; the rest is its name in lower case.
const ConfigIDPrefix = "config:"

// ownerUser is the owner_kind of a user's ref.
const ownerUser = "user"

var (
	// ErrNotFound means no store, or none of the user's refs, has the id.
	ErrNotFound = errors.New("secretstores: no such object")
	// ErrNameTaken means another store, or another of the user's refs,
	// has the name.
	ErrNameTaken = errors.New("secretstores: name taken")
	// ErrConfigManaged means the store is declared in the configuration
	// file, or hidden by one that is.
	ErrConfigManaged = errors.New("secretstores: the store is managed in the configuration file")
	// ErrInUse means templates or users' refs name the store, or a home
	// file names the ref, so it can't be deleted.
	ErrInUse = errors.New("secretstores: in use")
	// ErrTooMany means the user has secrets.MaxRefs refs already.
	ErrTooMany = fmt.Errorf("secretstores: a user may have at most %d secret refs", secrets.MaxRefs)

	errUnchanged = errors.New("secretstores: unchanged")
)

// InputError is a field of a store's or a ref's input that isn't valid.
type InputError struct {
	Field string
	Msg   string
}

func (e *InputError) Error() string { return e.Field + " " + e.Msg }

// InUseError says what uses a store or a ref.
type InUseError struct {
	// Templates name the store, and Users is how many users' refs do.
	Templates []string
	Users     int
	// Files are the paths of the home files that name the ref.
	Files []string
}

func (e *InUseError) Error() string {
	return fmt.Sprintf("secretstores: in use by templates %q, %d users and home files %q", e.Templates, e.Users, e.Files)
}

// Is makes an InUseError match ErrInUse.
func (e *InUseError) Is(target error) bool { return target == ErrInUse }

// Info is a secret store as it is listed.
type Info struct {
	secrets.Store
	ID string
	// Source is SourceConfig or SourceDatabase.
	Source string
	// HiddenByConfig is set for a stored store the configuration file
	// declares another of the same name over.
	HiddenByConfig bool
	CreatedAt      time.Time
	UpdatedAt      time.Time
}

// ReadOnly reports whether the store can't be changed through the API.
func (in Info) ReadOnly() bool { return in.Source == SourceConfig || in.HiddenByConfig }

// Change is a change to a stored store; nil fields stay. A store's name
// and type are set when it is made.
type Change struct {
	Audience, Address, Role, Region, Mount, Namespace, Tenant *string
	UserRefs                                                  *bool
}

// Ref is one of a user's secret refs.
type Ref struct {
	secrets.Ref
	ID        string
	UserID    string
	CreatedAt time.Time
	UpdatedAt time.Time
}

// Options configures a Service.
type Options struct {
	Store    *store.Store
	Recorder *audit.Recorder
	// Config is the configuration in effect.
	Config func() *config.Config
	// Templates, when set, returns the templates whose refs name each
	// store, by the store's name in lower case; a store they name can't
	// be deleted (templates.Service.SecretStoreUsers).
	Templates func(ctx context.Context) (map[string][]string, error)
	Clock     clock.Clock
}

// Service keeps secret stores and users' secret refs.
type Service struct {
	st    *store.Store
	rec   *audit.Recorder
	cfg   func() *config.Config
	tpls  func(ctx context.Context) (map[string][]string, error)
	clock clock.Clock
}

// New returns a Service.
func New(o Options) *Service {
	if o.Clock == nil {
		o.Clock = clock.New()
	}
	return &Service{st: o.Store, rec: o.Recorder, cfg: o.Config, tpls: o.Templates, clock: o.Clock}
}

// ConfigID is the id of the store the configuration file declares as
// name.
func ConfigID(name string) string { return ConfigIDPrefix + strings.ToLower(name) }

type querier interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

const storeColumns = `id, name, type, config, created_at, updated_at`

func scanStore(sc interface{ Scan(...any) error }) (Info, error) {
	in := Info{Source: SourceDatabase}
	var conf string
	err := sc.Scan(&in.ID, &in.Name, &in.Type, &conf, &in.CreatedAt, &in.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return Info{}, ErrNotFound
	}
	if err != nil {
		return Info{}, err
	}
	name, typ := in.Name, in.Type
	if err := json.Unmarshal([]byte(conf), &in.Store); err != nil {
		return Info{}, fmt.Errorf("secretstores: the settings of %s can't be read: %w", name, err)
	}
	in.Name, in.Type = name, typ
	return in, nil
}

// encode is a store's settings as the config column holds them: every
// field but its name and type.
func encode(s secrets.Store) string {
	s.Name, s.Type = "", ""
	b, _ := json.Marshal(s)
	return string(b)
}

func (s *Service) hidden(in Info) Info {
	_, in.HiddenByConfig = s.cfg().SecretStores.Find(in.Name)
	return in
}

// List returns the stores the configuration file declares and then the
// database's, each ordered by name.
func (s *Service) List(ctx context.Context) ([]Info, error) {
	decl := slices.Clone(s.cfg().SecretStores)
	sort.Slice(decl, func(i, j int) bool { return strings.ToLower(decl[i].Name) < strings.ToLower(decl[j].Name) })
	out := make([]Info, 0, len(decl))
	for _, d := range decl {
		out = append(out, Info{Store: d, ID: ConfigID(d.Name), Source: SourceConfig})
	}
	rows, err := s.st.ReadDB().QueryContext(ctx, `SELECT `+storeColumns+` FROM secret_stores ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		in, err := scanStore(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, s.hidden(in))
	}
	return out, rows.Err()
}

// Get returns the store with the id.
func (s *Service) Get(ctx context.Context, id string) (Info, error) {
	if name, ok := strings.CutPrefix(id, ConfigIDPrefix); ok {
		d, found := s.cfg().SecretStores.Find(name)
		if !found || ConfigID(d.Name) != id {
			return Info{}, ErrNotFound
		}
		return Info{Store: d, ID: id, Source: SourceConfig}, nil
	}
	in, err := scanStore(s.st.ReadDB().QueryRowContext(ctx, `SELECT `+storeColumns+` FROM secret_stores WHERE id = ?`, id))
	if err != nil {
		return Info{}, err
	}
	return s.hidden(in), nil
}

// Effective returns the store the name means, without regard to case:
// the configuration file's, or else the database's. ok is false when
// there is none.
func (s *Service) Effective(ctx context.Context, name string) (secrets.Store, bool, error) {
	return s.effective(ctx, s.st.ReadDB(), name)
}

func (s *Service) effective(ctx context.Context, q querier, name string) (secrets.Store, bool, error) {
	if d, ok := s.cfg().SecretStores.Find(name); ok {
		return d, true, nil
	}
	in, err := scanStore(q.QueryRowContext(ctx, `SELECT `+storeColumns+` FROM secret_stores WHERE name = ?`, name))
	if errors.Is(err, ErrNotFound) {
		return secrets.Store{}, false, nil
	}
	return in.Store, err == nil, err
}

// Problem is something an admin should fix about a store, or about a
// name refs give that no store has.
type Problem struct {
	// Store is the store's name, or the name refs give.
	Store string
	// Missing is set when no store has the name.
	Missing bool
	Msg     string
}

// Problems lists what an admin should fix: stores that share an
// audience but differ in whether users may name them, since a token for
// one is accepted wherever the other's is; a Vault address that is
// http; and names that templates, servers' template versions or users'
// refs give that no store has, as after a declared store was taken out
// of the configuration file.
func (s *Service) Problems(ctx context.Context) ([]Problem, error) {
	list, err := s.List(ctx)
	if err != nil {
		return nil, err
	}
	var out []Problem
	have := map[string]bool{}
	var stores []secrets.Store
	for _, in := range list {
		if !in.HiddenByConfig {
			have[strings.ToLower(in.Name)] = true
			stores = append(stores, in.Store)
		}
	}
	for _, st := range stores {
		var others []string
		for _, o := range stores {
			if o.Audience == st.Audience && o.UserRefs != st.UserRefs {
				others = append(others, o.Name)
			}
		}
		if len(others) > 0 {
			which := "doesn't take users' own refs"
			if st.UserRefs {
				which = "takes users' own refs"
			}
			out = append(out, Problem{Store: st.Name, Msg: fmt.Sprintf("It %s but has the audience of %s, which differs: "+
				"a token issued for one is accepted wherever the other's is, so the backends must not trust the same audience. Give each its own.",
				which, strings.Join(others, ", "))})
		}
		for _, w := range secrets.StoreWarnings(st) {
			out = append(out, Problem{Store: st.Name, Msg: w})
		}
	}
	by := map[string][]string{}
	if s.tpls != nil {
		if by, err = s.tpls(ctx); err != nil {
			return nil, err
		}
	}
	users := map[string]int{}
	spelled := map[string]string{}
	rows, err := s.st.ReadDB().QueryContext(ctx, `SELECT store, count(DISTINCT owner_id) FROM secret_refs GROUP BY store COLLATE NOCASE`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var name string
		var n int
		if err := rows.Scan(&name, &n); err != nil {
			return nil, err
		}
		users[strings.ToLower(name)], spelled[strings.ToLower(name)] = n, name
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	missing := map[string]bool{}
	for name := range by {
		missing[name] = !have[name]
	}
	for name := range users {
		missing[name] = !have[name]
	}
	for _, name := range slices.Sorted(maps.Keys(missing)) {
		if !missing[name] {
			continue
		}
		var who []string
		if len(by[name]) > 0 {
			who = append(who, "the templates "+strings.Join(by[name], ", "))
		}
		if n := users[name]; n == 1 {
			who = append(who, "the secret refs of 1 user")
		} else if n > 1 {
			who = append(who, fmt.Sprintf("the secret refs of %d users", n))
		}
		shown := name
		if spelled[name] != "" {
			shown = spelled[name]
		}
		out = append(out, Problem{Store: shown, Missing: true, Msg: fmt.Sprintf("No secret store is named %s, but %s name it. "+
			"A template's servers fail to start until it is back, and users' refs are skipped.", shown, strings.Join(who, " and "))})
	}
	return out, nil
}

// UserStores lists the stores users may point their own refs at, by
// name.
func (s *Service) UserStores(ctx context.Context) ([]secrets.Store, error) {
	list, err := s.List(ctx)
	if err != nil {
		return nil, err
	}
	out := []secrets.Store{}
	for _, in := range list {
		if in.UserRefs && !in.HiddenByConfig {
			out = append(out, in.Store)
		}
	}
	sort.Slice(out, func(i, j int) bool { return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name) })
	return out, nil
}

func storeTarget(in Info) audit.Target {
	return audit.Target{Type: "secret_store", ID: in.ID, Name: in.Name}
}

// storeView is a store for the audit log. A store holds no credential,
// so every field is shown.
func storeView(in Info) map[string]any {
	return map[string]any{"id": in.ID, "name": in.Name, "type": in.Type, "audience": in.Audience, "address": in.Address,
		"role": in.Role, "region": in.Region, "mount": in.Mount, "namespace": in.Namespace, "tenant": in.Tenant,
		"user_refs": in.UserRefs}
}

func checkStore(st secrets.Store) error {
	if p := secrets.CheckStore(st); len(p) > 0 {
		return &InputError{Field: p[0].Field, Msg: p[0].Msg}
	}
	return nil
}

func isUnique(err error) bool {
	return err != nil && strings.Contains(err.Error(), "UNIQUE constraint failed")
}

// CreateStore adds a database store.
func (s *Service) CreateStore(ctx context.Context, st secrets.Store) (Info, error) {
	if err := checkStore(st); err != nil {
		return Info{}, err
	}
	if _, ok := s.cfg().SecretStores.Find(st.Name); ok {
		return Info{}, ErrNameTaken
	}
	now := s.clock.Now().UTC()
	in := Info{Store: st, ID: rand.Text(), Source: SourceDatabase, CreatedAt: now, UpdatedAt: now}
	err := s.st.Tx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO secret_stores (`+storeColumns+`) VALUES (?, ?, ?, ?, ?, ?)`,
			in.ID, in.Name, in.Type, encode(st), now, now)
		if isUnique(err) {
			return ErrNameTaken
		}
		if err != nil {
			return err
		}
		return s.rec.RecordTx(ctx, tx, audit.Entry{Action: "secret_store.create", Target: storeTarget(in), After: storeView(in)})
	})
	return in, err
}

// getForWrite returns the stored store with the id; a declared store's
// id answers ErrConfigManaged.
func (s *Service) getForWrite(ctx context.Context, q querier, id string) (Info, error) {
	if name, ok := strings.CutPrefix(id, ConfigIDPrefix); ok {
		if d, found := s.cfg().SecretStores.Find(name); found && ConfigID(d.Name) == id {
			return Info{}, ErrConfigManaged
		}
		return Info{}, ErrNotFound
	}
	return scanStore(q.QueryRowContext(ctx, `SELECT `+storeColumns+` FROM secret_stores WHERE id = ?`, id))
}

func set[T any](dst *T, v *T) {
	if v != nil {
		*dst = *v
	}
}

// UpdateStore changes a database store. A store the configuration file
// declares, or hides, answers ErrConfigManaged.
func (s *Service) UpdateStore(ctx context.Context, id string, c Change) (Info, error) {
	var in Info
	err := s.st.Tx(ctx, func(tx *sql.Tx) error {
		cur, err := s.getForWrite(ctx, tx, id)
		if err != nil {
			return err
		}
		if _, hidden := s.cfg().SecretStores.Find(cur.Name); hidden {
			return ErrConfigManaged
		}
		in = cur
		set(&in.Audience, c.Audience)
		set(&in.Address, c.Address)
		set(&in.Role, c.Role)
		set(&in.Region, c.Region)
		set(&in.Mount, c.Mount)
		set(&in.Namespace, c.Namespace)
		set(&in.Tenant, c.Tenant)
		set(&in.UserRefs, c.UserRefs)
		if err := checkStore(in.Store); err != nil {
			return err
		}
		if in.Store == cur.Store {
			return errUnchanged
		}
		in.UpdatedAt = s.clock.Now().UTC()
		if _, err := tx.ExecContext(ctx, `UPDATE secret_stores SET config = ?, updated_at = ? WHERE id = ?`,
			encode(in.Store), in.UpdatedAt, id); err != nil {
			return err
		}
		return s.rec.RecordTx(ctx, tx, audit.Entry{Action: "secret_store.update", Target: storeTarget(in),
			Before: storeView(cur), After: storeView(in)})
	})
	if errors.Is(err, errUnchanged) {
		audit.Skip(ctx)
		err = nil
	}
	return in, err
}

// DeleteStore deletes a database store. One the configuration file
// hides can be deleted; one it declares answers ErrConfigManaged, and
// one that templates or users' refs name an *InUseError.
func (s *Service) DeleteStore(ctx context.Context, id string) error {
	return s.st.Tx(ctx, func(tx *sql.Tx) error {
		in, err := s.getForWrite(ctx, tx, id)
		if err != nil {
			return err
		}
		if _, hidden := s.cfg().SecretStores.Find(in.Name); !hidden {
			// The refs naming it use this one, not a declared one. The
			// writer is held, so no ref can start naming it meanwhile.
			use := &InUseError{}
			if s.tpls != nil {
				by, err := s.tpls(ctx)
				if err != nil {
					return err
				}
				use.Templates = by[strings.ToLower(in.Name)]
			}
			if err := tx.QueryRowContext(ctx, `SELECT count(DISTINCT owner_id) FROM secret_refs WHERE store = ? COLLATE NOCASE`,
				in.Name).Scan(&use.Users); err != nil {
				return err
			}
			if len(use.Templates) > 0 || use.Users > 0 {
				return use
			}
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM secret_stores WHERE id = ?`, in.ID); err != nil {
			return err
		}
		return s.rec.RecordTx(ctx, tx, audit.Entry{Action: "secret_store.delete", Target: storeTarget(in), Before: storeView(in)})
	})
}

const refColumns = `id, owner_id, name, store, remote_path, key, target_kind, target, mode, created_at, updated_at`

func scanRef(sc interface{ Scan(...any) error }) (Ref, error) {
	var r Ref
	var kind, target string
	err := sc.Scan(&r.ID, &r.UserID, &r.Name, &r.Store, &r.Path, &r.Key, &kind, &target, &r.Mode, &r.CreatedAt, &r.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return Ref{}, ErrNotFound
	}
	switch kind {
	case "env":
		r.Env = target
	case "file":
		r.File = target
	}
	return r, err
}

// target is a ref's target_kind and target columns.
func target(r secrets.Ref) (kind, value string) {
	switch {
	case r.Env != "":
		return "env", r.Env
	case r.File != "":
		return "file", r.File
	}
	return "none", ""
}

// Refs lists the user's secret refs by name.
func (s *Service) Refs(ctx context.Context, userID string) ([]Ref, error) {
	return listRefs(ctx, s.st.ReadDB(), userID)
}

func listRefs(ctx context.Context, q querier, userID string) ([]Ref, error) {
	rows, err := q.QueryContext(ctx, `SELECT `+refColumns+` FROM secret_refs WHERE owner_kind = ? AND owner_id = ? ORDER BY name`,
		ownerUser, userID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := []Ref{}
	for rows.Next() {
		r, err := scanRef(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// UserRefs lists the user's refs as a plan takes them, by name.
func (s *Service) UserRefs(ctx context.Context, userID string) ([]secrets.Ref, error) {
	refs, err := s.Refs(ctx, userID)
	out := make([]secrets.Ref, len(refs))
	for i, r := range refs {
		out[i] = r.Ref
	}
	return out, err
}

func refTarget(r Ref) audit.Target { return audit.Target{Type: "secret_ref", ID: r.ID, Name: r.Name} }

// refView is a ref for the audit log: where the secret is and where it
// goes, which is all a ref holds.
func refView(r Ref) map[string]any {
	return map[string]any{"id": r.ID, "name": r.Name, "user_id": r.UserID, "store": r.Store, "path": r.Path, "key": r.Key,
		"env": r.Env, "file": r.File, "mode": r.Mode}
}

// checkRefTx validates a user's ref among their others (but the one
// with the id skip): its fields, a store users may use, and no variable
// or file another of their refs sets.
func (s *Service) checkRefTx(ctx context.Context, tx *sql.Tx, userID, skip string, in secrets.Ref) error {
	if p := secrets.CheckRef(in, config.DangerousEnv); len(p) > 0 {
		return &InputError{Field: p[0].Field, Msg: p[0].Msg}
	}
	// A store that doesn't exist reads the same as one users may not
	// use, so a user can't learn the admins' store names.
	st, ok, err := s.effective(ctx, tx, in.Store)
	if err != nil {
		return err
	}
	if !ok || !st.UserRefs {
		return &InputError{Field: "store", Msg: "must name a secret store users may use"}
	}
	others, err := listRefs(ctx, tx, userID)
	if err != nil {
		return err
	}
	n := 1
	for _, o := range others {
		if o.ID == skip {
			continue
		}
		n++
		switch {
		case in.Env != "" && o.Env == in.Env:
			return &InputError{Field: "env", Msg: fmt.Sprintf("is already set by your ref %q", o.Name)}
		case in.File != "" && o.File == in.File:
			return &InputError{Field: "file", Msg: fmt.Sprintf("is already written by your ref %q", o.Name)}
		}
	}
	if n > secrets.MaxRefs {
		return ErrTooMany
	}
	return nil
}

// CreateRef adds a secret ref for the user.
func (s *Service) CreateRef(ctx context.Context, userID string, in secrets.Ref) (Ref, error) {
	now := s.clock.Now().UTC()
	r := Ref{Ref: in, ID: rand.Text(), UserID: userID, CreatedAt: now, UpdatedAt: now}
	err := s.st.Tx(ctx, func(tx *sql.Tx) error {
		if err := s.checkRefTx(ctx, tx, userID, "", in); err != nil {
			return err
		}
		kind, value := target(in)
		_, err := tx.ExecContext(ctx, `INSERT INTO secret_refs (id, owner_kind, owner_id, name, store, remote_path, key,
			target_kind, target, mode, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			r.ID, ownerUser, userID, in.Name, in.Store, in.Path, in.Key, kind, value, in.Mode, now, now)
		if isUnique(err) {
			return ErrNameTaken
		}
		if err != nil {
			return err
		}
		return s.rec.RecordTx(ctx, tx, audit.Entry{Action: "secret_ref.create", Target: refTarget(r), After: refView(r)})
	})
	return r, err
}

func (s *Service) refForWrite(ctx context.Context, tx *sql.Tx, userID, id string) (Ref, error) {
	return scanRef(tx.QueryRowContext(ctx, `SELECT `+refColumns+` FROM secret_refs WHERE id = ? AND owner_kind = ? AND owner_id = ?`,
		id, ownerUser, userID))
}

// UpdateRef replaces one of the user's refs; its name stays.
func (s *Service) UpdateRef(ctx context.Context, userID, id string, in secrets.Ref) (Ref, error) {
	var r Ref
	err := s.st.Tx(ctx, func(tx *sql.Tx) error {
		cur, err := s.refForWrite(ctx, tx, userID, id)
		if err != nil {
			return err
		}
		if in.Name == "" {
			in.Name = cur.Name
		}
		if in.Name != cur.Name {
			return &InputError{Field: "name", Msg: "can't be changed; make another ref"}
		}
		if err := s.checkRefTx(ctx, tx, userID, id, in); err != nil {
			return err
		}
		r = cur
		r.Ref = in
		if r.Ref == cur.Ref {
			return errUnchanged
		}
		r.UpdatedAt = s.clock.Now().UTC()
		kind, value := target(in)
		if _, err := tx.ExecContext(ctx, `UPDATE secret_refs SET store = ?, remote_path = ?, key = ?, target_kind = ?, target = ?,
			mode = ?, updated_at = ? WHERE id = ?`, in.Store, in.Path, in.Key, kind, value, in.Mode, r.UpdatedAt, id); err != nil {
			return err
		}
		return s.rec.RecordTx(ctx, tx, audit.Entry{Action: "secret_ref.update", Target: refTarget(r),
			Before: refView(cur), After: refView(r)})
	})
	if errors.Is(err, errUnchanged) {
		audit.Skip(ctx)
		err = nil
	}
	return r, err
}

// DeleteRef removes one of the user's refs, unless one of their home
// files names it, which answers an *InUseError.
func (s *Service) DeleteRef(ctx context.Context, userID, id string) error {
	return s.st.Tx(ctx, func(tx *sql.Tx) error {
		r, err := s.refForWrite(ctx, tx, userID, id)
		if err != nil {
			return err
		}
		rows, err := tx.QueryContext(ctx, `SELECT path FROM home_files WHERE user_id = ? AND secret_ref = ? ORDER BY path`, userID, r.Name)
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		var files []string
		for rows.Next() {
			var p string
			if err := rows.Scan(&p); err != nil {
				return err
			}
			files = append(files, p)
		}
		if err := rows.Err(); err != nil {
			return err
		}
		if len(files) > 0 {
			return &InUseError{Files: files}
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM secret_refs WHERE id = ?`, id); err != nil {
			return err
		}
		return s.rec.RecordTx(ctx, tx, audit.Entry{Action: "secret_ref.delete", Target: refTarget(r), Before: refView(r)})
	})
}

// DeleteUserTx deletes a user's refs, for offboarding, and returns
// their names.
func DeleteUserTx(ctx context.Context, tx *sql.Tx, userID string) ([]string, error) {
	refs, err := listRefs(ctx, tx, userID)
	if err != nil {
		return nil, err
	}
	names := make([]string, len(refs))
	for i, r := range refs {
		names[i] = r.Name
	}
	_, err = tx.ExecContext(ctx, `DELETE FROM secret_refs WHERE owner_kind = ? AND owner_id = ?`, ownerUser, userID)
	return names, err
}
