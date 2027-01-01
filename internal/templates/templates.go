// Package templates is Tidepool's server templates (PRD §7.2, §7.28):
// admin-defined, versioned recipes for a server. Every publish makes a
// new, immutable version holding only the fields the admin set (a
// config.TemplateSpec); the template in effect is the global defaults
// block with that spec applied, worked out whenever it is read. Templates
// are stored in the database, or declared in the configuration file,
// where they are read-only and win over a database template of the same
// name; a declared template's versions are stored too, so servers can
// keep the version they were made from. Every write is recorded in the
// audit log in its own transaction, with a setup script as its size and
// SHA-256 rather than its content.
//
// Each public call reads the configuration once, so a reload can't mix
// two configurations' defaults or declared templates in one answer. A
// reload swaps the configuration before SyncConfig stores the declared
// templates' new versions: in between, a declared template whose fields
// changed is shown with its stored spec on the new defaults, and one the
// file newly declares isn't listed yet.
//
// Who may use a template is decided by permission sets (§7.26.4), by
// template id, so renaming a template doesn't change it; the API in
// internal/templates/templatesapi checks them.
package templates

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/permissions"
	"github.com/josegonzalez/tidepool/internal/secrets"
	"github.com/josegonzalez/tidepool/internal/store"
)

// Template sources.
const (
	SourceDatabase = "database"
	SourceConfig   = "config"
)

// ConfigIDPrefix starts the id of a template declared in the
// configuration file; the rest is its name in lower case.
const ConfigIDPrefix = "config:"

// PublishedByConfig is the publisher of a declared template's versions.
const PublishedByConfig = "config"

var (
	// ErrNotFound means there is no such template or version.
	ErrNotFound = errors.New("templates: not found")
	// ErrNameTaken means another template has the name, in any case, in
	// the database or the configuration file.
	ErrNameTaken = errors.New("templates: name taken")
	// ErrConfigManaged means the template is declared in the
	// configuration file, or hidden by one that is, and can't be changed
	// through the API.
	ErrConfigManaged = errors.New("templates: the template is managed in the configuration file")
	// ErrVersionConflict means the template's current version isn't the
	// one the change was made from: someone else published since.
	ErrVersionConflict = errors.New("templates: the template changed since it was read")
	// ErrRenamed means the template's name isn't the one the change was made
	// from.
	ErrRenamed = errors.New("templates: the template was renamed since it was read")
	// ErrInUse means a server that isn't terminated was made from the
	// template, which then can't be deleted.
	ErrInUse = errors.New("templates: a server uses the template")

	errUnchanged = errors.New("templates: unchanged")
)

// InvalidError is a name or spec that breaks the rules: each problem
// starts with the key it is about.
type InvalidError struct {
	Problems []string
}

func (e *InvalidError) Error() string { return "templates: " + strings.Join(e.Problems, "; ") }

// Field is the key of the first problem, or "" without one.
func (e *InvalidError) Field() string {
	if len(e.Problems) == 0 {
		return ""
	}
	key, _, _ := strings.Cut(e.Problems[0], ":")
	return key
}

// Template is a template at its current version.
type Template struct {
	ID   string
	Name string
	// Source is SourceDatabase or SourceConfig.
	Source string
	// Version is the current version, from 1.
	Version int
	// Spec is the fields the current version sets.
	Spec config.TemplateSpec
	// Settings is the template in effect: the defaults with Spec
	// applied.
	Settings config.TemplateSettings
	// Problems lists what makes Settings invalid against the defaults in
	// effect, such as a default changed so a warning is no longer shorter
	// than the idle timeout. A template with problems can't be used.
	Problems []string
	// HiddenByConfig marks a database template whose name a declared
	// template takes; it can be renamed or deleted, nothing else.
	HiddenByConfig bool
	// PublishedBy is the user who published the current version, or
	// PublishedByConfig, and PublishedByName their username.
	PublishedBy     string
	PublishedByName string
	PublishedAt     time.Time
	CreatedAt       time.Time
	UpdatedAt       time.Time
}

// ReadOnly reports whether the template's spec can't be published
// through the API.
func (t Template) ReadOnly() bool { return t.Source == SourceConfig || t.HiddenByConfig }

// Usable reports whether servers can be made from the template: it isn't
// hidden and its settings are valid.
func (t Template) Usable() bool { return !t.HiddenByConfig && len(t.Problems) == 0 }

// Version is one published version of a template.
type Version struct {
	TemplateID      string
	Version         int
	Spec            config.TemplateSpec
	Settings        config.TemplateSettings
	Problems        []string
	PublishedBy     string
	PublishedByName string
	PublishedAt     time.Time
	// ApplyPolicy records that the publisher asked to apply the
	// version's policy fields to running servers.
	ApplyPolicy bool
}

// Ref is a template's id and name, for resolving the names permission
// sets give.
type Ref struct {
	ID   string
	Name string
	// Hidden marks a database template a declared one hides: a name
	// resolves to the declared one.
	Hidden bool
}

// Options configures a Service.
type Options struct {
	Store    *store.Store
	Recorder *audit.Recorder
	// Config returns the configuration in effect: the defaults block and
	// the declared templates. Required.
	Config func() *config.Config
	// Clock is the system clock by default.
	Clock  clock.Clock
	Logger *slog.Logger
	// Changed, when set, is called after a template is created, renamed
	// or deleted through the service's writes, so what refers to
	// templates by name is checked again.
	Changed func(ctx context.Context)
	// SharingChanged, when set, is called with a template's id after a
	// new version of it turned sharing on or off (§7.17.1), so what its
	// servers' grants give is checked again.
	SharingChanged func(ctx context.Context, id string)
}

// Service manages templates.
type Service struct {
	st             *store.Store
	rec            *audit.Recorder
	cfg            func() *config.Config
	clock          clock.Clock
	logger         *slog.Logger
	changed        func(ctx context.Context)
	sharingChanged func(ctx context.Context, id string)
}

// New returns a Service.
func New(o Options) *Service {
	s := &Service{st: o.Store, rec: o.Recorder, cfg: o.Config, clock: o.Clock, logger: o.Logger, changed: o.Changed, sharingChanged: o.SharingChanged}
	if s.clock == nil {
		s.clock = clock.New()
	}
	if s.logger == nil {
		s.logger = slog.Default()
	}
	if s.changed == nil {
		s.changed = func(context.Context) {}
	}
	return s
}

func newID() string { return rand.Text() }

// ConfigID is the id of the template the configuration file declares as
// name.
func ConfigID(name string) string { return ConfigIDPrefix + strings.ToLower(name) }

type querier interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

type scanner interface{ Scan(dest ...any) error }

const templateQuery = `SELECT t.id, t.name, t.source, t.current_version, t.created_at, t.updated_at,
	v.spec, v.published_by, COALESCE(u.username, ''), v.published_at
	FROM templates t JOIN template_versions v ON v.template_id = t.id AND v.version = t.current_version
	LEFT JOIN users u ON u.id = v.published_by`

func scanTemplate(c *config.Config, sc scanner) (Template, error) {
	var t Template
	var spec string
	err := sc.Scan(&t.ID, &t.Name, &t.Source, &t.Version, &t.CreatedAt, &t.UpdatedAt,
		&spec, &t.PublishedBy, &t.PublishedByName, &t.PublishedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return Template{}, ErrNotFound
	}
	if err != nil {
		return Template{}, err
	}
	t.Spec = config.TemplateSpec(spec)
	t.Settings, t.Problems = resolve(c, t.Spec)
	if t.Source == SourceDatabase {
		_, t.HiddenByConfig = c.Templates.Find(t.Name)
	}
	return t, nil
}

// Base returns what a template inherits: the settings of a spec that
// sets nothing, from the defaults in effect.
func (s *Service) Base() config.TemplateSettings { return s.cfg().TemplateBase() }

// Resolve returns the settings of spec against the defaults and the
// providers in effect, and their problems, each starting with its key.
func (s *Service) Resolve(ctx context.Context, spec config.TemplateSpec) (config.TemplateSettings, []string, error) {
	c, err := s.view(ctx, s.st.ReadDB())
	if err != nil {
		return config.TemplateSettings{}, nil, err
	}
	settings, problems := resolve(c, spec)
	return settings, problems, nil
}

// view returns the configuration in effect with the providers
// (internal/providers) and the secret stores (internal/secretstores)
// stored in the database added to the declared ones, so a template may
// name either (§7.3, §7.19.2). The tables are read directly, through q,
// so a write reads them in its own transaction.
func (s *Service) view(ctx context.Context, q querier) (*config.Config, error) {
	c := s.cfg()
	provs, err := names(ctx, q, `SELECT name FROM providers`)
	if err != nil {
		return nil, fmt.Errorf("templates: reading the providers: %w", err)
	}
	stores, err := names(ctx, q, `SELECT name FROM secret_stores`)
	if err != nil {
		return nil, fmt.Errorf("templates: reading the secret stores: %w", err)
	}
	if len(provs)+len(stores) == 0 {
		return c, nil
	}
	v := *c
	v.Providers = slices.Clone(c.Providers)
	for _, n := range provs {
		v.Providers = append(v.Providers, config.Provider{Name: n})
	}
	v.SecretStores = slices.Clone(c.SecretStores)
	for _, n := range stores {
		v.SecretStores = append(v.SecretStores, secrets.Store{Name: n})
	}
	return &v, nil
}

// names reads a query's one column of names.
func names(ctx context.Context, q querier, query string) ([]string, error) {
	rows, err := q.QueryContext(ctx, query)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

// SecretStoreUsers returns who names each secret store, by the store's
// name in lower case: the templates listed, by name, and every other
// version a server that isn't terminated was made from, as "name v3",
// since such a server still fetches that version's secrets. It is for
// refusing to delete a store and for telling which are missing.
func (s *Service) SecretStoreUsers(ctx context.Context) (map[string][]string, error) {
	return s.storeUsers(ctx, func(set config.TemplateSettings) map[string]bool { return secrets.StoreNames(set.SecretRefs) })
}

// SecretStoreRefreshers returns, as SecretStoreUsers does, which of them
// refresh their servers' secrets from the store on an interval.
func (s *Service) SecretStoreRefreshers(ctx context.Context) (map[string][]string, error) {
	return s.storeUsers(ctx, RefreshedStores)
}

// RefreshedStores are the stores, in lower case, that the template's
// servers log in to on its secrets.refresh_interval; none without one. A
// ref with neither a variable nor a file is for a home file, which a
// refresh doesn't write.
func RefreshedStores(set config.TemplateSettings) map[string]bool {
	if set.Secrets.RefreshInterval == 0 {
		return nil
	}
	return secrets.StoreNames(slices.DeleteFunc(slices.Clone(set.SecretRefs), func(r secrets.Ref) bool { return r.Env == "" && r.File == "" }))
}

func (s *Service) storeUsers(ctx context.Context, stores func(config.TemplateSettings) map[string]bool) (map[string][]string, error) {
	q := s.st.ReadDB()
	c, err := s.view(ctx, q)
	if err != nil {
		return nil, err
	}
	list, err := s.list(ctx, c)
	if err != nil {
		return nil, err
	}
	out := map[string][]string{}
	current := map[string]int{}
	for _, t := range list {
		if t.HiddenByConfig {
			continue
		}
		current[t.ID] = t.Version
		for name := range stores(t.Settings) {
			out[name] = append(out[name], t.Name)
		}
	}
	rows, err := q.QueryContext(ctx, `SELECT DISTINCT t.id, t.name, v.version, v.spec FROM vms m
		JOIN template_versions v ON v.template_id = m.template_id AND v.version = m.template_version
		JOIN templates t ON t.id = v.template_id WHERE m.state != 'terminated' ORDER BY t.name, v.version`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var id, name, spec string
		var version int
		if err := rows.Scan(&id, &name, &version, &spec); err != nil {
			return nil, err
		}
		if current[id] == version {
			continue
		}
		settings, _ := resolve(c, config.TemplateSpec(spec))
		for store := range stores(settings) {
			out[store] = append(out[store], fmt.Sprintf("%s v%d", name, version))
		}
	}
	for _, names := range out {
		sort.Strings(names)
	}
	return out, rows.Err()
}

// UsingProvider returns the names of the templates listed whose provider
// is name, matched without regard to case, for refusing to delete it.
func (s *Service) UsingProvider(ctx context.Context, name string) ([]string, error) {
	list, err := s.List(ctx)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, t := range list {
		if !t.HiddenByConfig && strings.EqualFold(t.Settings.Provider, name) {
			out = append(out, t.Name)
		}
	}
	return out, nil
}

// resolve returns the settings of spec against c's defaults and their
// problems.
func resolve(c *config.Config, spec config.TemplateSpec) (config.TemplateSettings, []string) {
	settings, err := c.ResolveTemplate(spec)
	if ve, ok := errors.AsType[*config.ValidationError](err); ok {
		return settings, ve.Problems
	}
	// The provider must be one c declares (§7.3). It is checked here
	// rather than when the configuration is read, so a declared template
	// naming a provider the file doesn't declare is listed with the
	// problem instead of stopping startup.
	if _, ok := c.Providers.Find(settings.Provider); !ok {
		return settings, []string{fmt.Sprintf("provider: no provider is named %q", settings.Provider)}
	}
	// So must each secret ref's store (§7.19.2).
	var problems []string
	for i, r := range settings.SecretRefs {
		if _, ok := c.SecretStores.Find(r.Store); !ok {
			problems = append(problems, fmt.Sprintf("secret_refs[%d].store: no secret store is named %q", i, r.Store))
		}
	}
	if len(problems) > 0 {
		return settings, problems
	}
	return settings, nil
}

// declared reports whether a config template row is declared in c.
func declared(c *config.Config, t Template) bool {
	d, ok := c.Templates.Find(t.Name)
	return ok && ConfigID(d.Name) == t.ID
}

// List returns the declared templates and then the database's, each
// ordered by name.
func (s *Service) List(ctx context.Context) ([]Template, error) {
	c, err := s.view(ctx, s.st.ReadDB())
	if err != nil {
		return nil, err
	}
	return s.list(ctx, c)
}

func (s *Service) list(ctx context.Context, c *config.Config) ([]Template, error) {
	rows, err := s.st.ReadDB().QueryContext(ctx, templateQuery+` ORDER BY t.source = 'database', t.name`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []Template
	for rows.Next() {
		t, err := scanTemplate(c, rows)
		if err != nil {
			return nil, err
		}
		if t.Source == SourceConfig && !declared(c, t) {
			continue
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// get returns the template with the id; a config row the file no longer
// declares isn't found.
func get(ctx context.Context, c *config.Config, q querier, id string) (Template, error) {
	t, err := scanTemplate(c, q.QueryRowContext(ctx, templateQuery+` WHERE t.id = ?`, id))
	if err != nil {
		return Template{}, err
	}
	if t.Source == SourceConfig && !declared(c, t) {
		return Template{}, ErrNotFound
	}
	return t, nil
}

// Get returns the template with the id.
func (s *Service) Get(ctx context.Context, id string) (Template, error) {
	c, err := s.view(ctx, s.st.ReadDB())
	if err != nil {
		return Template{}, err
	}
	return get(ctx, c, s.st.ReadDB(), id)
}

// Find returns the template with the id or, failing that, the name; a
// name finds the declared template that hides a database one.
func (s *Service) Find(ctx context.Context, ref string) (Template, error) {
	list, err := s.List(ctx)
	if err != nil {
		return Template{}, err
	}
	for _, t := range list {
		if t.ID == ref {
			return t, nil
		}
	}
	for _, t := range list {
		if strings.EqualFold(t.Name, ref) && !t.HiddenByConfig {
			return t, nil
		}
	}
	return Template{}, ErrNotFound
}

// Refs returns every template's id and name.
func (s *Service) Refs(ctx context.Context) ([]Ref, error) {
	list, err := s.List(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]Ref, len(list))
	for i, t := range list {
		out[i] = Ref{ID: t.ID, Name: t.Name, Hidden: t.HiddenByConfig}
	}
	return out, nil
}

// Usable returns the templates servers can be made from that perms
// allow, ordered as List orders them.
func (s *Service) Usable(ctx context.Context, perms permissions.Permissions) ([]Template, error) {
	list, err := s.List(ctx)
	if err != nil {
		return nil, err
	}
	var out []Template
	for _, t := range list {
		if t.Usable() && perms.CanUseTemplate(t.ID) {
			out = append(out, t)
		}
	}
	return out, nil
}

// CheckUsable returns the template named by ref (an id or a name) when
// perms allow it and servers can be made from it. A template perms don't
// allow, or one a declared template hides, answers ErrNotFound, as one
// that doesn't exist does, so its existence doesn't show; one perms allow
// whose settings are invalid answers an *InvalidError.
func (s *Service) CheckUsable(ctx context.Context, perms permissions.Permissions, ref string) (Template, error) {
	t, err := s.Find(ctx, ref)
	if err != nil {
		return Template{}, err
	}
	if t.HiddenByConfig || !perms.CanUseTemplate(t.ID) {
		return Template{}, ErrNotFound
	}
	if len(t.Problems) > 0 {
		return Template{}, &InvalidError{Problems: t.Problems}
	}
	return t, nil
}

func checkName(name string) error {
	if !permissions.ValidTemplateName(name) {
		return &InvalidError{Problems: []string{"name: must be 1-64 letters, digits and . _ -, starting with a letter or digit"}}
	}
	return nil
}

// checkSpec resolves spec against c, refusing one whose settings are
// invalid.
func checkSpec(c *config.Config, spec config.TemplateSpec) (config.TemplateSettings, error) {
	settings, problems := resolve(c, spec)
	if spec == "" {
		// Never read as one that sets nothing, which is "{}".
		problems = []string{"spec: must be a JSON object"}
	}
	if len(problems) > 0 {
		return settings, &InvalidError{Problems: problems}
	}
	return settings, nil
}

// checkSave refuses valid settings that can't be saved as a new version.
func checkSave(settings config.TemplateSettings) error {
	if problems := settings.SaveProblems(); len(problems) > 0 {
		return &InvalidError{Problems: problems}
	}
	return nil
}

// checkCredentialsTx refuses a network home whose credentials some
// user's values already put over config.MaxHomeCredentialBytes, as its
// servers' plans couldn't carry them (§7.9.6.1).
func checkCredentialsTx(ctx context.Context, tx *sql.Tx, settings config.TemplateSettings) error {
	names := settings.HomeNetwork.Credentials
	if len(names) == 0 {
		return nil
	}
	args := []any{}
	for _, n := range names {
		args = append(args, n)
	}
	args = append(args, config.MaxHomeCredentialBytes)
	var user string
	var total int
	err := tx.QueryRowContext(ctx, `SELECT coalesce(u.username, c.user_id), sum(c.size) FROM home_credentials c
		LEFT JOIN users u ON u.id = c.user_id WHERE c.name IN (?`+strings.Repeat(", ?", len(names)-1)+`)
		GROUP BY c.user_id HAVING sum(c.size) > ? ORDER BY 1 LIMIT 1`, args...).Scan(&user, &total)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	return &InvalidError{Problems: []string{fmt.Sprintf("home_network.credentials: %s's values of these credentials are %d bytes, over the %d a template's may hold",
		user, total, config.MaxHomeCredentialBytes)}}
}

func target(t Template) audit.Target { return audit.Target{Type: "template", ID: t.ID, Name: t.Name} }

func insertVersion(ctx context.Context, tx *sql.Tx, id string, version int, spec config.TemplateSpec, by string, at time.Time, apply bool) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO template_versions (template_id, version, spec, published_by, published_at, apply_policy)
		VALUES (?, ?, ?, ?, ?, ?)`, id, version, string(spec), by, at, apply)
	return err
}

// Create adds a database template with spec as version 1, published by
// the user with the id by.
func (s *Service) Create(ctx context.Context, by, name string, spec config.TemplateSpec) (Template, error) {
	if err := checkName(name); err != nil {
		return Template{}, err
	}
	if _, ok := s.cfg().Templates.Find(name); ok {
		return Template{}, ErrNameTaken
	}
	now := s.clock.Now().UTC()
	id := newID()
	var t Template
	err := s.st.Tx(ctx, func(tx *sql.Tx) error {
		// The providers are read in the transaction, so one deleted at
		// the same time can't be named.
		c, err := s.view(ctx, tx)
		if err != nil {
			return err
		}
		settings, err := checkSpec(c, spec)
		if err != nil {
			return err
		}
		if err := checkSave(settings); err != nil {
			return err
		}
		if err := checkCredentialsTx(ctx, tx, settings); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO templates (id, name, source, current_version, created_at, updated_at)
			VALUES (?, ?, ?, 1, ?, ?)`, id, name, SourceDatabase, now, now)
		if isUnique(err) {
			return ErrNameTaken
		}
		if err != nil {
			return err
		}
		if err := insertVersion(ctx, tx, id, 1, spec, by, now, false); err != nil {
			return err
		}
		if t, err = get(ctx, c, tx, id); err != nil {
			return err
		}
		return s.rec.RecordTx(ctx, tx, audit.Entry{Action: "template.create", Target: target(t),
			After: map[string]any{"name": name, "version": 1, "spec": spec.AuditMap()}})
	})
	if err != nil {
		return Template{}, err
	}
	s.changed(ctx)
	return t, nil
}

// Change is a change to a database template: a new name, a new spec to
// publish as the next version, or both. Nil fields stay.
type Change struct {
	Name *string
	Spec *config.TemplateSpec
	// ApplyPolicy asks for the new version's policy fields to apply to
	// running servers (§7.28).
	ApplyPolicy bool
	// BaseVersion, when set, is the version the new spec was made from:
	// publishing answers ErrVersionConflict if the current version is
	// another, so a page opened before someone else's publish can't undo
	// it.
	BaseVersion *int
	// BaseName, when set, is the name the change was made from: a change to
	// a template that has another answers ErrRenamed, as a rename makes no
	// version.
	BaseName *string
}

// Published is what a change did.
type Published struct {
	Template Template
	// NewVersion reports whether a version was published: the spec
	// differed from the current one.
	NewVersion bool
	// Changed lists the dotted keys the new version changes, in value or
	// in being set or inherited, and PolicyChanged those of them that are
	// policy. Changed is never empty when a version was published, and
	// both are empty when none was.
	Changed       []string
	PolicyChanged []string
}

// changedKeys lists the keys whose values differ between two versions or
// that one sets and the other inherits.
func changedKeys(before, after config.TemplateSettings, a, b config.TemplateSpec) []string {
	set := map[string]bool{}
	for _, k := range config.ChangedKeys(before, after) {
		set[k] = true
	}
	ka, kb := a.Keys(), b.Keys()
	for _, k := range ka {
		if !slices.Contains(kb, k) {
			set[k] = true
		}
	}
	for _, k := range kb {
		if !slices.Contains(ka, k) {
			set[k] = true
		}
	}
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// Update renames a database template, publishes a new version of it, or
// both, in one transaction, as the user with the id by. A rename is
// allowed for a template a declared one hides, so the clash can be
// resolved; publishing to it, or changing a declared template, answers
// ErrConfigManaged. A spec equal to the current one publishes nothing,
// and one made from another version than the current answers
// ErrVersionConflict. A change made from another name than the current
// answers ErrRenamed.
func (s *Service) Update(ctx context.Context, by, id string, c Change) (Published, error) {
	if c.Name != nil {
		if err := checkName(*c.Name); err != nil {
			return Published{}, err
		}
	}
	var next config.TemplateSettings
	var out Published
	renamed, sharing := false, false
	err := s.st.Tx(ctx, func(tx *sql.Tx) error {
		cfg, err := s.view(ctx, tx)
		if err != nil {
			return err
		}
		if c.Spec != nil {
			if next, err = checkSpec(cfg, *c.Spec); err != nil {
				return err
			}
		}
		t, err := get(ctx, cfg, tx, id)
		if err != nil {
			return err
		}
		if t.Source == SourceConfig || (c.Spec != nil && t.HiddenByConfig) {
			return ErrConfigManaged
		}
		if c.Spec != nil && c.BaseVersion != nil && *c.BaseVersion != t.Version {
			return ErrVersionConflict
		}
		if c.BaseName != nil && *c.BaseName != t.Name {
			return ErrRenamed
		}
		did := false
		now := s.clock.Now().UTC()
		if c.Name != nil && *c.Name != t.Name {
			if decl, ok := cfg.Templates.Find(*c.Name); ok && !strings.EqualFold(decl.Name, t.Name) {
				return ErrNameTaken
			}
			_, err := tx.ExecContext(ctx, `UPDATE templates SET name = ?, updated_at = ? WHERE id = ?`, *c.Name, now, id)
			if isUnique(err) {
				return ErrNameTaken
			}
			if err != nil {
				return err
			}
			if err := s.rec.RecordTx(ctx, tx, audit.Entry{Action: "template.rename", Target: audit.Target{Type: "template", ID: id, Name: *c.Name},
				Before: map[string]any{"name": t.Name}, After: map[string]any{"name": *c.Name}}); err != nil {
				return err
			}
			did, renamed = true, true
		}
		if c.Spec != nil && *c.Spec != t.Spec {
			// Only a new version must meet the saving rules, so a version
			// saved before them can still be renamed.
			if err := checkSave(next); err != nil {
				return err
			}
			if err := checkCredentialsTx(ctx, tx, next); err != nil {
				return err
			}
			version := t.Version + 1
			if err := insertVersion(ctx, tx, id, version, *c.Spec, by, now, c.ApplyPolicy); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `UPDATE templates SET current_version = ?, updated_at = ? WHERE id = ?`, version, now, id); err != nil {
				return err
			}
			out.NewVersion = true
			sharing = t.Settings.Sharing != next.Sharing
			out.Changed = changedKeys(t.Settings, next, t.Spec, *c.Spec)
			for _, k := range out.Changed {
				if config.IsPolicyKey(k) {
					out.PolicyChanged = append(out.PolicyChanged, k)
				}
			}
			name := t.Name
			if c.Name != nil {
				name = *c.Name
			}
			if err := s.rec.RecordTx(ctx, tx, audit.Entry{Action: "template.publish", Target: audit.Target{Type: "template", ID: id, Name: name},
				Before: map[string]any{"version": t.Version, "spec": t.Spec.AuditMap()},
				After:  map[string]any{"version": version, "spec": c.Spec.AuditMap()},
				Details: map[string]any{"apply_policy_to_running": c.ApplyPolicy, "changed": out.Changed,
					"policy_changed": out.PolicyChanged}}); err != nil {
				return err
			}
			did = true
		}
		if !did {
			out.Template = t
			return errUnchanged
		}
		out.Template, err = get(ctx, cfg, tx, id)
		return err
	})
	if errors.Is(err, errUnchanged) {
		audit.Skip(ctx)
		return out, nil
	}
	if err != nil {
		return Published{}, err
	}
	if renamed {
		s.changed(ctx)
	}
	if sharing && s.sharingChanged != nil {
		s.sharingChanged(ctx, id)
	}
	return out, nil
}

// Delete deletes a database template and its versions. A template a
// declared one hides can be deleted; a declared one answers
// ErrConfigManaged, and one a server that isn't terminated was made from
// ErrInUse.
func (s *Service) Delete(ctx context.Context, id string) error {
	cfg := s.cfg()
	err := s.st.Tx(ctx, func(tx *sql.Tx) error {
		t, err := get(ctx, cfg, tx, id)
		if err != nil {
			return err
		}
		if t.Source == SourceConfig {
			return ErrConfigManaged
		}
		// A server keeps its template, so one in use stays (409
		// template_in_use); terminated servers keep only its id.
		var n int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM vms WHERE template_id = ? AND state != 'terminated'`, id).Scan(&n); err != nil {
			return err
		}
		if n > 0 {
			return ErrInUse
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM template_versions WHERE template_id = ?`, id); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM templates WHERE id = ?`, id); err != nil {
			return err
		}
		return s.rec.RecordTx(ctx, tx, audit.Entry{Action: "template.delete", Target: target(t),
			Before: map[string]any{"name": t.Name, "version": t.Version, "spec": t.Spec.AuditMap()}})
	})
	if err == nil {
		s.changed(ctx)
	}
	return err
}

const versionQuery = `SELECT v.template_id, v.version, v.spec, v.published_by, COALESCE(u.username, ''), v.published_at, v.apply_policy
	FROM template_versions v LEFT JOIN users u ON u.id = v.published_by`

func scanVersion(c *config.Config, sc scanner) (Version, error) {
	var v Version
	var spec string
	err := sc.Scan(&v.TemplateID, &v.Version, &spec, &v.PublishedBy, &v.PublishedByName, &v.PublishedAt, &v.ApplyPolicy)
	if errors.Is(err, sql.ErrNoRows) {
		return Version{}, ErrNotFound
	}
	if err != nil {
		return Version{}, err
	}
	v.Spec = config.TemplateSpec(spec)
	v.Settings, v.Problems = resolve(c, v.Spec)
	return v, nil
}

// Versions returns the template's versions, newest first.
func (s *Service) Versions(ctx context.Context, id string) ([]Version, error) {
	q := s.st.ReadDB()
	c, err := s.view(ctx, q)
	if err != nil {
		return nil, err
	}
	if _, err := get(ctx, c, q, id); err != nil {
		return nil, err
	}
	rows, err := q.QueryContext(ctx, versionQuery+` WHERE v.template_id = ? ORDER BY v.version DESC`, id)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []Version
	for rows.Next() {
		v, err := scanVersion(c, rows)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// Version returns one version of the template.
func (s *Service) Version(ctx context.Context, id string, version int) (Version, error) {
	q := s.st.ReadDB()
	c, err := s.view(ctx, q)
	if err != nil {
		return Version{}, err
	}
	if _, err := get(ctx, c, q, id); err != nil {
		return Version{}, err
	}
	return scanVersion(c, q.QueryRowContext(ctx, versionQuery+` WHERE v.template_id = ? AND v.version = ?`, id, version))
}

// SyncConfig stores the declared templates: a template the file declares
// for the first time gets version 1, and one whose fields changed gets
// the next version, published by PublishedByConfig and recorded with the
// system actor. Call it at startup and after every reload. A template the
// file stops declaring keeps its row and versions, for the servers made
// from them, but isn't listed. It reports whether it stored anything;
// unlike the API's writes it doesn't call Options.Changed, as its callers
// check what refers to templates themselves.
func (s *Service) SyncConfig(ctx context.Context) (bool, error) {
	declared := append(config.Templates(nil), s.cfg().Templates...)
	sort.Slice(declared, func(i, j int) bool { return strings.ToLower(declared[i].Name) < strings.ToLower(declared[j].Name) })
	changed := false
	for _, d := range declared {
		did, err := s.syncOne(ctx, d)
		if err != nil {
			return changed, err
		}
		changed = changed || did
	}
	return changed, nil
}

func (s *Service) syncOne(ctx context.Context, d config.Template) (bool, error) {
	id := ConfigID(d.Name)
	did := false
	err := s.st.Tx(ctx, func(tx *sql.Tx) error {
		now := s.clock.Now().UTC()
		var name, spec string
		var version int
		err := tx.QueryRowContext(ctx, `SELECT t.name, t.current_version, v.spec FROM templates t
			JOIN template_versions v ON v.template_id = t.id AND v.version = t.current_version WHERE t.id = ?`, id).
			Scan(&name, &version, &spec)
		tgt := audit.Target{Type: "template", ID: id, Name: d.Name}
		details := map[string]any{"source": SourceConfig}
		switch {
		case errors.Is(err, sql.ErrNoRows):
			if _, err := tx.ExecContext(ctx, `INSERT INTO templates (id, name, source, current_version, created_at, updated_at)
				VALUES (?, ?, ?, 1, ?, ?)`, id, d.Name, SourceConfig, now, now); err != nil {
				return err
			}
			if err := insertVersion(ctx, tx, id, 1, d.Spec, PublishedByConfig, now, false); err != nil {
				return err
			}
			did = true
			return s.rec.RecordTx(ctx, tx, audit.Entry{Actor: &audit.System, Action: "template.create", Target: tgt,
				After: map[string]any{"name": d.Name, "version": 1, "spec": d.Spec.AuditMap()}, Details: details})
		case err != nil:
			return err
		}
		if name != d.Name {
			if _, err := tx.ExecContext(ctx, `UPDATE templates SET name = ?, updated_at = ? WHERE id = ?`, d.Name, now, id); err != nil {
				return err
			}
			if err := s.rec.RecordTx(ctx, tx, audit.Entry{Actor: &audit.System, Action: "template.rename", Target: tgt,
				Before: map[string]any{"name": name}, After: map[string]any{"name": d.Name}, Details: details}); err != nil {
				return err
			}
			did = true
		}
		if config.TemplateSpec(spec) == d.Spec {
			return nil
		}
		if err := insertVersion(ctx, tx, id, version+1, d.Spec, PublishedByConfig, now, false); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE templates SET current_version = ?, updated_at = ? WHERE id = ?`, version+1, now, id); err != nil {
			return err
		}
		did = true
		return s.rec.RecordTx(ctx, tx, audit.Entry{Actor: &audit.System, Action: "template.publish", Target: tgt,
			Before: map[string]any{"version": version, "spec": config.TemplateSpec(spec).AuditMap()},
			After:  map[string]any{"version": version + 1, "spec": d.Spec.AuditMap()}, Details: details})
	})
	return did, err
}

func isUnique(err error) bool {
	return err != nil && strings.Contains(err.Error(), "UNIQUE constraint failed")
}
