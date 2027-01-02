package providers

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/store"
)

// Provider is one provider: it runs one call.
type Provider interface {
	// Call runs req and returns the provider's response. A mode the
	// provider doesn't support answers an *Error that is ErrUnsupported;
	// any other failure is an *Error.
	Call(ctx context.Context, req Request) (Response, error)
}

// Factory makes the Provider for a declared provider. It is called for
// every call, with the declaration in effect, so a reload reaches the
// next call.
type Factory func(p config.Provider) (Provider, error)

// Health is a provider's health (§7.3.4).
type Health string

// The healths.
const (
	HealthHealthy  Health = "healthy"
	HealthDegraded Health = "degraded"
)

// DefaultDegradeAfter is how many calls in a row must fail, for reasons
// that aren't the caller's, before a provider is degraded.
const DefaultDegradeAfter = 3

// StateKindScript is the provider_state kind of a script's state blob.
const StateKindScript = "script"

// Options configures a Service.
type Options struct {
	Store *store.Store
	// Recorder records the writes in the audit log. Required for them.
	Recorder *audit.Recorder
	// Config returns the configuration in effect. Required.
	Config func() *config.Config
	// New makes a Provider for a declaration. Required.
	New Factory
	// DegradeAfter is DefaultDegradeAfter when zero.
	DegradeAfter int
	// HealthChanged, when set, is called after a provider's health
	// changes, outside the Service's lock.
	HealthChanged func(name string, h Health, err error)
	// InUse, when set, returns the names of the templates that name a
	// provider, which then can't be deleted.
	InUse func(ctx context.Context, provider string) ([]string, error)
	// Needed, when set, returns what a database provider with the id made
	// that only it can end, which then keeps it from being deleted.
	Needed func(ctx context.Context, q Querier, id string) (Needs, error)
	// EnvKey seals the environments of database providers (LoadEnvKey).
	// When empty, a key is made for the Service's life, which suits only
	// tests: tidepool server always loads the key file.
	EnvKey []byte
	// Rekey, when set, gives a stored state row of kind, bound to the
	// resource key from, as it must be stored under the key to, for
	// MoveStateTx: a provider type that seals its records with their key
	// (tofu.Rekey) opens and seals them again. Rows are moved as they
	// are without it.
	Rekey  RekeyFunc
	Clock  clock.Clock
	Logger *slog.Logger
}

// RekeyFunc gives a stored state row of kind, kept under the resource
// key from, as it is to be kept under to.
type RekeyFunc func(kind, from, to string, data []byte) ([]byte, error)

// Service calls providers by name, keeping their state blobs and their
// health.
type Service struct {
	st           *store.Store
	rec          *audit.Recorder
	cfg          func() *config.Config
	inUseFn      func(ctx context.Context, provider string) ([]string, error)
	needed       func(ctx context.Context, q Querier, id string) (Needs, error)
	newProvider  Factory
	degradeAfter int
	changed      func(name string, h Health, err error)
	clock        clock.Clock
	logger       *slog.Logger
	envKey       []byte
	rekey        RekeyFunc

	mu     sync.Mutex
	health map[string]*healthEntry
	// notifyMu keeps health callbacks in the order of the changes.
	notifyMu sync.Mutex
	// locks hold a resource's state from the call that loads it to the
	// save, so concurrent calls don't overwrite each other's.
	locks keyLocks
}

type healthEntry struct {
	// name is the provider's name as last called.
	name        string
	failures    int
	degraded    bool
	since       time.Time
	lastError   string
	unsupported map[Mode]bool
}

// New returns a Service.
func New(o Options) *Service {
	s := &Service{st: o.Store, rec: o.Recorder, cfg: o.Config, inUseFn: o.InUse, needed: o.Needed, newProvider: o.New,
		degradeAfter: o.DegradeAfter, changed: o.HealthChanged, clock: o.Clock, logger: o.Logger, envKey: o.EnvKey, rekey: o.Rekey,
		health: map[string]*healthEntry{}, locks: keyLocks{m: map[string]*keyLock{}}}
	switch len(s.envKey) {
	case 0:
		s.envKey = make([]byte, EnvKeySize)
		_, _ = rand.Read(s.envKey)
	case EnvKeySize:
	default:
		panic(fmt.Sprintf("providers: the environment key must be %d bytes", EnvKeySize))
	}
	if s.degradeAfter <= 0 {
		s.degradeAfter = DefaultDegradeAfter
	}
	if s.clock == nil {
		s.clock = clock.New()
	}
	if s.logger == nil {
		s.logger = slog.Default()
	}
	if s.needed == nil {
		s.needed = func(context.Context, Querier, string) (Needs, error) { return Needs{}, nil }
	}
	if s.changed == nil {
		s.changed = func(string, Health, error) {}
	}
	return s
}

// Info is a provider and what is known about its health.
type Info struct {
	// ID is ConfigID(Name) for a provider the configuration file
	// declares.
	ID   string
	Name string
	Type string
	// Script is a script provider's script and its timeout: for a
	// database provider, its file name in the scripts folder.
	Script config.ProviderScript
	// Module is an OpenTofu provider's module and its timeout: for a
	// database provider, its folder's name in the scripts folder.
	Module config.ProviderModule
	// Env are the variables the provider sets, by name: their values are
	// never shown.
	Env []EnvInfo
	// PassEnv is a declared provider's; database providers have none.
	PassEnv []string
	// Source is SourceConfig or SourceDatabase.
	Source string
	// HiddenByConfig marks a database provider whose name the
	// configuration file declares: the declared one is used, and this
	// one can only be deleted.
	HiddenByConfig bool
	// CreatedAt and UpdatedAt are a database provider's.
	CreatedAt, UpdatedAt time.Time
	Health               Health
	// HealthSince is when the health last changed; zero before then.
	HealthSince time.Time
	// LastError is the last failure that counted against the provider's
	// health, or "".
	LastError string
	// Unsupported lists the modes the provider has answered it doesn't
	// support since the server started, in Modes' order.
	Unsupported []Mode
}

// EnvInfo is a variable a provider sets: its name, and whether its value
// isn't empty.
type EnvInfo struct {
	Name string
	Set  bool
}

// ReadOnly reports whether the API may not change the provider.
func (in Info) ReadOnly() bool { return in.Source == SourceConfig || in.HiddenByConfig }

func envInfo(e config.EnvVars) []EnvInfo {
	out := make([]EnvInfo, len(e))
	for i, v := range e {
		out[i] = EnvInfo{Name: v.Name, Set: v.Value != ""}
	}
	return out
}

// ScriptDir returns the scripts folder of the data directory in effect.
func (s *Service) ScriptDir() string { return ScriptDir(s.cfg().Storage.DataDir) }

func (s *Service) scriptDir() string { return s.ScriptDir() }

// Scripts returns the names of the scripts in the scripts folder that a
// database provider can use.
func (s *Service) Scripts() ([]string, error) { return ListScripts(s.scriptDir()) }

// Modules returns the names of the module folders in the scripts folder
// that a database OpenTofu provider can use.
func (s *Service) Modules() ([]string, error) { return ListModules(s.scriptDir()) }

// AllowedEnv returns the variables database providers may set, as the
// configuration file in effect lists them.
func (s *Service) AllowedEnv() []string { return append([]string{}, s.cfg().ProvidersAllowedEnv...) }

// Exists reports whether a provider has the name, without regard to
// case, in the configuration file or the database.
func (s *Service) Exists(ctx context.Context, name string) (bool, error) {
	if _, ok := s.cfg().Providers.Find(name); ok {
		return true, nil
	}
	_, err := findRecord(ctx, s.st.ReadDB(), name)
	if errors.Is(err, ErrNotFound) {
		return false, nil
	}
	return err == nil, err
}

// List returns the providers the configuration file declares and then
// the database's, each ordered by name.
func (s *Service) List(ctx context.Context) ([]Info, error) {
	decl := slices.Clone(s.cfg().Providers)
	sort.Slice(decl, func(i, j int) bool { return strings.ToLower(decl[i].Name) < strings.ToLower(decl[j].Name) })
	out := make([]Info, 0, len(decl))
	for _, d := range decl {
		out = append(out, s.configInfo(d))
	}
	recs, err := listRecords(ctx, s.st.ReadDB())
	if err != nil {
		return nil, err
	}
	for _, r := range recs {
		out = append(out, s.dbInfo(r))
	}
	return out, nil
}

// Get returns the provider with the id.
func (s *Service) Get(ctx context.Context, id string) (Info, error) {
	if name, ok := strings.CutPrefix(id, ConfigIDPrefix); ok {
		d, found := s.cfg().Providers.Find(name)
		if !found || ConfigID(d.Name) != id {
			return Info{}, ErrNotFound
		}
		return s.configInfo(d), nil
	}
	r, err := getRecord(ctx, s.st.ReadDB(), id)
	if err != nil {
		return Info{}, err
	}
	return s.dbInfo(r), nil
}

func (s *Service) configInfo(d config.Provider) Info {
	in := Info{ID: ConfigID(d.Name), Name: d.Name, Type: d.Type, Source: SourceConfig, Script: d.Script,
		Module: d.Module, Env: envInfo(d.Env), PassEnv: slices.Clone(d.PassEnv)}
	s.withHealth(&in)
	return in
}

func (s *Service) dbInfo(r record) Info {
	env, err := s.openEnv(r)
	if err != nil {
		s.logger.Error("providers: "+err.Error(), slog.String("provider", r.Name))
	}
	d := r.decl(env)
	in := Info{ID: r.ID, Name: r.Name, Type: r.Type, Source: SourceDatabase, Script: d.Script,
		Module: d.Module, Env: envInfo(d.Env), PassEnv: []string{}, CreatedAt: r.CreatedAt, UpdatedAt: r.UpdatedAt}
	if _, hidden := s.cfg().Providers.Find(r.Name); hidden {
		// Its name's health is the declared provider's.
		in.HiddenByConfig, in.Health = true, HealthHealthy
		return in
	}
	s.withHealth(&in)
	return in
}

// withHealth fills in the health of the provider called in.Name.
func (s *Service) withHealth(in *Info) {
	s.mu.Lock()
	defer s.mu.Unlock()
	in.Health = HealthHealthy
	e := s.health[strings.ToLower(in.Name)]
	if e == nil {
		return
	}
	if e.degraded {
		in.Health = HealthDegraded
	}
	in.HealthSince, in.LastError = e.since, e.lastError
	for _, m := range Modes {
		if e.unsupported[m] {
			in.Unsupported = append(in.Unsupported, m)
		}
	}
}

// forget drops what is known about the named provider's health.
func (s *Service) forget(name string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.health, strings.ToLower(name))
}

// inUse returns the templates that name the provider.
func (s *Service) inUse(ctx context.Context, name string) ([]string, error) {
	if s.inUseFn == nil {
		return nil, nil
	}
	return s.inUseFn(ctx, name)
}

// openEnv opens a database provider's sealed environment.
func (s *Service) openEnv(r record) (map[string]string, error) {
	return openEnv(s.envKey, r.ID, r.sealed)
}

// effective returns the declaration a call to the named provider runs
// with, and the provider's id: the configuration file's, or else the
// database's, with its script and its variables checked again under the
// configuration in effect, and the script resolved in the scripts
// folder. A database provider that can't be run is an *Error of
// KindStart.
func (s *Service) effective(ctx context.Context, name string) (config.Provider, string, error) {
	c := s.cfg()
	if d, ok := c.Providers.Find(name); ok {
		return d, ConfigID(d.Name), nil
	}
	r, err := findRecord(ctx, s.st.ReadDB(), name)
	if errors.Is(err, ErrNotFound) {
		return config.Provider{}, "", fmt.Errorf("%w: %q", ErrUnknownProvider, name)
	}
	if err != nil {
		return config.Provider{}, "", fmt.Errorf("providers: reading %s: %w", name, err)
	}
	fail := func(err error) (config.Provider, string, error) {
		return config.Provider{Name: r.Name}, r.ID, &Error{Provider: r.Name, Kind: KindStart, Err: err}
	}
	env, err := s.openEnv(r)
	if err != nil {
		return fail(err)
	}
	for _, n := range slices.Sorted(maps.Keys(env)) {
		if p := EnvProblem(c, n); p != "" {
			return fail(fmt.Errorf("env %s", p))
		}
	}
	d := r.decl(env)
	dir := ScriptDir(c.Storage.DataDir)
	if r.Type == config.ProviderTypeOpenTofu {
		if d.Module.Path, err = ResolveModule(dir, r.Script); err != nil {
			return fail(err)
		}
		return d, r.ID, nil
	}
	if d.Script.Path, err = ResolveScript(dir, r.Script); err != nil {
		return fail(err)
	}
	return d, r.ID, nil
}

// ConfigReloaded forgets the health of the providers whose names a reload
// added to or removed from the configuration file: a name's health
// belonged to the provider it no longer names.
func (s *Service) ConfigReloaded(old, next *config.Config) {
	for _, pair := range [][2]config.Providers{{old.Providers, next.Providers}, {next.Providers, old.Providers}} {
		for _, d := range pair[0] {
			if _, ok := pair[1].Find(d.Name); !ok {
				s.forget(d.Name)
			}
		}
	}
}

// Health returns the named provider's health; an unknown provider is
// healthy, as nothing is known against it.
func (s *Service) Health(name string) Health {
	s.mu.Lock()
	defer s.mu.Unlock()
	if e := s.health[strings.ToLower(name)]; e != nil && e.degraded {
		return HealthDegraded
	}
	return HealthHealthy
}

// Call runs req on the named provider. resource names what the call is
// about, such as "vm:<id>": its stored state blob is handed to the
// provider, and the one the response gives is stored, both under the
// provider's name. An empty resource has no state, for list, regions,
// sizes and modes. A result that doesn't fit the mode is an *Error of
// KindResponse. Every outcome but a cancelled call and that of modes
// updates the provider's health.
func (s *Service) Call(ctx context.Context, name, resource string, req Request) (Response, error) {
	return s.call(ctx, name, resource, req, nil)
}

// CallChecked is Call with check run once the resource is held, right
// before the provider is called: an error from it is returned without
// calling the provider. A caller checks there what a holder of the
// resource (LockState) may change, such as whether a server took the
// instance over, and records there that the provider is called.
func (s *Service) CallChecked(ctx context.Context, name, resource string, req Request, check func(context.Context) error) (Response, error) {
	return s.call(ctx, name, resource, req, check)
}

func (s *Service) call(ctx context.Context, name, resource string, req Request, check func(context.Context) error) (Response, error) {
	if !req.Mode.Valid() {
		return Response{}, fmt.Errorf("%w: %q", ErrInvalidMode, req.Mode)
	}
	d, id, err := s.effective(ctx, name)
	if perr, ok := errors.AsType[*Error](err); ok {
		// A script that can't be run counts against the provider.
		perr.Mode = req.Mode
		s.record(d.Name, req.Mode, perr, "")
		return Response{}, perr
	}
	if err != nil {
		return Response{}, err
	}
	if !IsProbe(ctx) && s.Health(d.Name) == HealthDegraded {
		// Only probes call a degraded provider (§7.34.4).
		return Response{}, &DegradedError{Provider: d.Name}
	}
	req.Version, req.Provider, req.State = ContractVersion, d.Name, nil
	req.ProviderID, req.Resource = id, resource
	key := stateKey(id, resource)
	if resource != "" {
		// The resource's state is held from here to the save. A caller
		// that gives up while another call holds it is cancelled, or
		// timed out, without the provider being called or blamed.
		unlock, err := s.locks.lock(ctx, key)
		if err != nil {
			kind := KindCancelled
			if errors.Is(err, context.DeadlineExceeded) {
				kind = KindTimeout
			}
			return Response{}, &Error{Provider: d.Name, Mode: req.Mode, Kind: kind, Err: err}
		}
		defer unlock()
		state, err := s.loadState(ctx, key)
		if err != nil {
			return Response{}, err
		}
		req.State = state
	}
	p, err := s.newProvider(d)
	if err != nil {
		return Response{}, err
	}
	if check != nil {
		if err := check(ctx); err != nil {
			return Response{}, err
		}
	}
	resp, err := p.Call(ctx, req)
	if err == nil {
		if cerr := CheckResult(req.Mode, resp); cerr != nil {
			err = &Error{Provider: d.Name, Mode: req.Mode, Kind: KindResponse, Err: cerr}
		}
	}
	s.record(d.Name, req.Mode, err, req.Secret)
	if err != nil {
		return Response{}, err
	}
	if resp.State.Set {
		if resource == "" {
			s.logger.Warn("provider: a state was returned for a call without a resource and was dropped",
				slog.String("provider", d.Name), slog.String("mode", string(req.Mode)))
		} else if err := s.saveState(context.WithoutCancel(ctx), key, resp.State); err != nil {
			// What the call did is saved even when its caller has gone,
			// or the next call would be handed a stale state.
			return Response{}, err
		}
	}
	return resp, nil
}

// record updates the provider's health with a call's outcome, keeping
// secret, when set, out of the error it records.
//
// modes changes nothing: a list a script holds says nothing of whether
// the provider works, and its callers go on without it.
func (s *Service) record(name string, mode Mode, err error, secret string) {
	if mode == ModeModes {
		return
	}
	var perr *Error
	if err != nil && !errors.As(err, &perr) {
		// Not the provider's doing, such as a factory error.
		return
	}
	// Changes are told in the order they happen.
	s.notifyMu.Lock()
	defer s.notifyMu.Unlock()
	s.mu.Lock()
	k := strings.ToLower(name)
	e := s.health[k]
	if e == nil {
		e = &healthEntry{unsupported: map[Mode]bool{}}
		s.health[k] = e
	}
	e.name = name
	was := e.degraded
	switch {
	case err == nil:
		e.failures, e.degraded = 0, false
		delete(e.unsupported, mode)
	case perr.Kind == KindUnsupported:
		e.unsupported[mode] = true
	case perr.Degrades():
		e.failures++
		e.lastError = perr.Error()
		if secret != "" {
			e.lastError = strings.ReplaceAll(e.lastError, secret, "***")
		}
		if e.failures >= s.degradeAfter {
			e.degraded = true
		}
	}
	changed := was != e.degraded
	if changed {
		e.since = s.clock.Now().UTC()
	}
	h := HealthHealthy
	if e.degraded {
		h = HealthDegraded
	}
	s.mu.Unlock()
	if !changed {
		return
	}
	if h == HealthDegraded {
		s.logger.Warn("provider degraded", slog.String("provider", name), slog.String("error", perr.Error()))
	} else {
		s.logger.Info("provider recovered", slog.String("provider", name))
	}
	s.changed(name, h, err)
}

// stateKey is the provider_state key of a resource: the provider's id,
// a slash and the resource. Keying by id, rather than name, keeps a
// provider made again with a deleted one's name from inheriting its
// state.
func stateKey(id, resource string) string {
	return id + "/" + resource
}

// StateKey is the provider_state key of the request's resource. A
// provider type that keeps state of its own keys it by this, so it is
// deleted with the provider (Service.Delete) and the resource
// (Service.DeleteState).
func (r Request) StateKey() string { return stateKey(r.ProviderID, r.Resource) }

// StatePrefix is the start of the provider_state keys of every resource
// of the provider with the id.
func StatePrefix(id string) string { return stateKey(id, "") }

// providerID returns the id of the provider a name calls.
func (s *Service) providerID(ctx context.Context, name string) (string, error) {
	if d, ok := s.cfg().Providers.Find(name); ok {
		return ConfigID(d.Name), nil
	}
	r, err := findRecord(ctx, s.st.ReadDB(), name)
	if errors.Is(err, ErrNotFound) {
		return "", fmt.Errorf("%w: %q", ErrUnknownProvider, name)
	}
	return r.ID, err
}

// ID returns the id of the provider the name calls, which keys its
// state: ConfigID for a declared provider, or ErrUnknownProvider.
func (s *Service) ID(ctx context.Context, name string) (string, error) {
	return s.providerID(ctx, name)
}

// State returns the stored state blob of the named provider's resource,
// or nil when there is none.
func (s *Service) State(ctx context.Context, name, resource string) (json.RawMessage, error) {
	id, err := s.providerID(ctx, name)
	if err != nil {
		return nil, err
	}
	return s.loadState(ctx, stateKey(id, resource))
}

// DeleteState deletes the stored state of the named provider's
// resource, of every kind, for when the resource is gone for good.
func (s *Service) DeleteState(ctx context.Context, name, resource string) error {
	id, err := s.providerID(ctx, name)
	if err != nil {
		return err
	}
	key := stateKey(id, resource)
	unlock, err := s.locks.lock(ctx, key)
	if err != nil {
		return err
	}
	defer unlock()
	_, err = s.st.DB().ExecContext(ctx, `DELETE FROM provider_state WHERE resource_key = ?`, key)
	return err
}

// DeleteStateTx is DeleteState in tx, for the provider with the id. The
// caller holds the resource (LockState).
func (s *Service) DeleteStateTx(ctx context.Context, tx *sql.Tx, providerID, resource string) error {
	_, err := tx.ExecContext(ctx, `DELETE FROM provider_state WHERE resource_key = ?`, stateKey(providerID, resource))
	return err
}

// LockState holds the named provider's resources, as a call does, until
// the returned unlock: calls for them, and DeleteState, wait meanwhile.
// They are locked in a fixed order, so two holders can't deadlock.
func (s *Service) LockState(ctx context.Context, name string, resources ...string) (func(), error) {
	id, err := s.providerID(ctx, name)
	if err != nil {
		return nil, err
	}
	keys := make([]string, 0, len(resources))
	for _, r := range resources {
		// "" names no resource, and calls without one hold nothing.
		if r != "" {
			keys = append(keys, stateKey(id, r))
		}
	}
	slices.Sort(keys)
	keys = slices.Compact(keys)
	var unlocks []func()
	unlock := func() {
		for _, u := range slices.Backward(unlocks) {
			u()
		}
	}
	for _, k := range keys {
		u, err := s.locks.lock(ctx, k)
		if err != nil {
			unlock()
			return nil, err
		}
		unlocks = append(unlocks, u)
	}
	return unlock, nil
}

// MoveStateTx, in tx, replaces the stored state of every kind of the
// provider's resource to with from's, for when a server takes over an
// instance whose state another resource holds. from's state is gone
// after; to's is dropped even when from has none, as it was another
// instance's. Each row is re-keyed (Options.Rekey) for its new key. The
// caller holds both resources (LockState).
func (s *Service) MoveStateTx(ctx context.Context, tx *sql.Tx, providerID, from, to string) error {
	if from == to {
		return nil
	}
	fromKey, toKey := stateKey(providerID, from), stateKey(providerID, to)
	if _, err := tx.ExecContext(ctx, `DELETE FROM provider_state WHERE resource_key = ?`, toKey); err != nil {
		return err
	}
	rows, err := tx.QueryContext(ctx, `SELECT kind, state FROM provider_state WHERE resource_key = ?`, fromKey)
	if err != nil {
		return err
	}
	type moved struct {
		kind  string
		state []byte
	}
	var all []moved
	for rows.Next() {
		var m moved
		// The columns are the table's, so Scan can't fail.
		_ = rows.Scan(&m.kind, &m.state)
		all = append(all, m)
	}
	if err := rows.Close(); err != nil {
		return err
	}
	for _, m := range all {
		state := m.state
		if s.rekey != nil && state != nil {
			if state, err = s.rekey(m.kind, fromKey, toKey, state); err != nil {
				return fmt.Errorf("providers: moving the %s state of %s: %w", m.kind, fromKey, err)
			}
		}
		if _, err := tx.ExecContext(ctx, `UPDATE provider_state SET resource_key = ?, state = ? WHERE resource_key = ? AND kind = ?`,
			toKey, state, fromKey, m.kind); err != nil {
			return err
		}
	}
	return nil
}

func (s *Service) loadState(ctx context.Context, key string) (json.RawMessage, error) {
	var state []byte
	err := s.st.ReadDB().QueryRowContext(ctx, `SELECT state FROM provider_state WHERE resource_key = ? AND kind = ?`,
		key, StateKindScript).Scan(&state)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("providers: reading the state of %s: %w", key, err)
	}
	return state, nil
}

func (s *Service) saveState(ctx context.Context, key string, c StateChange) error {
	var err error
	if c.Value == nil {
		_, err = s.st.DB().ExecContext(ctx, `DELETE FROM provider_state WHERE resource_key = ? AND kind = ?`, key, StateKindScript)
	} else {
		_, err = s.st.DB().ExecContext(ctx, `INSERT INTO provider_state (resource_key, kind, state, updated_at) VALUES (?, ?, ?, ?)
			ON CONFLICT (resource_key, kind) DO UPDATE SET state = excluded.state, updated_at = excluded.updated_at`,
			key, StateKindScript, []byte(c.Value), s.clock.Now().UTC())
	}
	if err != nil {
		return fmt.Errorf("providers: storing the state of %s: %w", key, err)
	}
	return nil
}

// keyLocks are mutexes by key, kept only while held or waited for.
type keyLocks struct {
	mu sync.Mutex
	m  map[string]*keyLock
}

type keyLock struct {
	// held has a value while the lock is held.
	held chan struct{}
	// n counts the holder and the waiters.
	n int
}

// lock locks key and returns its unlock, or ctx's error when ctx ends
// first.
func (k *keyLocks) lock(ctx context.Context, key string) (func(), error) {
	k.mu.Lock()
	l := k.m[key]
	if l == nil {
		l = &keyLock{held: make(chan struct{}, 1)}
		k.m[key] = l
	}
	l.n++
	k.mu.Unlock()
	release := func() {
		k.mu.Lock()
		if l.n--; l.n == 0 {
			delete(k.m, key)
		}
		k.mu.Unlock()
	}
	select {
	case l.held <- struct{}{}:
		return func() {
			<-l.held
			release()
		}, nil
	case <-ctx.Done():
		release()
		return nil, ctx.Err()
	}
}

// waiting returns how many calls hold or wait for key.
func (k *keyLocks) waiting(key string) int {
	k.mu.Lock()
	defer k.mu.Unlock()
	if l := k.m[key]; l != nil {
		return l.n
	}
	return 0
}
