package providers

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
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
	InUse  func(ctx context.Context, provider string) ([]string, error)
	Clock  clock.Clock
	Logger *slog.Logger
}

// Service calls providers by name, keeping their state blobs and their
// health.
type Service struct {
	st           *store.Store
	rec          *audit.Recorder
	cfg          func() *config.Config
	inUseFn      func(ctx context.Context, provider string) ([]string, error)
	newProvider  Factory
	degradeAfter int
	changed      func(name string, h Health, err error)
	clock        clock.Clock
	logger       *slog.Logger

	mu     sync.Mutex
	health map[string]*healthEntry
}

type healthEntry struct {
	failures    int
	degraded    bool
	since       time.Time
	lastError   string
	unsupported map[Mode]bool
}

// New returns a Service.
func New(o Options) *Service {
	s := &Service{st: o.Store, rec: o.Recorder, cfg: o.Config, inUseFn: o.InUse, newProvider: o.New,
		degradeAfter: o.DegradeAfter, changed: o.HealthChanged, clock: o.Clock, logger: o.Logger,
		health: map[string]*healthEntry{}}
	if s.degradeAfter <= 0 {
		s.degradeAfter = DefaultDegradeAfter
	}
	if s.clock == nil {
		s.clock = clock.New()
	}
	if s.logger == nil {
		s.logger = slog.Default()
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
	// Script is the script and its timeout: for a database provider, its
	// file name in the scripts folder.
	Script config.ProviderScript
	// Env are the variables the provider sets, by name: their values are
	// never shown.
	Env     []EnvInfo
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
		Env: envInfo(d.Env), PassEnv: slices.Clone(d.PassEnv)}
	s.withHealth(&in)
	return in
}

func (s *Service) dbInfo(r record) Info {
	d := r.decl()
	in := Info{ID: r.ID, Name: r.Name, Type: r.Type, Source: SourceDatabase, Script: d.Script,
		Env: envInfo(d.Env), PassEnv: d.PassEnv, CreatedAt: r.CreatedAt, UpdatedAt: r.UpdatedAt}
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

// effective returns the declaration a call to the named provider runs
// with: the configuration file's, or else the database's, with its
// script checked again and resolved in the scripts folder. A script that
// can't be used is an *Error of KindStart.
func (s *Service) effective(ctx context.Context, name string) (config.Provider, error) {
	c := s.cfg()
	if d, ok := c.Providers.Find(name); ok {
		return d, nil
	}
	r, err := findRecord(ctx, s.st.ReadDB(), name)
	if errors.Is(err, ErrNotFound) {
		return config.Provider{}, fmt.Errorf("%w: %q", ErrUnknownProvider, name)
	}
	if err != nil {
		return config.Provider{}, fmt.Errorf("providers: reading %s: %w", name, err)
	}
	d := r.decl()
	path, err := ResolveScript(ScriptDir(c.Storage.DataDir), r.Script)
	if err != nil {
		return d, &Error{Provider: r.Name, Kind: KindStart, Err: err}
	}
	d.Script.Path = path
	return d, nil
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
// provider's name. An empty resource has no state, for list, regions and
// sizes. A result that doesn't fit the mode is an *Error of
// KindResponse. Every outcome but a cancelled call updates the
// provider's health.
func (s *Service) Call(ctx context.Context, name, resource string, req Request) (Response, error) {
	if !req.Mode.Valid() {
		return Response{}, fmt.Errorf("%w: %q", ErrInvalidMode, req.Mode)
	}
	d, err := s.effective(ctx, name)
	if perr, ok := errors.AsType[*Error](err); ok {
		// A script that can't be run counts against the provider.
		perr.Mode = req.Mode
		s.record(d.Name, req.Mode, perr)
		return Response{}, perr
	}
	if err != nil {
		return Response{}, err
	}
	req.Version, req.Provider, req.State = ContractVersion, d.Name, nil
	key := stateKey(d.Name, resource)
	if resource != "" {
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
	resp, err := p.Call(ctx, req)
	if err == nil {
		if cerr := CheckResult(req.Mode, resp); cerr != nil {
			err = &Error{Provider: d.Name, Mode: req.Mode, Kind: KindResponse, Err: cerr}
		}
	}
	s.record(d.Name, req.Mode, err)
	if err != nil {
		return Response{}, err
	}
	if resp.State.Set {
		if resource == "" {
			s.logger.Warn("provider: a state was returned for a call without a resource and was dropped",
				slog.String("provider", d.Name), slog.String("mode", string(req.Mode)))
		} else if err := s.saveState(ctx, key, resp.State); err != nil {
			return Response{}, err
		}
	}
	return resp, nil
}

// record updates the provider's health with a call's outcome.
func (s *Service) record(name string, mode Mode, err error) {
	var perr *Error
	if err != nil && !errors.As(err, &perr) {
		// Not the provider's doing, such as a factory error.
		return
	}
	s.mu.Lock()
	k := strings.ToLower(name)
	e := s.health[k]
	if e == nil {
		e = &healthEntry{unsupported: map[Mode]bool{}}
		s.health[k] = e
	}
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

// stateKey is the provider_state key of a resource: the provider's name
// in lower case, a slash and the resource.
func stateKey(provider, resource string) string {
	return strings.ToLower(provider) + "/" + resource
}

// State returns the stored state blob of the named provider's resource,
// or nil when there is none.
func (s *Service) State(ctx context.Context, name, resource string) (json.RawMessage, error) {
	return s.loadState(ctx, stateKey(name, resource))
}

// DeleteState deletes the stored state blob of the named provider's
// resource, for when the resource is gone for good.
func (s *Service) DeleteState(ctx context.Context, name, resource string) error {
	_, err := s.st.DB().ExecContext(ctx, `DELETE FROM provider_state WHERE resource_key = ? AND kind = ?`,
		stateKey(name, resource), StateKindScript)
	return err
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
			ON CONFLICT (resource_key) DO UPDATE SET state = excluded.state, updated_at = excluded.updated_at`,
			key, StateKindScript, []byte(c.Value), s.clock.Now().UTC())
	}
	if err != nil {
		return fmt.Errorf("providers: storing the state of %s: %w", key, err)
	}
	return nil
}
