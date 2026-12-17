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
	// Config returns the configuration in effect. Required.
	Config func() *config.Config
	// New makes a Provider for a declaration. Required.
	New Factory
	// DegradeAfter is DefaultDegradeAfter when zero.
	DegradeAfter int
	// HealthChanged, when set, is called after a provider's health
	// changes, outside the Service's lock.
	HealthChanged func(name string, h Health, err error)
	Clock         clock.Clock
	Logger        *slog.Logger
}

// Service calls providers by name, keeping their state blobs and their
// health.
type Service struct {
	st           *store.Store
	cfg          func() *config.Config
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
	s := &Service{st: o.Store, cfg: o.Config, newProvider: o.New, degradeAfter: o.DegradeAfter,
		changed: o.HealthChanged, clock: o.Clock, logger: o.Logger, health: map[string]*healthEntry{}}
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

// Info is what is known about a provider.
type Info struct {
	Name string
	Type string
	// Script is the script and its timeout.
	Script config.ProviderScript
	// Source is where the provider is declared; "config" for now.
	Source string
	Health Health
	// HealthSince is when the health last changed; zero before then.
	HealthSince time.Time
	// LastError is the last failure that counted against the provider's
	// health, or "".
	LastError string
	// Unsupported lists the modes the provider has answered it doesn't
	// support since the server started, in Modes' order.
	Unsupported []Mode
}

// SourceConfig is the source of a provider declared in the configuration
// file.
const SourceConfig = "config"

// Exists reports whether a provider has the name, without regard to
// case.
func (s *Service) Exists(name string) bool {
	_, ok := s.cfg().Providers.Find(name)
	return ok
}

// List returns every provider, ordered by name.
func (s *Service) List() []Info {
	decl := slices.Clone(s.cfg().Providers)
	sort.Slice(decl, func(i, j int) bool { return strings.ToLower(decl[i].Name) < strings.ToLower(decl[j].Name) })
	out := make([]Info, len(decl))
	for i, d := range decl {
		out[i] = s.info(d)
	}
	return out
}

// Get returns the provider with the name.
func (s *Service) Get(name string) (Info, error) {
	d, ok := s.cfg().Providers.Find(name)
	if !ok {
		return Info{}, ErrUnknownProvider
	}
	return s.info(d), nil
}

func (s *Service) info(d config.Provider) Info {
	s.mu.Lock()
	defer s.mu.Unlock()
	in := Info{Name: d.Name, Type: d.Type, Source: SourceConfig, Health: HealthHealthy, Script: d.Script}
	e := s.health[strings.ToLower(d.Name)]
	if e == nil {
		return in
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
	return in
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
	d, ok := s.cfg().Providers.Find(name)
	if !ok {
		return Response{}, fmt.Errorf("%w: %q", ErrUnknownProvider, name)
	}
	if !req.Mode.Valid() {
		return Response{}, fmt.Errorf("%w: %q", ErrInvalidMode, req.Mode)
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
