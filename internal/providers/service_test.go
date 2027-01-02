package providers_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"log/slog"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/logtest"
	"github.com/josegonzalez/tidepool/internal/providers"
	"github.com/josegonzalez/tidepool/internal/providers/providertest"
	"github.com/josegonzalez/tidepool/internal/store"
	"github.com/josegonzalez/tidepool/internal/store/storetest"
)

type harness struct {
	svc     *providers.Service
	fake    *providertest.Fake
	clock   *clock.Fake
	log     *logtest.Buffer
	st      *store.Store
	mu      sync.Mutex
	changes []string
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	cfg := config.Default()
	cfg.Providers = config.Providers{
		{Name: "Docker", Type: config.ProviderTypeScript},
		{Name: "aws", Type: config.ProviderTypeScript},
	}
	h := &harness{fake: &providertest.Fake{Name: "Docker"}, clock: clock.NewFake(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)),
		log: &logtest.Buffer{}, st: storetest.New(t)}
	h.svc = providers.New(providers.Options{
		Store:  h.st,
		Config: func() *config.Config { return cfg },
		New: func(p config.Provider) (providers.Provider, error) {
			if p.Name == "aws" {
				return nil, errors.New("no factory")
			}
			return h.fake, nil
		},
		HealthChanged: func(name string, hl providers.Health, _ error) {
			h.mu.Lock()
			defer h.mu.Unlock()
			h.changes = append(h.changes, name+":"+string(hl))
		},
		Clock:  h.clock,
		Logger: slog.New(slog.NewTextHandler(h.log, nil)),
	})
	return h
}

func TestServiceConforms(t *testing.T) {
	t.Parallel()
	// The Service in front of a provider still meets the contract, with
	// the state it keeps itself.
	providertest.Run(t, func(t *testing.T) providers.Provider { return serviceProvider{newHarness(t).svc} })
}

func TestServiceInterrupted(t *testing.T) {
	t.Parallel()
	providertest.RunInterrupted(t, func(t *testing.T) (providers.Provider, providertest.Hang) {
		h := newHarness(t)
		return serviceProvider{h.svc}, h.fake.HangNext()
	})
}

// TestCallsOnOneResourceInTurn checks a call waits for the one before it
// on the same resource, so it is handed the state that one saved.
func TestCallsOnOneResourceInTurn(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	ctx := context.Background()
	hang := h.fake.HangNext()
	created := make(chan error, 1)
	go func() {
		_, err := h.svc.Call(ctx, "docker", "vm:1", providers.Request{Mode: providers.ModeCreate})
		created <- err
	}()
	<-hang.Started
	status := make(chan error, 1)
	var st providers.StatusResult
	go func() {
		resp, err := h.svc.Call(ctx, "docker", "vm:1", providers.Request{Mode: providers.ModeStatus, InstanceID: "i-1"})
		if err == nil {
			err = resp.Decode(&st)
		}
		status <- err
	}()
	// The status call waits for the create's lock; other resources don't.
	for providers.Waiting(h.svc, "config:docker", "vm:1") < 2 {
		runtime.Gosched()
	}
	if _, err := h.svc.Call(ctx, "docker", "vm:2", providers.Request{Mode: providers.ModeStatus, InstanceID: "i-9"}); err != nil {
		t.Fatal(err)
	}
	// A caller that gives up while waiting stops waiting, without
	// counting against the provider.
	gone, cancel := context.WithCancel(ctx)
	cancel()
	_, err := h.svc.Call(gone, "docker", "vm:1", providers.Request{Mode: providers.ModeStatus, InstanceID: "i-1"})
	if pe, ok := errors.AsType[*providers.Error](err); !ok || pe.Kind != providers.KindCancelled {
		t.Errorf("cancelled while waiting: %v", err)
	}
	late, stop := context.WithDeadline(ctx, time.Unix(0, 0))
	defer stop()
	_, err = h.svc.Call(late, "docker", "vm:1", providers.Request{Mode: providers.ModeStatus, InstanceID: "i-1"})
	if pe, ok := errors.AsType[*providers.Error](err); !ok || pe.Kind != providers.KindTimeout {
		t.Errorf("timed out while waiting: %v", err)
	}
	if err := h.svc.DeleteState(gone, "docker", "vm:1"); !errors.Is(err, context.Canceled) {
		t.Errorf("delete state while waiting: %v", err)
	}
	if h.svc.Health("docker") != providers.HealthHealthy {
		t.Error("giving up counted against the provider")
	}
	hang.Release()
	if err := <-created; err != nil {
		t.Fatal(err)
	}
	if err := <-status; err != nil || st.State != providers.StateRunning {
		t.Errorf("status = %+v, %v", st, err)
	}
	if n := providers.Waiting(h.svc, "config:docker", "vm:1"); n != 0 {
		t.Errorf("waiting after = %d", n)
	}
}

// finishing is a provider whose call ends its caller's context and still
// succeeds, as a script that finished as it was cancelled does.
type finishing struct{ cancel context.CancelFunc }

func (f finishing) Call(context.Context, providers.Request) (providers.Response, error) {
	f.cancel()
	return providers.Response{Result: json.RawMessage(`{"instance_id":"i-1"}`),
		State: providers.StateChange{Set: true, Value: json.RawMessage(`{"done":true}`)}}, nil
}

// TestStateSavedAfterCancel checks the state of a call that succeeded is
// saved even though its caller has gone.
func TestStateSavedAfterCancel(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cfg := config.Default()
	cfg.Providers = config.Providers{{Name: "docker", Type: config.ProviderTypeScript}}
	svc := providers.New(providers.Options{Store: storetest.New(t), Config: func() *config.Config { return cfg },
		New: func(config.Provider) (providers.Provider, error) { return finishing{cancel}, nil }})
	if _, err := svc.Call(ctx, "docker", "vm:1", providers.Request{Mode: providers.ModeCreate}); err != nil {
		t.Fatal(err)
	}
	if st, err := svc.State(context.Background(), "docker", "vm:1"); err != nil || string(st) != `{"done":true}` {
		t.Errorf("state = %s, %v", st, err)
	}
	if id, err := svc.ID(context.Background(), "docker"); err != nil || id != providers.ConfigID("docker") {
		t.Errorf("ID = %q, %v", id, err)
	}
	if _, err := svc.ID(context.Background(), "nope"); !errors.Is(err, providers.ErrUnknownProvider) {
		t.Errorf("ID of an unknown provider = %v", err)
	}
}

func TestHealthForgottenOnReload(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	ctx := context.Background()
	for range 3 {
		h.fake.FailNext(providers.ModeRegions, errors.New("boom"))
		_, _ = h.svc.Call(ctx, "docker", "", providers.Request{Mode: providers.ModeRegions})
	}
	if h.svc.Health("docker") != providers.HealthDegraded {
		t.Fatal("not degraded")
	}
	old := &config.Config{Providers: config.Providers{{Name: "Docker"}, {Name: "aws"}}}
	// A reload that keeps the name keeps its health.
	h.svc.ConfigReloaded(old, &config.Config{Providers: config.Providers{{Name: "docker"}, {Name: "aws"}}})
	if h.svc.Health("docker") != providers.HealthDegraded {
		t.Error("a kept provider's health was forgotten")
	}
	h.svc.ConfigReloaded(old, &config.Config{Providers: config.Providers{{Name: "aws"}}})
	if h.svc.Health("docker") != providers.HealthHealthy {
		t.Error("a removed provider's health stayed")
	}
}

// serviceProvider calls the Service's docker provider with one resource.
type serviceProvider struct{ svc *providers.Service }

func (p serviceProvider) Call(ctx context.Context, req providers.Request) (providers.Response, error) {
	resource := "vm:1"
	if req.Mode == providers.ModeList || req.Mode == providers.ModeRegions || req.Mode == providers.ModeSizes ||
		req.Mode == providers.ModeModes {
		resource = ""
	}
	return p.svc.Call(ctx, "docker", resource, req)
}

func TestStateKeptAndCleared(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	ctx := context.Background()
	resp, err := h.svc.Call(ctx, "DOCKER", "vm:1", providers.Request{Mode: providers.ModeCreate})
	if err != nil {
		t.Fatal(err)
	}
	var created providers.CreateResult
	if err := resp.Decode(&created); err != nil {
		t.Fatal(err)
	}
	state, err := h.svc.State(ctx, "docker", "vm:1")
	if err != nil || string(state) != `{"instance_id":"i-1"}` {
		t.Fatalf("state = %s, %v", state, err)
	}
	// The next call is handed it, with the version and the provider's
	// declared name.
	if _, err := h.svc.Call(ctx, "docker", "vm:1", providers.Request{Mode: providers.ModeStatus, InstanceID: created.InstanceID}); err != nil {
		t.Fatal(err)
	}
	calls := h.fake.Calls()
	last := calls[len(calls)-1]
	if string(last.State) != `{"instance_id":"i-1"}` || last.Version != providers.ContractVersion || last.Provider != "Docker" {
		t.Errorf("request = %+v", last)
	}
	// Another resource has no state.
	if _, err := h.svc.Call(ctx, "docker", "vm:2", providers.Request{Mode: providers.ModeStatus, InstanceID: "i-9"}); err != nil {
		t.Fatal(err)
	}
	if got := h.fake.Calls()[len(h.fake.Calls())-1].State; got != nil {
		t.Errorf("vm:2 state = %s", got)
	}
	// Destroy answers a null state, which deletes it.
	if _, err := h.svc.Call(ctx, "docker", "vm:1", providers.Request{Mode: providers.ModeDestroy, InstanceID: created.InstanceID}); err != nil {
		t.Fatal(err)
	}
	if state, err := h.svc.State(ctx, "docker", "vm:1"); err != nil || state != nil {
		t.Errorf("after destroy: %s, %v", state, err)
	}
}

func TestDeleteState(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	ctx := context.Background()
	if _, err := h.svc.Call(ctx, "docker", "vm:1", providers.Request{Mode: providers.ModeCreate}); err != nil {
		t.Fatal(err)
	}
	if err := h.svc.DeleteState(ctx, "docker", "vm:1"); err != nil {
		t.Fatal(err)
	}
	if state, _ := h.svc.State(ctx, "docker", "vm:1"); state != nil {
		t.Errorf("state = %s", state)
	}
}

func TestMoveState(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	ctx := context.Background()
	for _, res := range []string{"vm:1", "vm:2"} {
		if _, err := h.svc.Call(ctx, "docker", res, providers.Request{Mode: providers.ModeCreate}); err != nil {
			t.Fatal(err)
		}
	}
	from, _ := h.svc.State(ctx, "docker", "vm:1")
	id, _ := h.svc.ID(ctx, "docker")
	unlock, err := h.svc.LockState(ctx, "docker", "vm:2", "", "vm:1", "vm:2")
	if err != nil {
		t.Fatal(err)
	}
	// A call for a held resource waits; one that gives up meanwhile is
	// cancelled.
	gone, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := h.svc.Call(gone, "docker", "vm:1", providers.Request{Mode: providers.ModeStatus, InstanceID: "i-1"}); err == nil {
		t.Error("called a held resource")
	}
	if _, err := h.svc.LockState(gone, "docker", "vm:0", "vm:1"); !errors.Is(err, context.Canceled) {
		t.Errorf("LockState while held = %v", err)
	}
	err = h.st.Tx(ctx, func(tx *sql.Tx) error {
		if err := h.svc.MoveStateTx(ctx, tx, id, "vm:1", "vm:1"); err != nil {
			return err
		}
		return h.svc.MoveStateTx(ctx, tx, id, "vm:1", "vm:2")
	})
	unlock()
	if err != nil {
		t.Fatal(err)
	}
	if st, _ := h.svc.State(ctx, "docker", "vm:2"); string(st) != string(from) {
		t.Errorf("moved state = %s, want %s", st, from)
	}
	if st, _ := h.svc.State(ctx, "docker", "vm:1"); st != nil {
		t.Errorf("state left behind: %s", st)
	}
	// Moving from a resource with none drops the target's.
	if err := h.st.Tx(ctx, func(tx *sql.Tx) error { return h.svc.MoveStateTx(ctx, tx, id, "vm:1", "vm:2") }); err != nil {
		t.Fatal(err)
	}
	if st, _ := h.svc.State(ctx, "docker", "vm:2"); st != nil {
		t.Errorf("state kept: %s", st)
	}
	if _, err := h.svc.LockState(ctx, "gcp", "vm:1"); !errors.Is(err, providers.ErrUnknownProvider) {
		t.Errorf("LockState of an unknown provider = %v", err)
	}
	// A failing statement fails the move.
	for _, res := range []string{"vm:1", "vm:2"} {
		if _, err := h.svc.Call(ctx, "docker", res, providers.Request{Mode: providers.ModeCreate}); err != nil {
			t.Fatal(err)
		}
	}
	for _, event := range []string{"DELETE", "UPDATE", "SELECT"} {
		if event == "SELECT" {
			// Reading the rows to move fails.
			if _, err := h.st.DB().Exec(`ALTER TABLE provider_state RENAME TO ps_away`); err != nil {
				t.Fatal(err)
			}
			if _, err := h.st.DB().Exec(`CREATE TABLE provider_state (resource_key TEXT, kind TEXT)`); err != nil {
				t.Fatal(err)
			}
			if err := h.st.Tx(ctx, func(tx *sql.Tx) error { return h.svc.MoveStateTx(ctx, tx, id, "vm:1", "vm:2") }); err == nil {
				t.Error("moved without reading the state")
			}
			continue
		}
		if _, err := h.st.DB().Exec(`CREATE TRIGGER f BEFORE ` + event + ` ON provider_state BEGIN SELECT RAISE(ABORT, 'no'); END`); err != nil {
			t.Fatal(err)
		}
		if err := h.st.Tx(ctx, func(tx *sql.Tx) error { return h.svc.MoveStateTx(ctx, tx, id, "vm:1", "vm:2") }); err == nil {
			t.Errorf("moved despite a failing %s", event)
		}
		if _, err := h.st.DB().Exec(`DROP TRIGGER f`); err != nil {
			t.Fatal(err)
		}
	}
}

func TestCallChecked(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	ctx := context.Background()
	no := errors.New("no")
	calls := len(h.fake.Calls())
	if _, err := h.svc.CallChecked(ctx, "docker", "vm:1", providers.Request{Mode: providers.ModeCreate},
		func(context.Context) error { return no }); !errors.Is(err, no) {
		t.Errorf("CallChecked with a failing check = %v", err)
	}
	if len(h.fake.Calls()) != calls {
		t.Error("the provider was called after the check failed")
	}
	if _, err := h.svc.CallChecked(ctx, "docker", "vm:1", providers.Request{Mode: providers.ModeCreate},
		func(context.Context) error { return nil }); err != nil {
		t.Errorf("CallChecked = %v", err)
	}
}

// The check runs only when nothing but the call is left: not when the
// resource couldn't be held, nor when there is no provider to call.
func TestCheckRunsLast(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	unlock, err := h.svc.LockState(t.Context(), "docker", "volume:1")
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	checked := false
	check := func(context.Context) error { checked = true; return nil }
	stopped, stop := context.WithCancel(t.Context())
	stop()
	calls := len(h.fake.Calls())
	_, err = h.svc.CallChecked(stopped, "docker", "volume:1", providers.Request{Mode: providers.ModeCreate}, check)
	if perr, ok := errors.AsType[*providers.Error](err); !ok || perr.Kind != providers.KindCancelled {
		t.Errorf("stopped while it waits: %v", err)
	}
	if checked || len(h.fake.Calls()) != calls {
		t.Errorf("checked %v, %d calls", checked, len(h.fake.Calls())-calls)
	}
	cfg := config.Default()
	cfg.Providers = config.Providers{{Name: "docker", Type: config.ProviderTypeScript}}
	none := errors.New("no provider")
	svc := providers.New(providers.Options{Store: storetest.New(t), Config: func() *config.Config { return cfg },
		New: func(config.Provider) (providers.Provider, error) { return nil, none }})
	if _, err := svc.CallChecked(t.Context(), "docker", "volume:1", providers.Request{Mode: providers.ModeCreate}, check); !errors.Is(err, none) || checked {
		t.Errorf("without a provider: checked %v, %v", checked, err)
	}
}

func TestMoveStateRekeys(t *testing.T) {
	t.Parallel()
	st := storetest.New(t)
	cfg := config.Default()
	cfg.Providers = config.Providers{{Name: "docker", Type: config.ProviderTypeScript}}
	fake := &providertest.Fake{Name: "docker"}
	var seen []string
	fail := false
	svc := providers.New(providers.Options{Store: st, Config: func() *config.Config { return cfg },
		New: func(config.Provider) (providers.Provider, error) { return fake, nil },
		Rekey: func(kind, from, to string, data []byte) ([]byte, error) {
			seen = append(seen, kind+" "+from+" "+to)
			if fail {
				return nil, errors.New("sealed")
			}
			return append([]byte(nil), data...), nil
		}})
	ctx := context.Background()
	if _, err := svc.Call(ctx, "docker", "vm:1", providers.Request{Mode: providers.ModeCreate}); err != nil {
		t.Fatal(err)
	}
	id, _ := svc.ID(ctx, "docker")
	if err := st.Tx(ctx, func(tx *sql.Tx) error { return svc.MoveStateTx(ctx, tx, id, "vm:1", "vm:2") }); err != nil {
		t.Fatal(err)
	}
	if want := []string{"script " + id + "/vm:1 " + id + "/vm:2"}; !slices.Equal(seen, want) {
		t.Errorf("rekeyed %q, want %q", seen, want)
	}
	fail = true
	if err := st.Tx(ctx, func(tx *sql.Tx) error { return svc.MoveStateTx(ctx, tx, id, "vm:2", "vm:3") }); err == nil {
		t.Error("moved a state that couldn't be re-keyed")
	}
}

func TestStateWithoutResourceDropped(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	// A create without a resource gets a state with nowhere to keep it.
	if _, err := h.svc.Call(context.Background(), "docker", "", providers.Request{Mode: providers.ModeCreate}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(h.log.String(), "dropped") {
		t.Errorf("log = %s", h.log.String())
	}
}

func TestCallErrors(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	ctx := context.Background()
	if _, err := h.svc.Call(ctx, "gcp", "", providers.Request{Mode: providers.ModeRegions}); !errors.Is(err, providers.ErrUnknownProvider) {
		t.Errorf("unknown provider: %v", err)
	}
	if _, err := h.svc.Call(ctx, "docker", "", providers.Request{Mode: "fly"}); !errors.Is(err, providers.ErrInvalidMode) {
		t.Errorf("invalid mode: %v", err)
	}
	if _, err := h.svc.Call(ctx, "aws", "", providers.Request{Mode: providers.ModeRegions}); err == nil {
		t.Error("factory error: no error")
	}
	if got := h.svc.Health("aws"); got != providers.HealthHealthy {
		t.Errorf("a factory error changed health: %s", got)
	}
}

func TestHealth(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	ctx := context.Background()
	req := providers.Request{Mode: providers.ModeRegions}
	timeout := &providers.Error{Provider: "Docker", Mode: providers.ModeRegions, Kind: providers.KindTimeout}
	cancelled := &providers.Error{Provider: "Docker", Mode: providers.ModeRegions, Kind: providers.KindCancelled}
	h.fake.FailNext(providers.ModeRegions, errors.New("one"), timeout, cancelled)
	for range 3 {
		_, _ = h.svc.Call(ctx, "docker", "", req)
	}
	// A cancelled call doesn't count: two failures so far.
	if got := h.svc.Health("docker"); got != providers.HealthHealthy {
		t.Fatalf("after two failures: %s", got)
	}
	// An unsupported mode doesn't count either, and is remembered.
	if _, err := h.svc.Call(ctx, "docker", "", providers.Request{Mode: providers.ModeVolumeCreate}); !errors.Is(err, providers.ErrUnsupported) {
		t.Fatalf("volume-create: %v", err)
	}
	h.fake.FailNext(providers.ModeRegions, errors.New("three"))
	h.clock.Advance(time.Minute)
	_, _ = h.svc.Call(ctx, "docker", "", req)
	if got := h.svc.Health("Docker"); got != providers.HealthDegraded {
		t.Fatalf("after three failures: %s", got)
	}
	info, err := h.svc.Get(ctx, "config:docker")
	if err != nil {
		t.Fatal(err)
	}
	if info.Health != providers.HealthDegraded || !info.HealthSince.Equal(h.clock.Now()) || !strings.Contains(info.LastError, "status") ||
		!slices.Equal(info.Unsupported, []providers.Mode{providers.ModeVolumeCreate}) || info.Source != providers.SourceConfig || info.Type != "script" {
		t.Errorf("info = %+v", info)
	}
	if !strings.Contains(h.log.String(), "provider degraded") {
		t.Errorf("log = %s", h.log.String())
	}
	if got := h.svc.Degraded(); !slices.Equal(got, []string{"Docker"}) {
		t.Errorf("Degraded = %v", got)
	}
	if !h.svc.Unsupported("DOCKER", providers.ModeVolumeCreate) || h.svc.Unsupported("docker", providers.ModeRegions) {
		t.Error("Unsupported")
	}
	// Only a probe calls it now: another call is refused without
	// counting.
	_, err = h.svc.Call(ctx, "docker", "", req)
	if de, ok := errors.AsType[*providers.DegradedError](err); !ok || de.Provider != "Docker" || !errors.Is(err, providers.ErrDegraded) ||
		err.Error() != "the provider Docker is degraded" {
		t.Fatalf("call of a degraded provider: %v", err)
	}
	// The next success, a probe's, recovers it.
	if _, err := h.svc.Call(providers.WithProbe(ctx), "docker", "", req); err != nil {
		t.Fatal(err)
	}
	if got := h.svc.Health("docker"); got != providers.HealthHealthy {
		t.Errorf("after a success: %s", got)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if !slices.Equal(h.changes, []string{"Docker:degraded", "Docker:healthy"}) {
		t.Errorf("changes = %v", h.changes)
	}
}

// A modes call says nothing of a provider's health, either way, and one
// that is unsupported isn't shown.
func TestModesKeepHealth(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	ctx := context.Background()
	modes := func(answer []providers.Mode, fails error) error {
		h.fake.Modes = answer
		if fails != nil {
			h.fake.FailNext(providers.ModeModes, fails)
		}
		_, err := h.svc.Call(ctx, "docker", "", providers.Request{Mode: providers.ModeModes})
		return err
	}
	for range 3 {
		if err := modes(nil, errors.New("boom")); err == nil {
			t.Fatal("no error")
		}
	}
	if err := modes(nil, nil); !errors.Is(err, providers.ErrUnsupported) {
		t.Fatalf("no modes: %v", err)
	}
	if err := modes([]providers.Mode{"bogus"}, nil); err == nil || !strings.Contains(err.Error(), `"bogus", which isn't a mode`) {
		t.Fatalf("bad list: %v", err)
	}
	info, err := h.svc.Get(ctx, "config:docker")
	if err != nil || info.Health != providers.HealthHealthy || info.LastError != "" || len(info.Unsupported) != 0 {
		t.Errorf("info = %+v, %v", info, err)
	}
	// Nor does one that works start the count of failures over.
	fail := func() {
		h.fake.FailNext(providers.ModeRegions, errors.New("down"))
		_, _ = h.svc.Call(ctx, "docker", "", providers.Request{Mode: providers.ModeRegions})
	}
	fail()
	fail()
	if err := modes([]providers.Mode{providers.ModeCreate}, nil); err != nil {
		t.Fatal(err)
	}
	fail()
	if got := h.svc.Health("docker"); got != providers.HealthDegraded {
		t.Errorf("health = %s", got)
	}
}

func TestBadResultDegrades(t *testing.T) {
	t.Parallel()
	cfg := config.Default()
	cfg.Providers = config.Providers{{Name: "bad", Type: config.ProviderTypeScript}}
	svc := providers.New(providers.Options{Store: storetest.New(t), Config: func() *config.Config { return cfg }, DegradeAfter: 1,
		New: func(config.Provider) (providers.Provider, error) { return badProvider{}, nil }})
	_, err := svc.Call(context.Background(), "bad", "vm:1", providers.Request{Mode: providers.ModeCreate})
	var pe *providers.Error
	if !errors.As(err, &pe) || pe.Kind != providers.KindResponse || !strings.Contains(pe.Error(), "instance_id") {
		t.Fatalf("err = %v", err)
	}
	if svc.Health("bad") != providers.HealthDegraded {
		t.Error("not degraded")
	}
	// Its state isn't stored.
	if state, _ := svc.State(context.Background(), "bad", "vm:1"); state != nil {
		t.Errorf("state = %s", state)
	}
}

type badProvider struct{}

func (badProvider) Call(context.Context, providers.Request) (providers.Response, error) {
	return providers.Response{Result: json.RawMessage(`{}`), State: providers.StateChange{Set: true, Value: json.RawMessage(`1`)}}, nil
}

func TestList(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	ctx := context.Background()
	list, err := h.svc.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 2 || list[0].Name != "aws" || list[1].Name != "Docker" || list[0].Health != providers.HealthHealthy ||
		list[1].ID != "config:docker" {
		t.Errorf("list = %+v", list)
	}
	for name, want := range map[string]bool{"DOCKER": true, "gcp": false} {
		if got, err := h.svc.Exists(ctx, name); err != nil || got != want {
			t.Errorf("Exists(%s) = %v, %v", name, got, err)
		}
	}
	for _, id := range []string{"config:gcp", "config:Docker", "gcp"} {
		if _, err := h.svc.Get(ctx, id); !errors.Is(err, providers.ErrNotFound) {
			t.Errorf("Get(%s) = %v", id, err)
		}
	}
	if h.svc.Health("gcp") != providers.HealthHealthy {
		t.Error("an unknown provider isn't healthy")
	}
}

func TestStoreErrors(t *testing.T) {
	t.Parallel()
	cfg := config.Default()
	cfg.Providers = config.Providers{{Name: "docker", Type: config.ProviderTypeScript}}
	st := storetest.New(t)
	fake := &providertest.Fake{}
	svc := providers.New(providers.Options{Store: st, Config: func() *config.Config { return cfg },
		New: func(config.Provider) (providers.Provider, error) { return fake, nil }})
	ctx := context.Background()
	// Storing fails: the call's error says the state wasn't kept.
	if _, err := st.DB().ExecContext(ctx, `CREATE TRIGGER refuse BEFORE INSERT ON provider_state
		BEGIN SELECT RAISE(ABORT, 'refused'); END`); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Call(ctx, "docker", "vm:1", providers.Request{Mode: providers.ModeCreate}); err == nil || !strings.Contains(err.Error(), "storing") {
		t.Errorf("store: %v", err)
	}
	// Reading fails.
	if _, err := st.DB().ExecContext(ctx, `DROP TABLE provider_state`); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Call(ctx, "docker", "vm:1", providers.Request{Mode: providers.ModeCreate}); err == nil {
		t.Error("load: no error")
	}
}
