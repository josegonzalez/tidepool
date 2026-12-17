package providers_test

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/providers"
	"github.com/josegonzalez/tidepool/internal/providers/providertest"
	"github.com/josegonzalez/tidepool/internal/store"
	"github.com/josegonzalez/tidepool/internal/store/storetest"
)

type dbHarness struct {
	t     *testing.T
	cfg   *config.Config
	st    *store.Store
	rec   *audit.Recorder
	svc   *providers.Service
	clock *clock.Fake
	// made is the declarations the factory was called with.
	made  []config.Provider
	inUse func(ctx context.Context, name string) ([]string, error)
}

func newDB(t *testing.T) *dbHarness {
	t.Helper()
	h := &dbHarness{t: t, cfg: config.Default(), st: storetest.New(t), clock: clock.NewFake(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))}
	h.cfg.Storage.DataDir = filepath.Dir(scriptsDir(t, "aws.sh", "gcp.sh"))
	h.cfg.Providers = config.Providers{{Name: "docker", Type: config.ProviderTypeScript, Script: config.ProviderScript{Path: "/docker.sh"}}}
	h.rec = audit.New(audit.Options{Store: h.st, Clock: h.clock, Logger: slog.New(slog.DiscardHandler)})
	h.svc = providers.New(providers.Options{Store: h.st, Recorder: h.rec, Config: func() *config.Config { return h.cfg },
		Clock: h.clock, Logger: slog.New(slog.DiscardHandler), DegradeAfter: 1,
		New: func(d config.Provider) (providers.Provider, error) {
			h.made = append(h.made, d)
			return &providertest.Fake{Name: d.Name}, nil
		},
		InUse: func(ctx context.Context, name string) ([]string, error) {
			if h.inUse == nil {
				return nil, nil
			}
			return h.inUse(ctx, name)
		}})
	return h
}

func (h *dbHarness) create(name, script string, env map[string]*string) providers.Info {
	h.t.Helper()
	p, err := h.svc.Create(context.Background(), providers.Input{Name: &name, Script: &script, Env: env})
	if err != nil {
		h.t.Fatal(err)
	}
	return p
}

// actions returns the audit log's provider actions, newest first.
func (h *dbHarness) actions() []string {
	h.t.Helper()
	h.rec.Flush()
	page, err := h.rec.Search(context.Background(), audit.Query{})
	if err != nil {
		h.t.Fatal(err)
	}
	var out []string
	for _, e := range page.Events {
		if e.Target.Type == "provider" {
			out = append(out, e.Action+" "+e.Details)
		}
	}
	return out
}

func ptr[T any](v T) *T { return &v }

func TestCreateProvider(t *testing.T) {
	t.Parallel()
	h := newDB(t)
	ctx := context.Background()
	p := h.create("aws", "aws.sh", map[string]*string{"KEY": ptr("s3cret"), "EMPTY": ptr("")})
	if p.Source != providers.SourceDatabase || p.Script.Path != "aws.sh" || p.Script.Timeout != config.DefaultProviderTimeout ||
		len(p.Env) != 2 || p.Env[0] != (providers.EnvInfo{Name: "EMPTY"}) || p.Env[1] != (providers.EnvInfo{Name: "KEY", Set: true}) ||
		p.ReadOnly() || p.CreatedAt.IsZero() {
		t.Errorf("created %+v", p)
	}
	got, err := h.svc.Get(ctx, p.ID)
	if err != nil || got.Name != "aws" {
		t.Fatalf("get = %+v, %v", got, err)
	}
	if ok, err := h.svc.Exists(ctx, "AWS"); !ok || err != nil {
		t.Errorf("Exists = %v, %v", ok, err)
	}
	list, err := h.svc.List(ctx)
	if err != nil || len(list) != 2 || list[0].Name != "docker" || list[1].Name != "aws" {
		t.Errorf("list = %+v, %v", list, err)
	}
	if a := h.actions(); len(a) != 1 || !strings.HasPrefix(a[0], "provider.create") || !strings.Contains(a[0], `"env_set":["EMPTY","KEY"]`) ||
		strings.Contains(a[0], "s3cret") {
		t.Errorf("audit = %v", a)
	}

	for _, c := range []struct {
		in   providers.Input
		want string
	}{
		{providers.Input{Script: ptr("aws.sh")}, "name is required"},
		{providers.Input{Name: ptr("x")}, "script.path is required"},
		{providers.Input{Name: ptr("x"), Script: ptr("aws.sh"), Env: map[string]*string{"A": nil}}, "env values must be strings"},
		{providers.Input{Name: ptr("-x"), Script: ptr("aws.sh")}, "name must be"},
		{providers.Input{Name: ptr("x"), Type: ptr("opentofu"), Script: ptr("aws.sh")}, "type must be script"},
		{providers.Input{Name: ptr("x"), Script: ptr("none.sh")}, "script.path isn't in the scripts folder"},
		{providers.Input{Name: ptr("x"), Script: ptr("aws.sh"), Timeout: ptr(-time.Second)}, "script.timeout must not be negative"},
		{providers.Input{Name: ptr("x"), Script: ptr("aws.sh"), Env: map[string]*string{"TMPDIR": ptr("")}}, "env \"TMPDIR\" is set by Tidepool"},
		{providers.Input{Name: ptr("x"), Script: ptr("aws.sh"), PassEnv: &[]string{"1BAD"}}, "pass_env \"1BAD\" must be"},
	} {
		_, err := h.svc.Create(ctx, c.in)
		if ie, ok := errors.AsType[*providers.InputError](err); !ok || ie.Error() != c.want && !strings.HasPrefix(ie.Error(), c.want) {
			t.Errorf("%+v: %v", c.in, err)
		}
	}
	for _, name := range []string{"Docker", "AWS"} {
		if _, err := h.svc.Create(ctx, providers.Input{Name: &name, Script: ptr("gcp.sh")}); !errors.Is(err, providers.ErrNameTaken) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestUpdateProvider(t *testing.T) {
	t.Parallel()
	h := newDB(t)
	ctx := context.Background()
	p := h.create("aws", "aws.sh", map[string]*string{"KEY": ptr("one"), "OLD": ptr("x")})
	h.clock.Advance(time.Hour)
	got, err := h.svc.Update(ctx, p.ID, providers.Input{Script: ptr("gcp.sh"), Timeout: ptr(time.Minute),
		Env: map[string]*string{"KEY": ptr("two"), "OLD": nil, "NEW": ptr("n"), "GONE": nil}, PassEnv: &[]string{"B", "A", "A"}})
	if err != nil {
		t.Fatal(err)
	}
	if got.Script.Path != "gcp.sh" || got.Script.Timeout.Std() != time.Minute || len(got.Env) != 2 || got.Env[0].Name != "KEY" ||
		got.Env[1].Name != "NEW" || !slices.Equal(got.PassEnv, []string{"A", "B"}) || !got.UpdatedAt.Equal(h.clock.Now()) {
		t.Errorf("updated %+v", got)
	}
	// A new value for a variable, whatever else, is a change; the same
	// one isn't.
	if _, err := h.svc.Update(ctx, p.ID, providers.Input{Env: map[string]*string{"KEY": ptr("three")}}); err != nil {
		t.Fatal(err)
	}
	if _, err := h.svc.Update(ctx, p.ID, providers.Input{Env: map[string]*string{"KEY": ptr("three")}, Script: ptr("gcp.sh")}); err != nil {
		t.Fatal(err)
	}
	a := h.actions()
	if len(a) != 3 || !strings.Contains(a[0], `"env_set":["KEY"]`) ||
		!strings.Contains(a[1], `"env_removed":["OLD"]`) || !strings.Contains(a[1], `"env_set":["KEY","NEW"]`) {
		t.Errorf("audit = %v", a)
	}

	for _, c := range []struct {
		id   string
		in   providers.Input
		want error
	}{
		{p.ID, providers.Input{Name: ptr("other")}, &providers.InputError{}},
		{p.ID, providers.Input{Type: ptr("script")}, &providers.InputError{}},
		{p.ID, providers.Input{Script: ptr("a/b")}, &providers.InputError{}},
		{"nope", providers.Input{}, providers.ErrNotFound},
		{"config:docker", providers.Input{}, providers.ErrConfigManaged},
		{"config:gcp", providers.Input{}, providers.ErrNotFound},
	} {
		_, err := h.svc.Update(ctx, c.id, c.in)
		if ie, ok := c.want.(*providers.InputError); ok {
			if _, isInput := errors.AsType[*providers.InputError](err); !isInput {
				t.Errorf("%s %+v: %v, want %T", c.id, c.in, err, ie)
			}
			continue
		}
		if !errors.Is(err, c.want) {
			t.Errorf("%s %+v: %v, want %v", c.id, c.in, err, c.want)
		}
	}

	// Once the file declares its name, it is hidden and read-only.
	h.cfg.Providers = append(h.cfg.Providers, config.Provider{Name: "AWS", Type: config.ProviderTypeScript})
	info, err := h.svc.Get(ctx, p.ID)
	if err != nil || !info.HiddenByConfig || !info.ReadOnly() {
		t.Errorf("hidden = %+v, %v", info, err)
	}
	if _, err := h.svc.Update(ctx, p.ID, providers.Input{}); !errors.Is(err, providers.ErrConfigManaged) {
		t.Errorf("hidden update: %v", err)
	}
}

func TestDeleteProvider(t *testing.T) {
	t.Parallel()
	h := newDB(t)
	ctx := context.Background()
	p := h.create("aws", "aws.sh", nil)
	h.inUse = func(_ context.Context, name string) ([]string, error) { return []string{"go-dev " + name}, nil }
	err := h.svc.Delete(ctx, p.ID)
	ue, ok := errors.AsType[*providers.InUseError](err)
	if !ok || !errors.Is(err, providers.ErrInUse) || !slices.Equal(ue.Templates, []string{"go-dev aws"}) || !strings.Contains(err.Error(), "go-dev aws") {
		t.Fatalf("in use: %v", err)
	}
	h.inUse = func(context.Context, string) ([]string, error) { return nil, errors.New("boom") }
	if err := h.svc.Delete(ctx, p.ID); err == nil || err.Error() != "boom" {
		t.Errorf("in use failing: %v", err)
	}
	// Its health goes with it.
	h.inUse = nil
	if err := os.Remove(filepath.Join(providers.ScriptDir(h.cfg.Storage.DataDir), "aws.sh")); err != nil {
		t.Fatal(err)
	}
	_, _ = h.svc.Call(ctx, "aws", "", providers.Request{Mode: providers.ModeRegions})
	if h.svc.Health("aws") != providers.HealthDegraded {
		t.Fatal("a missing script didn't count")
	}
	if err := h.svc.Delete(ctx, p.ID); err != nil {
		t.Fatal(err)
	}
	if h.svc.Health("aws") != providers.HealthHealthy {
		t.Error("the deleted provider's health stayed")
	}
	if _, err := h.svc.Get(ctx, p.ID); !errors.Is(err, providers.ErrNotFound) {
		t.Errorf("get deleted: %v", err)
	}
	if err := h.svc.Delete(ctx, "config:docker"); !errors.Is(err, providers.ErrConfigManaged) {
		t.Errorf("declared: %v", err)
	}
	// A hidden provider can be deleted whatever templates name: they use
	// the declared one.
	q := h.create("gcp", "gcp.sh", nil)
	h.cfg.Providers = append(h.cfg.Providers, config.Provider{Name: "gcp", Type: config.ProviderTypeScript})
	h.inUse = func(context.Context, string) ([]string, error) { return []string{"t"}, nil }
	if err := h.svc.Delete(ctx, q.ID); err != nil {
		t.Errorf("hidden: %v", err)
	}
	if a := h.actions(); len(a) != 4 || !strings.HasPrefix(a[0], "provider.delete") || !strings.HasPrefix(a[2], "provider.delete") {
		t.Errorf("audit = %v", a)
	}
}

func TestCallDatabaseProvider(t *testing.T) {
	t.Parallel()
	h := newDB(t)
	ctx := context.Background()
	h.create("aws", "aws.sh", map[string]*string{"KEY": ptr("v")})
	if _, err := h.svc.Call(ctx, "AWS", "", providers.Request{Mode: providers.ModeRegions}); err != nil {
		t.Fatal(err)
	}
	real, err := filepath.EvalSymlinks(filepath.Join(providers.ScriptDir(h.cfg.Storage.DataDir), "aws.sh"))
	if err != nil {
		t.Fatal(err)
	}
	d := h.made[0]
	if d.Script.Path != real || d.Script.Timeout != config.DefaultProviderTimeout || len(d.Env) != 1 || d.Env[0].Value != "v" {
		t.Errorf("made %+v", d)
	}
	// The script is checked again on every call: one that became a link
	// outside the folder is refused, and counts against the provider.
	outside := filepath.Join(h.cfg.Storage.DataDir, "evil.sh")
	if err := os.WriteFile(outside, []byte("#!/bin/sh\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(real); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, real); err != nil {
		t.Fatal(err)
	}
	_, err = h.svc.Call(ctx, "aws", "", providers.Request{Mode: providers.ModeRegions})
	pe, ok := errors.AsType[*providers.Error](err)
	if !ok || pe.Kind != providers.KindStart || pe.Mode != providers.ModeRegions || !strings.Contains(err.Error(), "outside the scripts folder") {
		t.Errorf("err = %v", err)
	}
	if len(h.made) != 1 || h.svc.Health("aws") != providers.HealthDegraded {
		t.Errorf("made %d, health %s", len(h.made), h.svc.Health("aws"))
	}
	if _, err := h.svc.Call(ctx, "gcp", "", providers.Request{Mode: providers.ModeRegions}); !errors.Is(err, providers.ErrUnknownProvider) {
		t.Errorf("unknown: %v", err)
	}
}

func TestDatabaseProviderStoreErrors(t *testing.T) {
	t.Parallel()
	h := newDB(t)
	ctx := context.Background()
	p := h.create("aws", "aws.sh", nil)
	if _, err := h.st.DB().ExecContext(ctx, `CREATE TRIGGER refuse_insert BEFORE INSERT ON providers BEGIN SELECT RAISE(ABORT, 'refused'); END;
		CREATE TRIGGER refuse_update BEFORE UPDATE ON providers BEGIN SELECT RAISE(ABORT, 'refused'); END`); err != nil {
		t.Fatal(err)
	}
	if _, err := h.svc.Create(ctx, providers.Input{Name: ptr("gcp"), Script: ptr("gcp.sh")}); err == nil || !strings.Contains(err.Error(), "refused") {
		t.Errorf("insert: %v", err)
	}
	if _, err := h.svc.Update(ctx, p.ID, providers.Input{Script: ptr("gcp.sh")}); err == nil || !strings.Contains(err.Error(), "refused") {
		t.Errorf("update: %v", err)
	}
	// A row that doesn't read fails the reads, and calls.
	if _, err := h.st.DB().ExecContext(ctx, `DROP TRIGGER refuse_update; UPDATE providers SET env = 'x'`); err != nil {
		t.Fatal(err)
	}
	if _, err := h.svc.List(ctx); err == nil {
		t.Error("list read a bad row")
	}
	if _, err := h.svc.Call(ctx, "aws", "", providers.Request{Mode: providers.ModeRegions}); err == nil || errors.Is(err, providers.ErrUnknownProvider) {
		t.Errorf("call: %v", err)
	}
	if _, err := h.st.DB().ExecContext(ctx, `UPDATE providers SET env = '{}', pass_env = 'x'`); err != nil {
		t.Fatal(err)
	}
	if _, err := h.svc.Get(ctx, p.ID); err == nil {
		t.Error("get read a bad row")
	}
	if _, err := h.st.DB().ExecContext(ctx, `DROP TABLE providers`); err != nil {
		t.Fatal(err)
	}
	if _, err := h.svc.List(ctx); err == nil {
		t.Error("list without a table")
	}
	if _, err := h.svc.Exists(ctx, "gcp"); err == nil {
		t.Error("exists without a table")
	}
}
