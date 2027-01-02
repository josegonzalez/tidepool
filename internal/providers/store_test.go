package providers_test

import (
	"context"
	"errors"
	"fmt"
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
	"github.com/josegonzalez/tidepool/internal/exectest"
	"github.com/josegonzalez/tidepool/internal/logtest"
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
	log   *logtest.Buffer
	key   []byte
	// made is the declarations the factory was called with.
	made  []config.Provider
	inUse func(ctx context.Context, name string) ([]string, error)
	// needs is what needs the provider it is given the id of, or needsErr.
	needs    map[string]providers.Needs
	needsErr error
}

// allowed is the harness's providers_allowed_env. BASH_ENV and SHELLOPTS
// are listed to check they are refused even so; the configuration file
// itself can't list them.
var allowed = []string{"KEY", "EMPTY", "OTHER", "OLD", "NEW", "GONE", "BASH_ENV", "SHELLOPTS"}

func newDB(t *testing.T) *dbHarness {
	t.Helper()
	h := &dbHarness{t: t, cfg: config.Default(), st: storetest.New(t), clock: clock.NewFake(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)),
		log: &logtest.Buffer{}, key: make([]byte, providers.EnvKeySize)}
	h.cfg.Storage.DataDir = filepath.Dir(scriptsDir(t, "aws.sh", "gcp.sh"))
	h.cfg.Providers = config.Providers{{Name: "docker", Type: config.ProviderTypeScript, Script: config.ProviderScript{Path: "/docker.sh"}}}
	h.cfg.ProvidersAllowedEnv = allowed
	h.rec = audit.New(audit.Options{Store: h.st, Clock: h.clock, Logger: slog.New(slog.DiscardHandler)})
	h.svc = h.service(h.key)
	return h
}

// service returns a Service of the harness's store sealing with key.
func (h *dbHarness) service(key []byte) *providers.Service {
	return providers.New(providers.Options{Store: h.st, Recorder: h.rec, Config: func() *config.Config { return h.cfg },
		Clock: h.clock, Logger: slog.New(slog.NewTextHandler(h.log, nil)), DegradeAfter: 1, EnvKey: key,
		New: func(d config.Provider) (providers.Provider, error) {
			h.made = append(h.made, d)
			return &providertest.Fake{Name: d.Name}, nil
		},
		Needed: func(_ context.Context, _ providers.Querier, id string) (providers.Needs, error) {
			return h.needs[id], h.needsErr
		},
		InUse: func(ctx context.Context, name string) ([]string, error) {
			if h.inUse == nil {
				return nil, nil
			}
			return h.inUse(ctx, name)
		}})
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
		p.ReadOnly() || p.CreatedAt.IsZero() || p.PassEnv == nil || len(p.PassEnv) != 0 {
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
	if scripts, err := h.svc.Scripts(); err != nil || !slices.Equal(scripts, []string{"aws.sh", "gcp.sh"}) ||
		h.svc.ScriptDir() != providers.ScriptDir(h.cfg.Storage.DataDir) {
		t.Errorf("scripts = %v, %v in %s", scripts, err, h.svc.ScriptDir())
	}
	if !slices.Equal(h.svc.AllowedEnv(), allowed) {
		t.Errorf("AllowedEnv = %v", h.svc.AllowedEnv())
	}

	for _, c := range []struct {
		in   providers.Input
		want string
	}{
		{providers.Input{Script: ptr("aws.sh")}, "name is required"},
		{providers.Input{Name: ptr("x")}, "script.path is required"},
		{providers.Input{Name: ptr("x"), Script: ptr("aws.sh"), Env: map[string]*string{"KEY": nil}}, "env values must be strings"},
		{providers.Input{Name: ptr("-x"), Script: ptr("aws.sh")}, "name must be"},
		{providers.Input{Name: ptr("x"), Type: ptr("tofu"), Script: ptr("aws.sh")}, "type must be script or opentofu"},
		{providers.Input{Name: ptr("x"), Script: ptr("none.sh")}, "script.path isn't in the scripts folder"},
		{providers.Input{Name: ptr("x"), Script: ptr("aws.sh"), Timeout: ptr(-time.Second)}, "script.timeout must not be negative"},
		{providers.Input{Name: ptr("x"), Script: ptr("aws.sh"), Env: map[string]*string{"TMPDIR": ptr("")}}, `env "TMPDIR" is set by Tidepool`},
		// Not in providers_allowed_env.
		{providers.Input{Name: ptr("x"), Script: ptr("aws.sh"), Env: map[string]*string{"AWS_REGION": ptr("r")}}, `env "AWS_REGION" isn't one the configuration file lets`},
		// Refused even though the harness lists them.
		{providers.Input{Name: ptr("x"), Script: ptr("aws.sh"), Env: map[string]*string{"BASH_ENV": ptr("/tmp/x")}}, `env "BASH_ENV" can make the script run other code`},
		{providers.Input{Name: ptr("x"), Script: ptr("aws.sh"), Env: map[string]*string{"SHELLOPTS": ptr("xtrace")}}, `env "SHELLOPTS" can make the script run other code`},
		{providers.Input{Name: ptr("x"), Script: ptr("aws.sh"), Env: map[string]*string{"PATH": ptr("/tmp")}}, `env "PATH" can make`},
		{providers.Input{Name: ptr("x"), Script: ptr("aws.sh"), Env: map[string]*string{"LD_PRELOAD": ptr("/tmp/x.so")}}, `env "LD_PRELOAD" can make`},
	} {
		_, err := h.svc.Create(ctx, c.in)
		if ie, ok := errors.AsType[*providers.InputError](err); !ok || !strings.HasPrefix(ie.Error(), c.want) {
			t.Errorf("%+v: %v, want %q", c.in, err, c.want)
		}
	}
	for _, name := range []string{"Docker", "AWS"} {
		if _, err := h.svc.Create(ctx, providers.Input{Name: &name, Script: ptr("gcp.sh")}); !errors.Is(err, providers.ErrNameTaken) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestEnvSealed(t *testing.T) {
	t.Parallel()
	h := newDB(t)
	ctx := context.Background()
	// A provider without variables stores none, so needs no key.
	if sealed, err := providers.HasSealedEnv(ctx, h.st); err != nil || sealed {
		t.Errorf("sealed with no providers = %v, %v", sealed, err)
	}
	h.create("plain", "gcp.sh", nil)
	if sealed, err := providers.HasSealedEnv(ctx, h.st); err != nil || sealed {
		t.Errorf("sealed with no variables = %v, %v", sealed, err)
	}
	// A user's home credential is sealed with the key too.
	if _, err := h.st.DB().ExecContext(ctx, `INSERT INTO users (id, username, role, source, uid, gid, created_at)
		VALUES ('u1', 'jose', 'developer', 'builtin', 10001, 10001, CURRENT_TIMESTAMP)`); err != nil {
		t.Fatal(err)
	}
	if _, err := h.st.DB().ExecContext(ctx, `INSERT INTO home_credentials (user_id, name, value, set_at)
		VALUES ('u1', 'keytab', 'v1:x', CURRENT_TIMESTAMP)`); err != nil {
		t.Fatal(err)
	}
	if sealed, err := providers.HasSealedEnv(ctx, h.st); err != nil || !sealed {
		t.Errorf("sealed with a home credential = %v, %v", sealed, err)
	}
	if _, err := h.st.DB().ExecContext(ctx, `DELETE FROM home_credentials`); err != nil {
		t.Fatal(err)
	}
	// So is a secret store's stored credential.
	if _, err := h.st.DB().ExecContext(ctx, `INSERT INTO secret_stores (id, name, type, config, credential, created_at, updated_at)
		VALUES ('s1', 'legacy', 'vault', '{}', 'v1:x', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)`); err != nil {
		t.Fatal(err)
	}
	if sealed, err := providers.HasSealedEnv(ctx, h.st); err != nil || !sealed {
		t.Errorf("sealed with a stored credential = %v, %v", sealed, err)
	}
	if _, err := h.st.DB().ExecContext(ctx, `DELETE FROM secret_stores`); err != nil {
		t.Fatal(err)
	}
	p := h.create("aws", "aws.sh", map[string]*string{"KEY": ptr("s3cret-value")})
	if sealed, err := providers.HasSealedEnv(ctx, h.st); err != nil || !sealed {
		t.Errorf("sealed = %v, %v", sealed, err)
	}
	var raw string
	if err := h.st.DB().QueryRowContext(ctx, `SELECT env FROM providers WHERE id = ?`, p.ID).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(raw, "s3cret") || strings.Contains(raw, "KEY") || !strings.HasPrefix(raw, "v1:") {
		t.Errorf("stored env = %q", raw)
	}
	// A sealed environment is bound to its provider's id.
	if _, err := h.st.DB().ExecContext(ctx, `INSERT INTO providers (id, name, type, script_path, env, created_at, updated_at)
		SELECT 'COPY', 'copy', type, script_path, env, created_at, updated_at FROM providers WHERE name = 'aws'`); err != nil {
		t.Fatal(err)
	}
	if _, err := h.svc.Call(ctx, "copy", "", providers.Request{Mode: providers.ModeRegions}); err == nil ||
		!strings.Contains(err.Error(), "can't be opened with the environment key") {
		t.Errorf("a moved environment: %v", err)
	}

	// Under another key, the environment can't be read: the provider is
	// still listed and can't be called. A change replaces the environment,
	// and the audit entry says so; it can also be deleted.
	other := h.service(nil)
	got, err := other.Get(ctx, p.ID)
	if err != nil || len(got.Env) != 0 || !strings.Contains(h.log.String(), "can't be opened with the environment key") {
		t.Errorf("get under another key = %+v, %v\n%s", got, err, h.log.String())
	}
	if _, err := other.Call(ctx, "aws", "", providers.Request{Mode: providers.ModeRegions}); err == nil {
		t.Error("called under another key")
	}
	got, err = other.Update(ctx, p.ID, providers.Input{Env: map[string]*string{"KEY": ptr("again")}})
	if err != nil || len(got.Env) != 1 || !got.Env[0].Set {
		t.Errorf("update under another key = %+v, %v", got, err)
	}
	if a := h.actions(); !strings.Contains(a[0], `"env_reset":true`) || !strings.Contains(a[0], `"env_set":["KEY"]`) {
		t.Errorf("audit = %v", a)
	}
	if _, err := other.Call(providers.WithProbe(ctx), "aws", "", providers.Request{Mode: providers.ModeRegions}); err != nil {
		t.Errorf("call after the reset: %v", err)
	}
	if err := other.Delete(ctx, p.ID); err != nil {
		t.Errorf("delete under another key: %v", err)
	}
	for _, bad := range []string{"plain", "v1:!!!", "v1:AAAA"} {
		if _, err := h.st.DB().ExecContext(ctx, `UPDATE providers SET env = ? WHERE id = 'COPY'`, bad); err != nil {
			t.Fatal(err)
		}
		if _, err := h.svc.Call(ctx, "copy", "", providers.Request{Mode: providers.ModeRegions}); err == nil {
			t.Errorf("env %q was opened", bad)
		}
	}
}

func TestEnvValues(t *testing.T) {
	t.Parallel()
	h := newDB(t)
	ctx := context.Background()
	for v, msg := range map[string]string{
		"a\x00b": `"KEY"'s value can't contain a NUL character`,
		strings.Repeat("x", providers.MaxEnvValue+1): `"KEY"'s value can be at most 128 KiB`,
	} {
		_, err := h.svc.Create(ctx, providers.Input{Name: ptr("x"), Script: ptr("aws.sh"), Env: map[string]*string{"KEY": &v}})
		if err == nil || !strings.Contains(err.Error(), msg) {
			t.Errorf("%.10q: %v", v, err)
		}
	}
	h.create("x", "aws.sh", map[string]*string{"KEY": ptr(strings.Repeat("x", providers.MaxEnvValue))})
}

func TestUpdateProvider(t *testing.T) {
	t.Parallel()
	h := newDB(t)
	ctx := context.Background()
	p := h.create("aws", "aws.sh", map[string]*string{"KEY": ptr("one"), "OLD": ptr("x")})
	h.clock.Advance(time.Hour)
	got, err := h.svc.Update(ctx, p.ID, providers.Input{Timeout: ptr(time.Minute),
		Env: map[string]*string{"KEY": ptr("two"), "OLD": nil, "NEW": ptr("n"), "GONE": nil}})
	if err != nil {
		t.Fatal(err)
	}
	if got.Script.Timeout.Std() != time.Minute || len(got.Env) != 2 || got.Env[0].Name != "KEY" ||
		got.Env[1].Name != "NEW" || !got.UpdatedAt.Equal(h.clock.Now()) {
		t.Errorf("updated %+v", got)
	}
	// The same value again changes nothing.
	if _, err := h.svc.Update(ctx, p.ID, providers.Input{Env: map[string]*string{"KEY": ptr("two")}, Script: ptr("aws.sh")}); err != nil {
		t.Fatal(err)
	}
	// Another script clears every value; one given with it is kept.
	got, err = h.svc.Update(ctx, p.ID, providers.Input{Script: ptr("gcp.sh"), Env: map[string]*string{"NEW": ptr("again")}})
	if err != nil {
		t.Fatal(err)
	}
	if got.Script.Path != "gcp.sh" || got.Env[0] != (providers.EnvInfo{Name: "KEY"}) || got.Env[1] != (providers.EnvInfo{Name: "NEW", Set: true}) {
		t.Errorf("after a new script: %+v", got)
	}
	// A variable no longer allowed can still be removed.
	h.cfg.ProvidersAllowedEnv = []string{"NEW"}
	if _, err := h.svc.Update(ctx, p.ID, providers.Input{Env: map[string]*string{"KEY": ptr("x")}}); err == nil {
		t.Error("set a variable no longer allowed")
	}
	if got, err := h.svc.Update(ctx, p.ID, providers.Input{Env: map[string]*string{"KEY": nil}}); err != nil || len(got.Env) != 1 {
		t.Errorf("remove a variable no longer allowed: %+v, %v", got, err)
	}
	h.cfg.ProvidersAllowedEnv = allowed
	a := h.actions()
	if len(a) != 4 || !strings.Contains(a[0], `"env_removed":["KEY"]`) ||
		!strings.Contains(a[1], `"env_cleared":["KEY"]`) || !strings.Contains(a[1], `"env_set":["NEW"]`) ||
		!strings.Contains(a[2], `"env_removed":["OLD"]`) || !strings.Contains(a[2], `"env_set":["KEY","NEW"]`) {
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
		{p.ID, providers.Input{Env: map[string]*string{"BASH_ENV": ptr("/tmp/x")}}, &providers.InputError{}},
		{p.ID, providers.Input{Env: map[string]*string{"SHELLOPTS": ptr("xtrace")}}, &providers.InputError{}},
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
	_, err = h.svc.Update(ctx, p.ID, providers.Input{})
	he, ok := errors.AsType[*providers.HiddenError](err)
	if !ok || !errors.Is(err, providers.ErrConfigManaged) || he.Name != "AWS" || !strings.Contains(err.Error(), "can only be deleted") {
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
	h.inUse = nil
	// Its state and its health go with it.
	if _, err := h.svc.Call(ctx, "aws", "vm:1", providers.Request{Mode: providers.ModeCreate}); err != nil {
		t.Fatal(err)
	}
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
	var rows int
	if err := h.st.DB().QueryRowContext(ctx, `SELECT count(*) FROM provider_state`).Scan(&rows); err != nil || rows != 0 {
		t.Errorf("state rows = %d, %v", rows, err)
	}
	// A provider made again with its name starts with no state.
	h.create("aws", "gcp.sh", nil)
	if st, err := h.svc.State(ctx, "aws", "vm:1"); err != nil || st != nil {
		t.Errorf("state of the new aws = %s, %v", st, err)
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
	if a := h.actions(); len(a) != 5 || !strings.HasPrefix(a[0], "provider.delete") || !strings.HasPrefix(a[3], "provider.delete") {
		t.Errorf("audit = %v", a)
	}
}

// A provider that something it made needs isn't deleted, hidden or not. The
// refusal names at most ten of each, and for a hidden one says who gets the
// calls. What it can't delete doesn't keep it, and the audit entry names it.
func TestDeleteNeededProvider(t *testing.T) {
	t.Parallel()
	h := newDB(t)
	ctx := context.Background()
	p := h.create("aws", "aws.sh", nil)
	var many []string
	for i := range 12 {
		many = append(many, fmt.Sprintf("ada/s%d", i+1))
	}
	const needed = "This provider is still needed. Servers: ada/s1, ada/s2, ada/s3, ada/s4, ada/s5, ada/s6, ada/s7, ada/s8, ada/s9, ada/s10 and 2 more. " +
		"Snapshots: ada/n1. Instances being destroyed: i-9."
	const hidden = " The configuration file declares a provider of the same name, which gets the calls for them: take that one out of the file first."
	const first = " Terminate the servers, delete the volumes and snapshots, and wait until the instances are destroyed: nothing else can reach them at the provider." +
		" It said it can't delete these, so they don't keep it and may stay at the provider: volume ada/home."
	left := []string{"volume ada/home"}
	h.needs = map[string]providers.Needs{p.ID: {Servers: many, Snapshots: []string{"ada/n1"}, Instances: []string{"i-9"}, Left: left}}
	refused := func(when, want string) {
		t.Helper()
		ue, ok := errors.AsType[*providers.InUseError](h.svc.Delete(ctx, p.ID))
		if !ok || ue.Message() != want {
			t.Errorf("%s = %v, want %s", when, ue, want)
		}
	}
	refused("needed", needed+first)
	// The templates are named with the rest, or with only what may stay.
	const template = "Templates use this provider: go-dev. Change them to use another provider first."
	h.inUse = func(context.Context, string) ([]string, error) { return []string{"go-dev"}, nil }
	refused("needed and in a template", template+" "+needed+first)
	all := h.needs
	h.needs = map[string]providers.Needs{p.ID: {Left: left}}
	refused("only in a template", template+" It said it can't delete these, so they don't keep it and may stay at the provider: volume ada/home.")
	h.inUse, h.needs = nil, all
	h.cfg.Providers = append(h.cfg.Providers, config.Provider{Name: "AWS", Type: config.ProviderTypeScript})
	refused("needed and hidden", needed+hidden+first)
	for kind, n := range map[string]providers.Needs{"Volumes": {Volumes: []string{"x"}}, "Instances being destroyed": {Instances: []string{"x"}}} {
		h.needs[p.ID] = n
		if err := h.svc.Delete(ctx, p.ID); err == nil || !strings.Contains(err.Error(), "needed. "+kind+": x.") {
			t.Errorf("%s alone = %v", kind, err)
		}
	}
	h.needs, h.needsErr = nil, errors.New("boom")
	if err := h.svc.Delete(ctx, p.ID); err == nil || err.Error() != "boom" {
		t.Errorf("needs failing = %v", err)
	}
	h.needs, h.needsErr = map[string]providers.Needs{p.ID: {Left: left}}, nil
	if n, err := h.svc.Needs(ctx, p.ID); err != nil || !slices.Equal(n.Left, left) {
		t.Errorf("needs = %+v, %v", n, err)
	}
	if err := h.svc.Delete(ctx, p.ID); err != nil {
		t.Errorf("no longer needed = %v", err)
	}
	var details string
	if err := h.st.DB().QueryRow(`SELECT details FROM audit_events WHERE action = 'provider.delete'`).Scan(&details); err != nil ||
		!strings.Contains(details, `"left":["volume ada/home"]`) {
		t.Errorf("audit details = %s, %v", details, err)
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
	if d.Script.Path != real || d.Script.Timeout != config.DefaultProviderTimeout || len(d.Env) != 1 || d.Env[0].Value != "v" || d.PassEnv != nil {
		t.Errorf("made %+v", d)
	}
	// The variables are checked again on every call: one the file no
	// longer allows stops the provider.
	h.cfg.ProvidersAllowedEnv = []string{"OTHER"}
	_, err = h.svc.Call(ctx, "aws", "", providers.Request{Mode: providers.ModeRegions})
	if pe, ok := errors.AsType[*providers.Error](err); !ok || pe.Kind != providers.KindStart || !strings.Contains(err.Error(), `"KEY" isn't one`) {
		t.Errorf("env no longer allowed: %v", err)
	}
	h.cfg.ProvidersAllowedEnv = allowed
	// The failure degraded it, so only a probe calls it now (§7.34.4).
	if _, err := h.svc.Call(ctx, "aws", "", providers.Request{Mode: providers.ModeRegions}); !errors.Is(err, providers.ErrDegraded) {
		t.Errorf("call of a degraded provider: %v", err)
	}
	if _, err := h.svc.Call(providers.WithProbe(ctx), "aws", "", providers.Request{Mode: providers.ModeRegions}); err != nil {
		t.Fatal(err)
	}
	// So is the script: one that became a link outside the folder is
	// refused, and counts against the provider.
	outside := filepath.Join(h.cfg.Storage.DataDir, "evil.sh")
	exectest.Write(t, outside, "#!/bin/sh\n")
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
	if len(h.made) != 2 || h.svc.Health("aws") != providers.HealthDegraded {
		t.Errorf("made %d, health %s", len(h.made), h.svc.Health("aws"))
	}
	if _, err := h.svc.Call(ctx, "gcp", "", providers.Request{Mode: providers.ModeRegions}); !errors.Is(err, providers.ErrUnknownProvider) {
		t.Errorf("unknown: %v", err)
	}
	if _, err := h.svc.State(ctx, "gcp", "vm:1"); !errors.Is(err, providers.ErrUnknownProvider) {
		t.Errorf("state of unknown: %v", err)
	}
	if err := h.svc.DeleteState(ctx, "gcp", "vm:1"); !errors.Is(err, providers.ErrUnknownProvider) {
		t.Errorf("delete state of unknown: %v", err)
	}
}

func TestDatabaseProviderStoreErrors(t *testing.T) {
	t.Parallel()
	h := newDB(t)
	ctx := context.Background()
	p := h.create("aws", "aws.sh", nil)
	if _, err := h.st.DB().ExecContext(ctx, `CREATE TRIGGER refuse_insert BEFORE INSERT ON providers BEGIN SELECT RAISE(ABORT, 'refused'); END;
		CREATE TRIGGER refuse_update BEFORE UPDATE ON providers BEGIN SELECT RAISE(ABORT, 'refused'); END;
		CREATE TRIGGER refuse_state_delete BEFORE DELETE ON provider_state BEGIN SELECT RAISE(ABORT, 'refused'); END;
		INSERT INTO provider_state (resource_key, kind, state, updated_at) VALUES ('`+p.ID+`/vm:1', 'script', '{}', 0)`); err != nil {
		t.Fatal(err)
	}
	if _, err := h.svc.Create(ctx, providers.Input{Name: ptr("gcp"), Script: ptr("gcp.sh")}); err == nil || !strings.Contains(err.Error(), "refused") {
		t.Errorf("insert: %v", err)
	}
	if _, err := h.svc.Update(ctx, p.ID, providers.Input{Script: ptr("gcp.sh")}); err == nil || !strings.Contains(err.Error(), "refused") {
		t.Errorf("update: %v", err)
	}
	if err := h.svc.Delete(ctx, p.ID); err == nil || !strings.Contains(err.Error(), "refused") {
		t.Errorf("delete: %v", err)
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
	if _, err := h.svc.Call(ctx, "gcp", "", providers.Request{Mode: providers.ModeRegions}); err == nil || errors.Is(err, providers.ErrUnknownProvider) {
		t.Errorf("call without a table: %v", err)
	}
}

func TestEnvKeySize(t *testing.T) {
	t.Parallel()
	defer func() {
		if r := recover(); r == nil || !strings.Contains(r.(string), "32 bytes") {
			t.Errorf("recovered %v", r)
		}
	}()
	providers.New(providers.Options{EnvKey: []byte("short")})
}

func TestEnvKey(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := providers.EnvKeyPath(dir)
	// A missing key with values sealed under it isn't replaced.
	if _, err := providers.LoadEnvKey(path, true); err == nil || !strings.Contains(err.Error(), "is missing") ||
		!strings.Contains(err.Error(), path) {
		t.Errorf("missing with sealed values: %v", err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Errorf("a key was made: %v", err)
	}
	key, err := providers.LoadEnvKey(path, false)
	if err != nil || len(key) != providers.EnvKeySize {
		t.Fatalf("made = %d bytes, %v", len(key), err)
	}
	for p, mode := range map[string]os.FileMode{path: 0o600, filepath.Dir(path): 0o700 | os.ModeDir} {
		if fi, err := os.Stat(p); err != nil || fi.Mode() != mode {
			t.Errorf("%s: mode %v, %v", p, fi.Mode(), err)
		}
	}
	again, err := providers.LoadEnvKey(path, false)
	if err != nil || !slices.Equal(again, key) {
		t.Errorf("read again = %v", err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := providers.LoadEnvKey(path, false); err == nil || !strings.Contains(err.Error(), "make it 0600") {
		t.Errorf("readable by others: %v", err)
	}
	if err := os.WriteFile(path, []byte("short\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := providers.LoadEnvKey(path, false); err == nil || !strings.Contains(err.Error(), "32 bytes") {
		t.Errorf("short: %v", err)
	}
	// A directory in its place can't be read, and a file where the keys
	// directory goes can't hold one.
	if _, err := providers.LoadEnvKey(dir, false); err == nil {
		t.Error("read a directory")
	}
	blocked := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(blocked, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := providers.LoadEnvKey(filepath.Join(blocked, "keys", providers.EnvKeyFile), false); err == nil {
		t.Error("made a key under a file")
	}
	// Nor can a read-only directory, except for root, who writes
	// anywhere.
	ro := filepath.Join(t.TempDir(), "keys")
	if err := os.Mkdir(ro, 0o500); err != nil {
		t.Fatal(err)
	}
	root := os.Geteuid() == 0
	if _, err := providers.LoadEnvKey(filepath.Join(ro, providers.EnvKeyFile), false); err == nil && !root {
		t.Error("made a key in a read-only directory")
	}
	if _, err := providers.LoadEnvKey(filepath.Join(ro, "keys", providers.EnvKeyFile), false); err == nil && !root {
		t.Error("made a keys directory in a read-only one")
	}
}
