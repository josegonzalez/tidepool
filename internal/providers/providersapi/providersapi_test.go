package providersapi

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/josegonzalez/tidepool/internal/api/apitest"
	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/exectest"
	"github.com/josegonzalez/tidepool/internal/providers"
	"github.com/josegonzalez/tidepool/internal/providers/providertest"
	"github.com/josegonzalez/tidepool/internal/server"
	"github.com/josegonzalez/tidepool/internal/store"
	"github.com/josegonzalez/tidepool/internal/store/storetest"
)

var start = time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)

type harness struct {
	t     *testing.T
	cfg   *config.Config
	svc   *providers.Service
	fake  *providertest.Fake
	st    *store.Store
	rec   *audit.Recorder
	h     http.Handler
	v     *apitest.Validator
	inUse []string
	needs providers.Needs
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	h := &harness{t: t, cfg: config.Default(), fake: &providertest.Fake{Name: "docker"}, st: storetest.New(t), v: apitest.New(t)}
	h.cfg.Storage.DataDir = t.TempDir()
	// BASH_ENV and SHELLOPTS are listed to show they are refused even so.
	h.cfg.ProvidersAllowedEnv = []string{"KEY", "EMPTY", "ADDED", "BASH_ENV", "SHELLOPTS"}
	h.cfg.Providers = config.Providers{
		{Name: "docker", Type: config.ProviderTypeScript, Script: config.ProviderScript{Path: "/data/providers/docker.sh", Timeout: config.DefaultProviderTimeout},
			Env: config.EnvVars{{Name: "TOKEN", Value: "very-secret"}}},
		{Name: "aws", Type: config.ProviderTypeScript, Script: config.ProviderScript{Path: "/aws.sh", Timeout: config.Duration(time.Hour)}},
	}
	cfgFn := func() *config.Config { return h.cfg }
	clk := clock.NewFake(start)
	h.rec = audit.New(audit.Options{Store: h.st, Clock: clk, Logger: slog.New(slog.DiscardHandler)})
	h.svc = providers.New(providers.Options{Store: h.st, Recorder: h.rec, Config: cfgFn, Clock: clk, DegradeAfter: 1,
		Logger: slog.New(slog.DiscardHandler),
		New:    func(config.Provider) (providers.Provider, error) { return h.fake, nil },
		InUse:  func(context.Context, string) ([]string, error) { return h.inUse, nil },
		Needed: func(context.Context, providers.Querier, string) (providers.Needs, error) { return h.needs, nil }})
	signIn := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			p := &auth.Principal{User: auth.User{ID: "U2", Username: "dev"}, Role: auth.RoleDeveloper}
			if r.Header.Get("X-Test-User") == "ada" {
				p = &auth.Principal{User: auth.User{ID: "U1", Username: "ada"}, Role: auth.RoleAdmin}
			}
			next.ServeHTTP(w, r.WithContext(auth.WithPrincipal(r.Context(), p)))
		})
	}
	srv := server.New(server.Options{Config: cfgFn, Logger: slog.New(slog.DiscardHandler), Clock: clk, Registry: prometheus.NewRegistry(),
		Middleware: []func(http.Handler) http.Handler{signIn}, Mount: Mount(Options{Service: h.svc})})
	h.h = srv.Handler()
	return h
}

// send sends a request as user and checks its status.
func (h *harness) send(user, method, target, body string, status int) apitest.Response {
	h.t.Helper()
	var r io.Reader = http.NoBody
	if body != "" {
		r = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, target, r)
	req.Header.Set("X-Test-User", user)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	resp := h.v.Serve(h.t, h.h, req)
	if resp.StatusCode != status {
		h.t.Fatalf("%s %s = %d, want %d: %s", method, target, resp.StatusCode, status, resp.Body)
	}
	return resp
}

func (h *harness) script(name string) {
	h.t.Helper()
	dir := providers.ScriptDir(h.cfg.Storage.DataDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		h.t.Fatal(err)
	}
	exectest.Write(h.t, filepath.Join(dir, name), "#!/bin/sh\n")
}

func TestProviders(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	// The docker provider fails once (degraded at one failure here) and
	// answers a volume mode unsupported.
	ctx := context.Background()
	h.fake.FailNext(providers.ModeRegions, errors.New("boom"))
	_, _ = h.svc.Call(ctx, "docker", "", providers.Request{Mode: providers.ModeRegions})
	_, _ = h.svc.Call(providers.WithProbe(ctx), "docker", "", providers.Request{Mode: providers.ModeVolumeCreate})

	var list gen.ProviderList
	h.send("ada", http.MethodGet, "/api/admin/providers", "", http.StatusOK).JSON(t, &list)
	if len(list.Items) != 2 || list.Items[0].Name != "aws" || list.Items[0].Health != gen.Healthy || list.Items[0].HealthSince != nil ||
		list.Items[0].Script.Timeout != "1h" || len(list.Items[0].UnsupportedModes) != 0 || list.Items[0].Id != "config:aws" {
		t.Errorf("list = %+v", list)
	}
	var docker gen.Provider
	resp := h.send("ada", http.MethodGet, "/api/admin/providers/config:docker", "", http.StatusOK)
	resp.JSON(t, &docker)
	if docker.Name != "docker" || docker.Health != gen.Degraded || docker.HealthSince == nil || !docker.HealthSince.Equal(start) ||
		docker.LastError == nil || !strings.HasPrefix(*docker.LastError, "provider docker: regions: ") || docker.Script.Path != "/data/providers/docker.sh" ||
		docker.Script.Timeout != "10m" || docker.Source != gen.Config || docker.Type != gen.ProviderTypeScript ||
		!slices.Equal(docker.UnsupportedModes, []string{"volume-create"}) || len(docker.Env) != 1 || docker.Env[0] != (gen.ProviderEnvVar{Name: "TOKEN", Set: true}) {
		t.Errorf("docker = %+v", docker)
	}
	if strings.Contains(string(resp.Body), "very-secret") {
		t.Errorf("an environment value shows: %s", resp.Body)
	}
	h.send("ada", http.MethodGet, "/api/admin/providers/gcp", "", http.StatusNotFound)
	h.send("dev", http.MethodGet, "/api/admin/providers", "", http.StatusForbidden)
	h.send("dev", http.MethodGet, "/api/admin/providers/config:docker", "", http.StatusForbidden)
	h.send("dev", http.MethodPost, "/api/admin/providers", `{}`, http.StatusForbidden)
}

func TestScripts(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	var out gen.ProviderScriptList
	h.send("ada", http.MethodGet, "/api/admin/providers/scripts", "", http.StatusOK).JSON(t, &out)
	if out.Folder != providers.ScriptDir(h.cfg.Storage.DataDir) || len(out.Items) != 0 || !slices.Equal(out.AllowedEnv, h.cfg.ProvidersAllowedEnv) {
		t.Errorf("scripts = %+v", out)
	}
	h.script("b.sh")
	h.script("a.sh")
	h.send("ada", http.MethodGet, "/api/admin/providers/scripts", "", http.StatusOK).JSON(t, &out)
	if !slices.Equal(out.Items, []string{"a.sh", "b.sh"}) {
		t.Errorf("scripts = %v", out.Items)
	}
	// A folder that can't be read fails.
	if err := os.RemoveAll(providers.ScriptDir(h.cfg.Storage.DataDir)); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(providers.ScriptDir(h.cfg.Storage.DataDir), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	h.send("ada", http.MethodGet, "/api/admin/providers/scripts", "", http.StatusInternalServerError)
}

func TestWrites(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.script("gcp.sh")
	h.script("gcp2.sh")

	// Making one.
	var p gen.Provider
	h.send("ada", http.MethodPost, "/api/admin/providers",
		`{"name":"gcp","type":"script","script":{"path":"gcp.sh","timeout":"20m"},"env":{"KEY":"s3cret","EMPTY":""}}`,
		http.StatusCreated).JSON(t, &p)
	if p.Name != "gcp" || p.Source != gen.Database || p.Script.Path != "gcp.sh" || p.Script.Timeout != "20m" || p.HiddenByConfig ||
		len(p.Env) != 2 || p.Env[0] != (gen.ProviderEnvVar{Name: "EMPTY"}) || p.Env[1] != (gen.ProviderEnvVar{Name: "KEY", Set: true}) ||
		p.PassEnv == nil || len(p.PassEnv) != 0 || p.CreatedAt == nil || p.UpdatedAt == nil {
		t.Errorf("created %+v", p)
	}
	target := "/api/admin/providers/" + p.Id
	for _, c := range []struct {
		body, code string
		status     int
	}{
		{`{"name":"Docker","script":{"path":"gcp.sh"}}`, "name_taken", http.StatusConflict},
		{`{"name":"GCP","script":{"path":"gcp.sh"}}`, "name_taken", http.StatusConflict},
		{`{"name":"x","script":{"path":"../gcp.sh"}}`, "bad_request", http.StatusBadRequest},
		{`{"name":"x","script":{"path":"none.sh"}}`, "bad_request", http.StatusBadRequest},
		{`{"name":"x","script":{"path":"gcp.sh","timeout":"soon"}}`, "bad_request", http.StatusBadRequest},
		{`{"name":"x","script":{}}`, "bad_request", http.StatusBadRequest},
		{`{"name":"x","script":{"path":"gcp.sh"},"env":{"TIDEPOOL_X":"1"}}`, "bad_request", http.StatusBadRequest},
		{`{"name":"x","script":{"path":"gcp.sh"},"pass_env":["HOME"]}`, "bad_request", http.StatusBadRequest},
		{`{"name":"x","script":{"path":"gcp.sh"},"env":{"BASH_ENV":"/tmp/x"}}`, "bad_request", http.StatusBadRequest},
		{`{"name":"x","script":{"path":"gcp.sh"},"env":{"SHELLOPTS":"xtrace"}}`, "bad_request", http.StatusBadRequest},
		{`{"name":"x","script":{"path":"gcp.sh"},"env":{"AWS_REGION":"r"}}`, "bad_request", http.StatusBadRequest},
		{`{"name":"x","script":{"path":"gcp.sh"},"extra":1}`, "bad_request", http.StatusBadRequest},
	} {
		resp := h.send("ada", http.MethodPost, "/api/admin/providers", c.body, c.status)
		if !strings.Contains(string(resp.Body), `"code":"`+c.code+`"`) {
			t.Errorf("%s: %s", c.body, resp.Body)
		}
	}

	// Changing one: replace a value, remove one, keep the rest.
	h.send("ada", http.MethodPatch, target, `{"script":{"timeout":"off"},"env":{"KEY":"n3w","EMPTY":null,"ADDED":"a"}}`,
		http.StatusOK).JSON(t, &p)
	if p.Script.Path != "gcp.sh" || p.Script.Timeout != "10m" || len(p.Env) != 2 || p.Env[0] != (gen.ProviderEnvVar{Name: "ADDED", Set: true}) ||
		p.Env[1] != (gen.ProviderEnvVar{Name: "KEY", Set: true}) {
		t.Errorf("updated %+v", p)
	}
	// Another script clears the values.
	h.send("ada", http.MethodPatch, target, `{"script":{"path":"gcp2.sh"}}`, http.StatusOK).JSON(t, &p)
	if p.Script.Path != "gcp2.sh" || p.Env[0].Set || p.Env[1].Set {
		t.Errorf("after another script %+v", p)
	}
	for _, body := range []string{`{"pass_env":["A"]}`, `{"env":{"BASH_ENV":"/tmp/x"}}`, `{"env":{"SHELLOPTS":"xtrace"}}`} {
		resp := h.send("ada", http.MethodPatch, target, body, http.StatusBadRequest)
		if !strings.Contains(string(resp.Body), `"bad_request"`) {
			t.Errorf("%s: %s", body, resp.Body)
		}
	}
	h.send("ada", http.MethodPatch, target, `{"script":{"timeout":"x"}}`, http.StatusBadRequest)
	h.send("ada", http.MethodPatch, target, `{"script":{"path":"a/b"}}`, http.StatusBadRequest)
	h.send("ada", http.MethodPatch, "/api/admin/providers/config:docker", `{}`, http.StatusConflict)
	h.send("ada", http.MethodPatch, "/api/admin/providers/nope", `{}`, http.StatusNotFound)

	// The audit log has every write, without a value.
	ctx := context.Background()
	h.rec.Flush()
	res, err := h.rec.Search(ctx, audit.Query{})
	if err != nil {
		t.Fatal(err)
	}
	var actions []string
	for _, e := range res.Events {
		if e.Target.Type != "provider" {
			continue
		}
		actions = append(actions, e.Action)
		if strings.Contains(e.Details, "s3cret") || strings.Contains(e.Details, "n3w") {
			t.Errorf("an audit entry has a value: %s", e.Details)
		}
	}
	if !slices.Equal(actions, []string{"provider.update", "provider.update", "provider.create"}) {
		t.Errorf("audit actions = %v", actions)
	}
	if !strings.Contains(res.Events[0].Details, `"env_cleared":["ADDED","KEY"]`) {
		t.Errorf("audit details = %s", res.Events[0].Details)
	}

	// A provider the file hides is named in the refusal.
	h.cfg.Providers = append(h.cfg.Providers, config.Provider{Name: "GCP", Type: config.ProviderTypeScript})
	resp := h.send("ada", http.MethodPatch, target, `{}`, http.StatusConflict)
	if !strings.Contains(string(resp.Body), `"config_managed"`) || !strings.Contains(string(resp.Body), "declares a provider named GCP") {
		t.Errorf("hidden: %s", resp.Body)
	}
	h.cfg.Providers = h.cfg.Providers[:2]

	// Deleting: refused while templates use it.
	h.inUse = []string{"go-dev"}
	resp = h.send("ada", http.MethodDelete, target, "", http.StatusConflict)
	if !strings.Contains(string(resp.Body), `"provider_in_use"`) || !strings.Contains(string(resp.Body), `"go-dev"`) {
		t.Errorf("in use: %s", resp.Body)
	}
	// What else needs it is named with them.
	h.needs = providers.Needs{Servers: []string{"ada/web"}, Left: []string{"volume ada/home"}}
	resp = h.send("ada", http.MethodDelete, target, "", http.StatusConflict)
	for _, want := range []string{`"templates":["go-dev"]`, `"servers":["ada/web"]`, `"left":["volume ada/home"]`} {
		if !strings.Contains(string(resp.Body), want) {
			t.Errorf("in use and needed: %s lacks %s", resp.Body, want)
		}
	}
	h.inUse, h.needs = nil, providers.Needs{Servers: []string{"ada/web"}, Instances: []string{"i-9"}, Left: []string{"volume ada/home"}}
	resp = h.send("ada", http.MethodDelete, target, "", http.StatusConflict)
	for _, want := range []string{`"provider_in_use"`, "still needed. Servers: ada/web. Instances being destroyed: i-9.", `"servers":["ada/web"]`,
		`"volumes":[]`, `"snapshots":[]`, `"instances":["i-9"]`, `"left":["volume ada/home"]`, `"templates":[]`} {
		if !strings.Contains(string(resp.Body), want) {
			t.Errorf("needed: %s lacks %s", resp.Body, want)
		}
	}
	h.needs = providers.Needs{}
	h.send("ada", http.MethodDelete, target, "", http.StatusNoContent)
	h.send("ada", http.MethodGet, target, "", http.StatusNotFound)
	h.send("ada", http.MethodDelete, "/api/admin/providers/config:aws", "", http.StatusConflict)

	// A store that fails answers 500.
	if err := h.st.Close(); err != nil {
		t.Fatal(err)
	}
	h.send("ada", http.MethodGet, "/api/admin/providers", "", http.StatusInternalServerError)
}

func (h *harness) module(name string) {
	h.t.Helper()
	dir := filepath.Join(providers.ScriptDir(h.cfg.Storage.DataDir), name)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		h.t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "main.tf"), []byte("# module\n"), 0o600); err != nil {
		h.t.Fatal(err)
	}
}

func TestOpenTofuProviders(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.cfg.Providers = append(h.cfg.Providers, config.Provider{Name: "registry", Type: config.ProviderTypeOpenTofu,
		Module: config.ProviderModule{Source: "https://u:s3cret@example.com/aws.zip", Timeout: config.DefaultProviderTimeout}})
	h.module("do")
	h.module("do2")
	h.script("aws.sh")

	var mods gen.ProviderModuleList
	h.send("ada", http.MethodGet, "/api/admin/providers/modules", "", http.StatusOK).JSON(t, &mods)
	if !slices.Equal(mods.Items, []string{"do", "do2"}) || mods.Folder != providers.ScriptDir(h.cfg.Storage.DataDir) {
		t.Errorf("modules = %+v", mods)
	}
	h.send("dev", http.MethodGet, "/api/admin/providers/modules", "", http.StatusForbidden)

	for _, body := range []string{
		`{"name":"t","type":"opentofu"}`,
		`{"name":"t","type":"opentofu","module":{"path":"do","timeout":"soon"}}`,
		`{"name":"t","type":"opentofu","script":{"path":"aws.sh"}}`,
		`{"name":"t","module":{"path":"do"},"script":{"path":"aws.sh"}}`,
		`{"name":"t"}`,
	} {
		h.send("ada", http.MethodPost, "/api/admin/providers", body, http.StatusBadRequest)
	}
	var p gen.Provider
	h.send("ada", http.MethodPost, "/api/admin/providers",
		`{"name":"tofu","type":"opentofu","module":{"path":"do","timeout":"30m"},"env":{"KEY":"v"}}`, http.StatusCreated).JSON(t, &p)
	if p.Type != gen.ProviderTypeOpentofu || p.Script != nil || p.Module == nil || p.Module.Path != "do" || p.Module.Timeout != "30m" {
		t.Errorf("created %+v", p)
	}
	h.send("ada", http.MethodPatch, "/api/admin/providers/"+p.Id, `{"module":{"path":"do2"}}`, http.StatusOK).JSON(t, &p)
	if p.Module.Path != "do2" || len(p.Env) != 1 || p.Env[0].Set {
		t.Errorf("updated %+v", p)
	}
	h.send("ada", http.MethodPatch, "/api/admin/providers/"+p.Id, `{"module":{"timeout":"x"}}`, http.StatusBadRequest)

	var list gen.ProviderList
	h.send("ada", http.MethodGet, "/api/admin/providers", "", http.StatusOK).JSON(t, &list)
	found := false
	for _, item := range list.Items {
		if item.Name == "registry" {
			found = item.Module != nil && item.Module.Source == "https://***@example.com/aws.zip" && item.Module.Path == "" && item.Script == nil
		}
	}
	if !found {
		t.Errorf("declared opentofu provider: %+v", list.Items)
	}
}

func TestModulesFolderUnreadable(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	if err := os.WriteFile(providers.ScriptDir(h.cfg.Storage.DataDir), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	h.send("ada", http.MethodGet, "/api/admin/providers/modules", "", http.StatusInternalServerError)
}
