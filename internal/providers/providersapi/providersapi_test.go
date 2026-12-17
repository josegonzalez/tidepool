package providersapi

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/josegonzalez/tidepool/internal/api/apitest"
	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/providers"
	"github.com/josegonzalez/tidepool/internal/providers/providertest"
	"github.com/josegonzalez/tidepool/internal/server"
	"github.com/josegonzalez/tidepool/internal/store/storetest"
)

var start = time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)

func TestProviders(t *testing.T) {
	t.Parallel()
	cfg := config.Default()
	cfg.Providers = config.Providers{
		{Name: "docker", Type: config.ProviderTypeScript, Script: config.ProviderScript{Path: "/data/providers/docker.sh", Timeout: config.DefaultProviderTimeout},
			Env: config.EnvVars{{Name: "TOKEN", Value: "very-secret"}}},
		{Name: "aws", Type: config.ProviderTypeScript, Script: config.ProviderScript{Path: "/aws.sh", Timeout: config.Duration(time.Hour)}},
	}
	cfgFn := func() *config.Config { return cfg }
	fake := &providertest.Fake{Name: "docker"}
	clk := clock.NewFake(start)
	svc := providers.New(providers.Options{Store: storetest.New(t), Config: cfgFn, Clock: clk, DegradeAfter: 1,
		Logger: slog.New(slog.DiscardHandler),
		New:    func(config.Provider) (providers.Provider, error) { return fake, nil }})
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
		Middleware: []func(http.Handler) http.Handler{signIn}, Mount: Mount(Options{Service: svc})})
	v := apitest.New(t)
	get := func(user, target string, status int) apitest.Response {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, target, http.NoBody)
		req.Header.Set("X-Test-User", user)
		resp := v.Serve(t, srv.Handler(), req)
		if resp.StatusCode != status {
			t.Fatalf("GET %s = %d, want %d: %s", target, resp.StatusCode, status, resp.Body)
		}
		return resp
	}

	// The docker provider fails once (degraded at one failure here) and
	// answers a volume mode unsupported.
	ctx := context.Background()
	fake.FailNext(providers.ModeRegions, errors.New("boom"))
	_, _ = svc.Call(ctx, "docker", "", providers.Request{Mode: providers.ModeRegions})
	_, _ = svc.Call(ctx, "docker", "", providers.Request{Mode: providers.ModeVolumeCreate})

	var list gen.ProviderList
	get("ada", "/api/admin/providers", http.StatusOK).JSON(t, &list)
	if len(list.Items) != 2 || list.Items[0].Name != "aws" || list.Items[0].Health != gen.Healthy || list.Items[0].HealthSince != nil ||
		list.Items[0].Script.Timeout != "1h" || len(list.Items[0].UnsupportedModes) != 0 {
		t.Errorf("list = %+v", list)
	}
	var docker gen.Provider
	resp := get("ada", "/api/admin/providers/DOCKER", http.StatusOK)
	resp.JSON(t, &docker)
	if docker.Name != "docker" || docker.Health != gen.Degraded || docker.HealthSince == nil || !docker.HealthSince.Equal(start) ||
		docker.LastError == nil || !strings.HasPrefix(*docker.LastError, "provider docker: regions: ") || docker.Script.Path != "/data/providers/docker.sh" ||
		docker.Script.Timeout != "10m" || docker.Source != gen.Config || docker.Type != gen.Script ||
		!slices.Equal(docker.UnsupportedModes, []string{"volume-create"}) {
		t.Errorf("docker = %+v", docker)
	}
	if strings.Contains(string(resp.Body), "very-secret") || strings.Contains(string(resp.Body), "TOKEN") {
		t.Errorf("the environment shows: %s", resp.Body)
	}
	get("ada", "/api/admin/providers/gcp", http.StatusNotFound)
	get("dev", "/api/admin/providers", http.StatusForbidden)
	get("dev", "/api/admin/providers/docker", http.StatusForbidden)
}
