package gatewayapi

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/josegonzalez/tidepool/internal/api/apitest"
	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/server"
)

func TestGateway(t *testing.T) {
	t.Parallel()
	v := apitest.New(t)
	signIn := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			p := &auth.Principal{User: auth.User{ID: "u", Username: "vera"}, Role: auth.RoleDeveloper}
			next.ServeHTTP(w, r.WithContext(auth.WithPrincipal(r.Context(), p)))
		})
	}
	for _, tc := range []struct {
		advertise, publicURL, host, want string
		port                             int
	}{
		{"", "https://tidepool.example.com", "other.example.com", "tidepool.example.com", 2222},
		{"", "https://tidepool.example.com:8443/base", "other.example.com", "tidepool.example.com", 2222},
		{"", "https://[2001:db8::1]:8443", "other.example.com", "2001:db8::1", 2222},
		{"", "", "other.example.com:8080", "other.example.com", 2222},
		{"", "", "other.example.com", "other.example.com", 2222},
		{"", "", "[2001:db8::2]:8080", "2001:db8::2", 2222},
		{"", "", "[2001:db8::3]", "2001:db8::3", 2222},
		// gateway.advertise_addr wins over both.
		{"ssh.example.com:22", "https://tidepool.example.com", "other.example.com", "ssh.example.com", 22},
		{"[2001:db8::4]:2200", "", "other.example.com", "2001:db8::4", 2200},
		// A host that can't go in an ssh_config: the request's is the
		// caller's mistake, public_url's the operator's.
		{"", "", "bad_host.example.com", "", http.StatusBadRequest},
		{"", "", "evil.example.com%0AProxyCommand", "", http.StatusBadRequest},
		{"", "https://bad_host.example.com", "other.example.com", "", http.StatusInternalServerError},
	} {
		cfg := config.Default()
		cfg.Server.PublicURL = tc.publicURL
		cfg.Gateway.AdvertiseAddr = tc.advertise
		srv := server.New(server.Options{Config: func() *config.Config { return cfg }, Logger: slog.New(slog.DiscardHandler),
			Clock: clock.New(), Registry: prometheus.NewRegistry(), Middleware: []func(http.Handler) http.Handler{signIn},
			Mount: Mount(Options{Config: func() *config.Config { return cfg }, Port: func() int { return 2222 }})})
		req := httptest.NewRequest(http.MethodGet, "/api/gateway", http.NoBody)
		req.Host = tc.host
		resp := v.Serve(t, srv.Handler(), req)
		if tc.want == "" {
			if resp.StatusCode != tc.port {
				t.Errorf("%q, %q: %d %s, want %d", tc.publicURL, tc.host, resp.StatusCode, resp.Body, tc.port)
			}
			continue
		}
		var got gen.Gateway
		if resp.StatusCode != http.StatusOK || json.Unmarshal(resp.Body, &got) != nil || got.Host != tc.want || got.Port != tc.port {
			t.Errorf("%q, %q: %d %s", tc.publicURL, tc.host, resp.StatusCode, resp.Body)
		}
	}
}
