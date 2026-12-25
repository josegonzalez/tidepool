package hostsapi

import (
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/josegonzalez/tidepool/internal/api/apitest"
	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/hosts"
	"github.com/josegonzalez/tidepool/internal/server"
	"github.com/josegonzalez/tidepool/internal/store/storetest"
)

// TestHostProfileAccess sends every profile route through the real
// authentication middleware: only an admin, with a session or an admin
// token, gets an answer.
func TestHostProfileAccess(t *testing.T) {
	t.Parallel()
	st := storetest.New(t)
	logger := slog.New(slog.DiscardHandler)
	fake := clock.NewFake(start)
	cfg := config.Default()
	cfgFn := func() *config.Config { return cfg }
	rec := audit.New(audit.Options{Store: st, Clock: fake, Logger: logger})
	authSvc, err := auth.New(t.Context(), auth.Options{Store: st, Recorder: rec, Config: cfgFn, Clock: fake, Logger: logger,
		HashParams: auth.HashParams{Memory: 64, Time: 1, Threads: 1}})
	if err != nil {
		t.Fatal(err)
	}
	svc := hosts.New(hosts.Options{Store: st, Recorder: rec, Config: cfgFn, Clock: fake, Logger: logger})
	h := server.New(server.Options{Config: cfgFn, Logger: logger, Clock: fake, Registry: prometheus.NewRegistry(),
		Middleware: []func(http.Handler) http.Handler{authSvc.Middleware},
		Mount:      func(r chi.Router) { Mount(Options{Service: svc, Logger: logger})(r) }}).Handler()
	v := apitest.New(t)

	const password = "a long enough password"
	cookies := map[string][]*http.Cookie{}
	tokens := map[string]string{}
	for name, role := range map[string]string{"ada": auth.RoleAdmin, "dev": auth.RoleDeveloper} {
		u, err := authSvc.CreateUser(t.Context(), auth.NewUser{Username: name, Role: role, Password: password})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := st.DB().Exec(`UPDATE users SET must_change_password = 0 WHERE id = ?`, u.ID); err != nil {
			t.Fatal(err)
		}
		w := httptest.NewRecorder()
		if u, err = authSvc.SignIn(w, httptest.NewRequest(http.MethodPost, "/api/session", http.NoBody), name, password); err != nil {
			t.Fatal(err)
		}
		cookies[name] = w.Result().Cookies()
		for _, scope := range []string{auth.ScopeRead, auth.ScopeVMControl, auth.ScopeAdmin} {
			if role != auth.RoleAdmin && scope == auth.ScopeAdmin {
				continue
			}
			value, _, err := authSvc.CreateToken(t.Context(), &auth.Principal{User: u, Role: role, Method: auth.MethodSession}, u.ID,
				auth.NewToken{Name: scope, Scope: scope, ExpiresAt: start.Add(24 * time.Hour)})
			if err != nil {
				t.Fatal(err)
			}
			tokens[name+" "+scope] = value
		}
	}

	callers := []struct {
		name, cookie, token string
		status              int // 0 for a caller who may
	}{
		{name: "anonymous", status: http.StatusUnauthorized},
		{name: "a developer", cookie: "dev", status: http.StatusForbidden},
		{name: "a developer's read token", token: "dev read", status: http.StatusForbidden},
		{name: "a developer's vm_control token", token: "dev vm_control", status: http.StatusForbidden},
		{name: "an admin's read token", token: "ada read", status: http.StatusForbidden},
		{name: "an admin's vm_control token", token: "ada vm_control", status: http.StatusForbidden},
		{name: "an admin", cookie: "ada"},
		{name: "an admin's admin token", token: "ada admin"},
	}
	routes := []struct {
		method, path, body string
		status             int
	}{
		{http.MethodGet, "", "", http.StatusOK},
		{http.MethodPost, "", `{"name":"db","spec":{"sudo":true}}`, http.StatusCreated},
		{http.MethodGet, "/web", "", http.StatusOK},
		{http.MethodPatch, "/web", `{"name":"web"}`, http.StatusOK},
		{http.MethodGet, "/web/versions", "", http.StatusOK},
		{http.MethodPost, "/web/versions", `{"spec":{"sudo":true}}`, http.StatusCreated},
		{http.MethodGet, "/web/versions/1", "", http.StatusOK},
		{http.MethodDelete, "/web", "", http.StatusNoContent},
	}
	count := func(query string) (n int) {
		t.Helper()
		if err := st.DB().QueryRow(query).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	for _, c := range callers {
		// Each caller finds one profile, web at version 1.
		if _, err := st.DB().Exec(`DELETE FROM host_profile_versions`); err != nil {
			t.Fatal(err)
		}
		if _, err := st.DB().Exec(`DELETE FROM host_profiles`); err != nil {
			t.Fatal(err)
		}
		if _, err := svc.CreateProfile(t.Context(), "u", "web", config.EmptyHostProfileSpec); err != nil {
			t.Fatal(err)
		}
		for _, r := range routes {
			body := strings.NewReader(r.body)
			req := httptest.NewRequest(r.method, "/api/admin/host-profiles"+r.path, body)
			if r.body != "" {
				req.Header.Set("Content-Type", "application/json")
			}
			for _, ck := range cookies[c.cookie] {
				req.AddCookie(ck)
			}
			if c.token != "" {
				req.Header.Set("Authorization", "Bearer "+tokens[c.token])
			}
			want := r.status
			if c.status != 0 {
				want = c.status
			}
			resp := v.Serve(t, h, req)
			if resp.StatusCode != want {
				t.Errorf("%s: %s %q = %d, want %d: %s", c.name, r.method, r.path, resp.StatusCode, want, resp.Body)
			}
			if c.status != 0 && strings.Contains(string(resp.Body), "web") {
				t.Errorf("%s: %s %q shows the profile: %s", c.name, r.method, r.path, resp.Body)
			}
		}
		if c.status != 0 && (count(`SELECT count(*) FROM host_profiles WHERE name = 'web' AND current_version = 1`) != 1 ||
			count(`SELECT count(*) FROM host_profiles`) != 1) {
			t.Errorf("%s changed the profiles", c.name)
		}
	}
}
