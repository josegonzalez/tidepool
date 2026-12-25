package hostsapi

import (
	"cmp"
	"context"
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
	"github.com/josegonzalez/tidepool/internal/enroll"
	"github.com/josegonzalez/tidepool/internal/hosts"
	"github.com/josegonzalez/tidepool/internal/permissions"
	"github.com/josegonzalez/tidepool/internal/pki"
	"github.com/josegonzalez/tidepool/internal/pki/pkitest"
	"github.com/josegonzalez/tidepool/internal/server"
	"github.com/josegonzalez/tidepool/internal/store"
	"github.com/josegonzalez/tidepool/internal/store/storetest"
)

// accessEnv serves the routes behind the real authentication middleware.
type accessEnv struct {
	t       *testing.T
	st      *store.Store
	auth    *auth.Service
	svc     *hosts.Service
	h       http.Handler
	v       *apitest.Validator
	users   map[string]auth.User
	cookies map[string][]*http.Cookie
	tokens  map[string]string // by "user scope", and "user scope limited"
}

// newAccessEnv makes the named users, each with a session and a token of
// every scope they can have, unlimited and limited to one server.
func newAccessEnv(t *testing.T, roles map[string]string) *accessEnv {
	t.Helper()
	st := storetest.New(t)
	logger := slog.New(slog.DiscardHandler)
	fake := clock.NewFake(start)
	cfg := config.Default()
	cfgFn := func() *config.Config { return cfg }
	rec := audit.New(audit.Options{Store: st, Clock: fake, Logger: logger})
	keys, err := pki.Load(t.Context(), pki.Options{Source: pkitest.Keys(t), Store: st, Clock: fake})
	if err != nil {
		t.Fatal(err)
	}
	svc := hosts.New(hosts.Options{Store: st, Recorder: rec, Config: cfgFn, Clock: fake, Logger: logger,
		Tokens: enroll.New(enroll.Options{Store: st, Recorder: rec, PKI: keys, Clock: fake})})
	refs := func(ctx context.Context) ([]auth.TemplateRef, error) {
		ps, err := svc.ProfileRefs(ctx)
		out := make([]auth.TemplateRef, len(ps))
		for i, p := range ps {
			out[i] = auth.TemplateRef{ID: p.ID, Name: p.Name}
		}
		return out, err
	}
	authSvc, err := auth.New(t.Context(), auth.Options{Store: st, Recorder: rec, Config: cfgFn, Clock: fake, Logger: logger,
		HostProfiles: refs, HashParams: auth.HashParams{Memory: 64, Time: 1, Threads: 1}})
	if err != nil {
		t.Fatal(err)
	}
	e := &accessEnv{t: t, st: st, auth: authSvc, svc: svc, v: apitest.New(t),
		users: map[string]auth.User{}, cookies: map[string][]*http.Cookie{}, tokens: map[string]string{}}
	e.h = server.New(server.Options{Config: cfgFn, Logger: logger, Clock: fake, Registry: prometheus.NewRegistry(),
		Middleware: []func(http.Handler) http.Handler{authSvc.Middleware},
		Mount: func(r chi.Router) {
			Mount(Options{Service: svc, Logger: logger, Permissions: authSvc.Permissions,
				AgentURL: func() string { return "https://tidepool.test:8443" }, CAPEM: keys.TLSCAPEM})(r)
		}}).Handler()

	const password = "a long enough password"
	for name, role := range roles {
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
		e.users[name] = u
		e.cookies[name] = w.Result().Cookies()
		for _, scope := range []string{auth.ScopeRead, auth.ScopeVMControl, auth.ScopeAdmin} {
			if scope == auth.ScopeAdmin && role != auth.RoleAdmin {
				continue
			}
			for suffix, servers := range map[string][]string{"": nil, " limited": {"s1"}} {
				if scope == auth.ScopeAdmin && servers != nil {
					continue
				}
				value, _, err := authSvc.CreateToken(t.Context(), &auth.Principal{User: u, Role: role, Method: auth.MethodSession}, u.ID,
					auth.NewToken{Name: scope + suffix, Scope: scope, Servers: servers, ExpiresAt: start.Add(24 * time.Hour)})
				if err != nil {
					t.Fatal(err)
				}
				e.tokens[name+" "+scope+suffix] = value
			}
		}
	}
	return e
}

func (e *accessEnv) exec(query string, args ...any) {
	e.t.Helper()
	if _, err := e.st.DB().Exec(query, args...); err != nil {
		e.t.Fatal(err)
	}
}

// send sends a request with a user's session or a token.
func (e *accessEnv) send(cookie, token, method, path, body string) apitest.Response {
	e.t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	for _, ck := range e.cookies[cookie] {
		req.AddCookie(ck)
	}
	if token != "" {
		value, ok := e.tokens[token]
		if !ok {
			e.t.Fatalf("no token %q", token)
		}
		req.Header.Set("Authorization", "Bearer "+value)
	}
	return e.v.Serve(e.t, e.h, req)
}

// TestHostAccess sends every host route through the real authentication
// middleware as each kind of caller. vera and ann may enroll web hosts;
// ann and ada are admins.
func TestHostAccess(t *testing.T) {
	t.Parallel()
	e := newAccessEnv(t, map[string]string{"ada": auth.RoleAdmin, "ann": auth.RoleAdmin, "vera": auth.RoleDeveloper, "dev": auth.RoleDeveloper})
	web, err := e.svc.CreateProfile(t.Context(), "u", "web", config.EmptyHostProfileSpec)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.CreateProfile(t.Context(), "u", "db", config.EmptyHostProfileSpec); err != nil {
		t.Fatal(err)
	}
	name := "web-enrollers"
	set, err := e.auth.CreatePermissionSet(t.Context(), auth.PermissionSetInput{Name: &name, Permissions: &permissions.Permissions{
		EnrollHosts: []permissions.EnrollHosts{{Profiles: []string{web.ID}, Labels: permissions.Labels{"env": "*"}}}}})
	if err != nil {
		t.Fatal(err)
	}
	for _, u := range []string{"vera", "ann"} {
		if err := e.auth.SetAssigned(t.Context(), auth.SubjectUser, e.users[u].ID, set.ID, true); err != nil {
			t.Fatal(err)
		}
	}

	// What each kind of caller gets from each route, in the routes' order.
	const (
		ok, created, none           = http.StatusOK, http.StatusCreated, http.StatusNoContent
		unauth, forbidden, notFound = http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound
	)
	routes := []struct{ method, path, body string }{
		{http.MethodGet, "/api/hosts", ""},
		{http.MethodGet, "/api/hosts/h1", ""},
		{http.MethodGet, "/api/host-profiles", ""},
		{http.MethodGet, "/api/admin/host-join-tokens", ""},
		{http.MethodPost, "/api/hosts", `{"name":"nas","address":"10.0.0.5","profile":"web"}`},
		{http.MethodPatch, "/api/admin/hosts/h1", `{"profile":"web"}`},
		{http.MethodPatch, "/api/hosts/h1/labels", `{"set":{"env":"dev"}}`},
		{http.MethodPost, "/api/host-join-tokens", `{"profile":"web","labels":{"env":"dev"}}`},
		{http.MethodDelete, "/api/host-join-tokens/", ""}, // the caller's own token
		{http.MethodPost, "/api/hosts/h1/deregister", ""},
	}
	type kind struct {
		hosts, profiles int // how many it lists
		status          [10]int
	}
	anonymous := kind{0, 0, [10]int{unauth, unauth, unauth, unauth, unauth, unauth, unauth, unauth, unauth, unauth}}
	nothing := kind{0, 0, [10]int{ok, notFound, ok, forbidden, forbidden, forbidden, notFound, forbidden, none, notFound}}
	reader := kind{0, 0, [10]int{ok, notFound, ok, forbidden, forbidden, forbidden, forbidden, forbidden, forbidden, forbidden}}
	enroller := kind{1, 1, [10]int{ok, ok, ok, forbidden, forbidden, forbidden, ok, created, none, ok}}
	enrollReader := kind{1, 1, [10]int{ok, ok, ok, forbidden, forbidden, forbidden, forbidden, forbidden, forbidden, forbidden}}
	full := kind{2, 2, [10]int{ok, ok, ok, ok, created, ok, ok, created, none, ok}}
	for _, c := range []struct {
		user, cookie, token string
		kind
	}{
		{"dev", "", "", anonymous},
		{"dev", "dev", "", nothing},
		{"dev", "", "dev read", reader},
		{"dev", "", "dev vm_control", nothing},
		{"dev", "", "dev vm_control limited", reader},
		{"vera", "vera", "", enroller},
		{"vera", "", "vera read", enrollReader},
		{"vera", "", "vera vm_control", enroller},
		{"vera", "", "vera read limited", reader},
		{"vera", "", "vera vm_control limited", reader},
		{"ada", "ada", "", full},
		{"ada", "", "ada admin", full},
		{"ada", "", "ada read", reader},
		{"ada", "", "ada vm_control", nothing},
		{"ada", "", "ada read limited", reader},
		{"ada", "", "ada vm_control limited", reader},
		{"ann", "ann", "", full},
		{"ann", "", "ann read", enrollReader},
		{"ann", "", "ann vm_control", enroller},
		{"ann", "", "ann read limited", reader},
		{"ann", "", "ann vm_control limited", reader},
	} {
		who := cmp.Or(c.token, c.cookie, "anonymous")
		e.exec(`DELETE FROM host_labels`)
		e.exec(`DELETE FROM join_tokens`)
		e.exec(`DELETE FROM hosts`)
		e.exec(`INSERT INTO hosts (id, name, profile_id, mode, state, enrolled_by, enrolled_at, updated_at)
			SELECT id, id, (SELECT id FROM host_profiles WHERE name = p), 'agent', 'active', 'u', ?, ?
			FROM (SELECT 'h1' AS id, 'web' AS p UNION SELECT 'h2', 'db')`, start, start)
		e.exec(`INSERT INTO host_labels (host_id, key, value, source) VALUES ('h1', 'env', 'prod', 'ui')`)
		own, err := e.svc.CreateJoinToken(audit.WithActor(t.Context(), audit.Actor{Kind: audit.KindUser, ID: e.users[c.user].ID}),
			hosts.Caller{UserID: e.users[c.user].ID, Admin: true}, hosts.NewJoinToken{Profile: "web"})
		if err != nil {
			t.Fatal(err)
		}
		for i, r := range routes {
			path := r.path
			if strings.HasSuffix(path, "/") {
				path += own.ID
			}
			resp := e.send(c.cookie, c.token, r.method, path, r.body)
			if resp.StatusCode != c.status[i] {
				t.Errorf("%s: %s %s = %d, want %d: %s", who, r.method, r.path, resp.StatusCode, c.status[i], resp.Body)
				continue
			}
			want := -1
			switch path {
			case "/api/hosts":
				if r.method == http.MethodGet {
					want = c.hosts
				}
			case "/api/host-profiles":
				want = c.profiles
			}
			if want >= 0 && resp.StatusCode == ok {
				var list struct{ Items []any }
				resp.JSON(t, &list)
				if len(list.Items) != want {
					t.Errorf("%s: %s lists %d, want %d", who, path, len(list.Items), want)
				}
			}
		}
	}
}

// TestHostProfileAccess sends every profile route through the real
// authentication middleware: only an admin, with a session or an admin
// token, gets an answer.
func TestHostProfileAccess(t *testing.T) {
	t.Parallel()
	e := newAccessEnv(t, map[string]string{"ada": auth.RoleAdmin, "dev": auth.RoleDeveloper})
	st, svc := e.st, e.svc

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
			want := r.status
			if c.status != 0 {
				want = c.status
			}
			resp := e.send(c.cookie, c.token, r.method, "/api/admin/host-profiles"+r.path, r.body)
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
