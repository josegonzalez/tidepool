package hostsapi

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/josegonzalez/tidepool/internal/api/apitest"
	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/enroll"
	"github.com/josegonzalez/tidepool/internal/hostkeys"
	"github.com/josegonzalez/tidepool/internal/hosts"
	"github.com/josegonzalez/tidepool/internal/logtest"
	"github.com/josegonzalez/tidepool/internal/permissions"
	"github.com/josegonzalez/tidepool/internal/pki"
	"github.com/josegonzalez/tidepool/internal/pki/pkitest"
	"github.com/josegonzalez/tidepool/internal/server"
	"github.com/josegonzalez/tidepool/internal/store"
	"github.com/josegonzalez/tidepool/internal/store/storetest"
)

var start = time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)

// harness serves the routes with the principal a request names in
// X-Test-User: "ada" is an admin, any other name a developer.
// "/limited" after it makes that an API token limited to a server, and
// "/others" one that ada made.
type harness struct {
	t   *testing.T
	st  *store.Store
	svc *hosts.Service
	h   http.Handler
	v   *apitest.Validator
	// logs is what the routes log.
	logs *logtest.Buffer
	keys *hostkeys.Service
	pki  *pki.PKI
	// perms are the developers' permissions by name, set before the
	// requests; "broken" fails the lookup.
	perms map[string]permissions.Permissions
	// usersErr fails reading the users an agent's plan names.
	usersErr error
}

func newHarness(t *testing.T, mods ...func(*hosts.Options)) *harness {
	t.Helper()
	h := &harness{t: t, st: storetest.New(t), v: apitest.New(t), logs: &logtest.Buffer{}, perms: map[string]permissions.Permissions{}}
	if _, err := h.st.DB().Exec(`INSERT INTO users (id, username, role, source, must_change_password, uid, gid, created_at)
		VALUES ('U1', 'ada', 'admin', 'builtin', 0, 10000, 10000, ?)`, start); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.LoadWith("", func(string) (string, bool) { return "", false })
	if err != nil {
		t.Fatal(err)
	}
	logger := slog.New(slog.DiscardHandler)
	fake := clock.NewFake(start)
	cfgFn := func() *config.Config { return cfg }
	rec := audit.New(audit.Options{Store: h.st, Clock: fake, Logger: logger})
	keys, err := pki.Load(t.Context(), pki.Options{Source: pkitest.Keys(t), Store: h.st, Clock: fake})
	if err != nil {
		t.Fatal(err)
	}
	h.pki = keys
	h.keys = hostkeys.New(hostkeys.Options{Store: h.st, Recorder: rec, Clock: fake, Logger: logger})
	o := hosts.Options{Store: h.st, Recorder: rec, Config: cfgFn, Clock: fake, Logger: logger, Keys: h.keys,
		Creator: func(_ context.Context, id string) (hosts.Caller, bool, error) {
			return hosts.Caller{UserID: id, Admin: id == "U1", Perms: h.perms[id], Login: "ada", UID: 10000, GID: 10000}, true, h.usersErr
		},
		Tokens: enroll.New(enroll.Options{Store: h.st, Recorder: rec, PKI: keys, Clock: fake})}
	for _, mod := range mods {
		mod(&o)
	}
	h.svc = hosts.New(o)
	perms := func(_ context.Context, id string) (permissions.Permissions, error) {
		if id == "broken" {
			return permissions.Permissions{}, errors.New("broken")
		}
		return h.perms[id], nil
	}
	signIn := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			name, token, _ := strings.Cut(r.Header.Get("X-Test-User"), "/")
			p := &auth.Principal{User: auth.User{ID: name, Username: name}, Role: auth.RoleDeveloper}
			if name == "ada" {
				p.User.ID, p.Role = "U1", auth.RoleAdmin
			}
			switch token {
			case "limited":
				p.Method, p.TokenBy, p.Servers = auth.MethodToken, p.User.ID, []string{"S1"}
			case "others":
				p.Method, p.TokenBy = auth.MethodToken, "U1"
			}
			next.ServeHTTP(w, r.WithContext(audit.WithActor(auth.WithPrincipal(r.Context(), p), p.Actor())))
		})
	}
	srv := server.New(server.Options{Config: cfgFn, Logger: logger, Clock: fake, Registry: prometheus.NewRegistry(),
		Middleware: []func(http.Handler) http.Handler{signIn},
		Mount: func(r chi.Router) {
			Mount(Options{Service: h.svc, Keys: h.keys, Permissions: perms, Logger: slog.New(slog.NewTextHandler(h.logs, nil)),
				AgentURL: func() string { return "https://tidepool.test:8443" }, CAPEM: keys.TLSCAPEM})(r)
		}})
	h.h = srv.Handler()
	return h
}

func (h *harness) do(user, method, target, body string) apitest.Response {
	h.t.Helper()
	var r io.Reader = http.NoBody
	if body != "" {
		r = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, target, r)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("X-Test-User", user)
	return h.v.Serve(h.t, h.h, req)
}

func (h *harness) expect(user, method, target, body string, status int) apitest.Response {
	h.t.Helper()
	resp := h.do(user, method, target, body)
	if resp.StatusCode != status {
		h.t.Fatalf("%s %s = %d, want %d: %s", method, target, resp.StatusCode, status, resp.Body)
	}
	return resp
}

func code(t *testing.T, resp apitest.Response) string {
	t.Helper()
	var e gen.Error
	resp.JSON(t, &e)
	return e.Error.Code
}

func TestHostProfiles(t *testing.T) {
	t.Parallel()
	h := newHarness(t)

	var p gen.HostProfile
	h.expect("ada", http.MethodPost, "/api/admin/host-profiles",
		`{"name":"web","spec":{"breakglass":true,"jit_max_duration":"120m","sessions":{"idle_disconnect":"1h"}}}`,
		http.StatusCreated).JSON(t, &p)
	if p.Name != "web" || p.Version != 1 || p.Settings.Breakglass == nil || !*p.Settings.Breakglass ||
		*p.Spec.JitMaxDuration != "2h" || strings.Join(p.Overridden, ",") != "breakglass,jit_max_duration,sessions.idle_disconnect" ||
		*p.Settings.Enforcement != "gateway_only" || *p.PublishedByName != "ada" || p.Hosts != 0 {
		t.Errorf("created = %+v", p)
	}
	for body, want := range map[string]string{
		`{"name":"x","spec":{"approvals_required":3}}`: "bad_request",
		`{"name":"x","spec":{"bogus":1}}`:              "bad_request",
		`{"name":"x","spec":{"secret_refs":{}}}`:       "bad_request",
		`{"name":"x","spec":{"relay_selector":null}}`:  "bad_request",
		`{"name":"x","spec":null}`:                     "bad_request",
		`{"name":"x"}`:                                 "bad_request",
		`{"name":"x","spec":[1]}`:                      "bad_request",
		`{"name":" x","spec":{}}`:                      "bad_request",
		`{"name":"WEB","spec":{}}`:                     "name_taken",
	} {
		resp := h.do("ada", http.MethodPost, "/api/admin/host-profiles", body)
		if got := code(t, resp); got != want {
			t.Errorf("%s = %s %s", body, got, resp.Body)
		}
	}

	// Reading by id and by name.
	for _, ref := range []string{p.Id, "web"} {
		var got gen.HostProfile
		h.expect("ada", http.MethodGet, "/api/admin/host-profiles/"+ref, "", http.StatusOK).JSON(t, &got)
		if got.Id != p.Id {
			t.Errorf("get %s = %+v", ref, got)
		}
	}
	h.expect("ada", http.MethodGet, "/api/admin/host-profiles/nope", "", http.StatusNotFound)
	var all gen.HostProfileList
	h.expect("ada", http.MethodGet, "/api/admin/host-profiles", "", http.StatusOK).JSON(t, &all)
	if len(all.Items) != 1 {
		t.Errorf("list = %+v", all)
	}

	// Publishing.
	var pub gen.HostProfilePublished
	h.expect("ada", http.MethodPost, "/api/admin/host-profiles/web/versions",
		`{"spec":{"breakglass":true,"jit_max_duration":"2h","sessions":{"idle_disconnect":"1h"},"approvals_required":2},"base_version":1}`,
		http.StatusCreated).JSON(t, &pub)
	if pub.Profile.Version != 2 || strings.Join(pub.Changed, ",") != "approvals_required" {
		t.Errorf("published = %+v", pub)
	}
	h.expect("ada", http.MethodPost, "/api/admin/host-profiles/web/versions",
		`{"spec":{"breakglass":true,"jit_max_duration":"2h","sessions":{"idle_disconnect":"1h"},"approvals_required":2}}`,
		http.StatusOK).JSON(t, &pub)
	if pub.Profile.Version != 2 || len(pub.Changed) != 0 {
		t.Errorf("unchanged = %+v", pub)
	}
	if resp := h.do("ada", http.MethodPost, "/api/admin/host-profiles/web/versions", `{"spec":{},"base_version":1}`); code(t, resp) != "version_conflict" {
		t.Errorf("stale = %s", resp.Body)
	}
	if resp := h.do("ada", http.MethodPost, "/api/admin/host-profiles/web/versions", `{"spec":"x"}`); code(t, resp) != "bad_request" {
		t.Errorf("bad spec = %s", resp.Body)
	}
	h.expect("ada", http.MethodPost, "/api/admin/host-profiles/nope/versions", `{"spec":{}}`, http.StatusNotFound)
	h.expect("ada", http.MethodPost, "/api/admin/host-profiles/web/versions", `{`, http.StatusBadRequest)

	// Versions.
	var vs gen.HostProfileVersionList
	h.expect("ada", http.MethodGet, "/api/admin/host-profiles/web/versions", "", http.StatusOK).JSON(t, &vs)
	if len(vs.Items) != 2 || vs.Items[0].Version != 2 {
		t.Errorf("versions = %+v", vs)
	}
	h.expect("ada", http.MethodGet, "/api/admin/host-profiles/nope/versions", "", http.StatusNotFound)
	var v gen.HostProfileVersion
	h.expect("ada", http.MethodGet, "/api/admin/host-profiles/web/versions/1", "", http.StatusOK).JSON(t, &v)
	if v.Version != 1 || v.ProfileId != p.Id {
		t.Errorf("version 1 = %+v", v)
	}
	for _, path := range []string{"web/versions/0", "web/versions/x", "web/versions/9", "nope/versions/1"} {
		h.expect("ada", http.MethodGet, "/api/admin/host-profiles/"+path, "", http.StatusNotFound)
	}

	// Renaming.
	h.expect("ada", http.MethodPost, "/api/admin/host-profiles", `{"name":"db","spec":{}}`, http.StatusCreated)
	if resp := h.do("ada", http.MethodPatch, "/api/admin/host-profiles/web", `{"name":"db"}`); code(t, resp) != "name_taken" {
		t.Errorf("rename to taken = %s", resp.Body)
	}
	h.expect("ada", http.MethodPatch, "/api/admin/host-profiles/web", `{"name":"web-prod"}`, http.StatusOK).JSON(t, &p)
	if p.Name != "web-prod" {
		t.Errorf("renamed = %+v", p)
	}
	h.expect("ada", http.MethodPatch, "/api/admin/host-profiles/nope", `{"name":"x"}`, http.StatusNotFound)
	h.expect("ada", http.MethodPatch, "/api/admin/host-profiles/web-prod", `{`, http.StatusBadRequest)

	// Deleting.
	if _, err := h.st.DB().Exec(`INSERT INTO hosts (id, name, profile_id, mode, state, enrolled_by, enrolled_at, updated_at)
		VALUES ('h1', 'one', ?, 'agent', 'active', 'U1', ?, ?)`, p.Id, start, start); err != nil {
		t.Fatal(err)
	}
	if resp := h.do("ada", http.MethodDelete, "/api/admin/host-profiles/web-prod", ""); code(t, resp) != "profile_in_use" {
		t.Errorf("delete in use = %s", resp.Body)
	}
	h.expect("ada", http.MethodDelete, "/api/admin/host-profiles/db", "", http.StatusNoContent)
	h.expect("ada", http.MethodDelete, "/api/admin/host-profiles/db", "", http.StatusNotFound)

	// Developers can't reach the admin routes.
	h.expect("dev", http.MethodGet, "/api/admin/host-profiles", "", http.StatusForbidden)
}

// TestHostProfileErrors checks the store's failures answer 500 and are
// logged.
func TestHostProfileErrors(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.expect("ada", http.MethodPost, "/api/admin/host-profiles", `{"name":"web","spec":{}}`, http.StatusCreated)
	if err := h.st.Close(); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ method, path, body string }{
		{http.MethodGet, "/api/admin/host-profiles", ""},
		{http.MethodGet, "/api/admin/host-profiles/web", ""},
		{http.MethodPost, "/api/admin/host-profiles", `{"name":"db","spec":{}}`},
		{http.MethodPatch, "/api/admin/host-profiles/web", `{"name":"x"}`},
		{http.MethodDelete, "/api/admin/host-profiles/web", ""},
		{http.MethodGet, "/api/admin/host-profiles/web/versions", ""},
		{http.MethodPost, "/api/admin/host-profiles/web/versions", `{"spec":{}}`},
		{http.MethodGet, "/api/admin/host-profiles/web/versions/1", ""},
	} {
		logged := len(h.logs.String())
		if resp := h.do("ada", c.method, c.path, c.body); resp.StatusCode != http.StatusInternalServerError {
			t.Errorf("%s %s = %d", c.method, c.path, resp.StatusCode)
		}
		if got := h.logs.String()[logged:]; !strings.Contains(got, "hosts: a request failed") || !strings.Contains(got, "path="+c.path+" ") ||
			!strings.Contains(got, "closed") || !strings.Contains(got, "request_id=") {
			t.Errorf("%s %s logged %q", c.method, c.path, got)
		}
	}
}
