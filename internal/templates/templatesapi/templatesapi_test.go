package templatesapi

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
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
	"github.com/josegonzalez/tidepool/internal/logtest"
	"github.com/josegonzalez/tidepool/internal/permissions"
	"github.com/josegonzalez/tidepool/internal/server"
	"github.com/josegonzalez/tidepool/internal/store"
	"github.com/josegonzalez/tidepool/internal/store/storetest"
	"github.com/josegonzalez/tidepool/internal/templates"
)

var start = time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)

// harness serves the routes with the principal a request names in
// X-Test-User: "ada" is an admin, any other name a developer whose
// permissions are perms[name].
type harness struct {
	t   *testing.T
	st  *store.Store
	svc *templates.Service
	h   http.Handler
	v   *apitest.Validator
	// logs is what the routes log.
	logs *logtest.Buffer

	mu       sync.Mutex
	cfg      *config.Config
	perms    map[string]permissions.Permissions
	permsErr error
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	h := &harness{t: t, st: storetest.New(t), cfg: testConfig(), v: apitest.New(t), logs: &logtest.Buffer{}, perms: map[string]permissions.Permissions{}}
	if _, err := h.st.DB().Exec(`INSERT INTO users (id, username, role, source, must_change_password, uid, gid, created_at)
		VALUES ('U1', 'ada', 'admin', 'builtin', 0, 10000, 10000, ?)`, start); err != nil {
		t.Fatal(err)
	}
	logger := slog.New(slog.DiscardHandler)
	fake := clock.NewFake(start)
	cfgFn := func() *config.Config { h.mu.Lock(); defer h.mu.Unlock(); return h.cfg }
	rec := audit.New(audit.Options{Store: h.st, Clock: fake, Logger: logger})
	h.svc = templates.New(templates.Options{Store: h.st, Recorder: rec, Config: cfgFn, Clock: fake, Logger: logger})
	signIn := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			name := r.Header.Get("X-Test-User")
			p := &auth.Principal{User: auth.User{ID: name, Username: name}, Role: auth.RoleDeveloper}
			if name == "ada" {
				p.User.ID, p.Role = "U1", auth.RoleAdmin
			}
			next.ServeHTTP(w, r.WithContext(auth.WithPrincipal(r.Context(), p)))
		})
	}
	perms := func(_ context.Context, userID string) (permissions.Permissions, error) {
		h.mu.Lock()
		defer h.mu.Unlock()
		return h.perms[userID], h.permsErr
	}
	srv := server.New(server.Options{Config: cfgFn, Logger: logger, Clock: fake, Registry: prometheus.NewRegistry(),
		Middleware: []func(http.Handler) http.Handler{signIn},
		Mount: func(r chi.Router) {
			Mount(Options{Service: h.svc, Permissions: perms, Logger: slog.New(slog.NewTextHandler(h.logs, nil))})(r)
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

func TestAdminTemplates(t *testing.T) {
	t.Parallel()
	h := newHarness(t)

	var created gen.Template
	h.expect("ada", http.MethodPost, "/api/admin/templates",
		`{"name":"go-dev","spec":{"provider":"docker","idle_timeout":"2h","regions":["nyc3"],"agent_load":{"cpu_percent":40},"provider_options":{"runtime":"runsc"}}}`,
		http.StatusCreated).JSON(t, &created)
	if created.Name != "go-dev" || created.Version != 1 || created.Source != gen.TemplateSourceDatabase || created.ReadOnly || !created.Usable ||
		strings.Join(created.Overridden, ",") != "agent_load.cpu_percent,idle_timeout,provider,provider_options,regions" || created.Settings.Provider != "docker" ||
		created.Settings.ProviderOptions["runtime"] != "runsc" ||
		created.PublishedBy != "U1" || *created.PublishedByName != "ada" {
		t.Errorf("created = %+v", created)
	}

	for body, want := range map[string]string{
		`{"name":"x","spec":{"provider":"docker","idle_timeout":"soon","bogus":1}}`: "bad_request",
		`{"name":" bad","spec":{"provider":"docker"}}`:                              "bad_request",
		`{"name":"x","spec":{"provider":"docker","provider_options":{"a-b":"c"}}}`:  "bad_request",
		`{"name":"x","spec":[1]}`:                                                   "bad_request",
		`{"name":"x"}`:                                                              "bad_request",
		`{"name":"GO-DEV","spec":{"provider":"docker"}}`:                            "name_taken",
	} {
		resp := h.do("ada", http.MethodPost, "/api/admin/templates", body)
		if code(t, resp) != want {
			t.Errorf("%s = %d %s", body, resp.StatusCode, resp.Body)
		}
	}
	resp := h.expect("ada", http.MethodPost, "/api/admin/templates", `{"name":"x","spec":{"provider":"docker","idle_timeout":"soon","bogus":1}}`, http.StatusBadRequest)
	var e gen.Error
	resp.JSON(t, &e)
	if (*e.Error.Details)["field"] != "bogus" || len((*e.Error.Details)["problems"].([]any)) != 2 {
		t.Errorf("problems = %+v", e.Error)
	}
	// A pause.max past pause.max_total is refused on its field.
	resp = h.expect("ada", http.MethodPost, "/api/admin/templates", `{"name":"x","spec":{"provider":"docker","pause":{"max":"2d","max_total":"30h"}}}`,
		http.StatusBadRequest)
	resp.JSON(t, &e)
	if (*e.Error.Details)["field"] != "pause.max" ||
		fmt.Sprint((*e.Error.Details)["problems"]) != "[pause.max: must be at most pause.max_total (30h); got 2d]" {
		t.Errorf("pause.max problems = %+v", e.Error)
	}
	h.expect("ada", http.MethodPost, "/api/admin/templates", `{"name":"x","bogus":1}`, http.StatusBadRequest)

	id := created.Id
	var list gen.TemplateList
	h.expect("ada", http.MethodGet, "/api/admin/templates", "", http.StatusOK).JSON(t, &list)
	if len(list.Items) != 1 {
		t.Errorf("list = %+v", list)
	}
	h.expect("ada", http.MethodGet, "/api/admin/templates/"+id, "", http.StatusOK)
	h.expect("ada", http.MethodGet, "/api/admin/templates/nope", "", http.StatusNotFound)

	// Publishing.
	var pub gen.TemplatePublished
	h.expect("ada", http.MethodPost, "/api/admin/templates/"+id+"/versions",
		`{"spec":{"provider":"docker","idle_timeout":"3h","image":"tidepool-go"},"apply_policy_to_running":true}`,
		http.StatusCreated).JSON(t, &pub)
	if pub.Template.Version != 2 || strings.Join(pub.Changed, ",") != "agent_load.cpu_percent,idle_timeout,image,provider_options,regions" ||
		strings.Join(pub.PolicyChanged, ",") != "agent_load.cpu_percent,idle_timeout" {
		t.Errorf("published = %+v", pub)
	}
	// The same spec, with the idle timeout written another way, publishes
	// nothing.
	h.expect("ada", http.MethodPost, "/api/admin/templates/"+id+"/versions", `{"spec":{"provider":"docker","idle_timeout":"180m","image":"tidepool-go"}}`,
		http.StatusOK).JSON(t, &pub)
	if pub.Template.Version != 2 || len(pub.Changed) != 0 {
		t.Errorf("unchanged = %+v", pub)
	}
	// A spec made from version 1 can't replace version 2.
	if got := code(t, h.expect("ada", http.MethodPost, "/api/admin/templates/"+id+"/versions",
		`{"spec":{"provider":"docker"},"base_version":1}`, http.StatusConflict)); got != "version_conflict" {
		t.Errorf("stale publish = %s", got)
	}
	h.expect("ada", http.MethodPost, "/api/admin/templates/"+id+"/versions", `{"spec":{"provider":7}}`, http.StatusBadRequest)
	h.expect("ada", http.MethodPost, "/api/admin/templates/"+id+"/versions", `{"spec":"x"}`, http.StatusBadRequest)
	h.expect("ada", http.MethodPost, "/api/admin/templates/"+id+"/versions", `{`, http.StatusBadRequest)
	h.expect("ada", http.MethodPost, "/api/admin/templates/nope/versions", `{"spec":{"provider":"docker"}}`, http.StatusNotFound)

	var versions gen.TemplateVersionList
	h.expect("ada", http.MethodGet, "/api/admin/templates/"+id+"/versions", "", http.StatusOK).JSON(t, &versions)
	if len(versions.Items) != 2 || versions.Items[0].Version != 2 || !versions.Items[0].ApplyPolicyToRunning {
		t.Errorf("versions = %+v", versions)
	}
	h.expect("ada", http.MethodGet, "/api/admin/templates/nope/versions", "", http.StatusNotFound)
	var v1 gen.TemplateVersion
	h.expect("ada", http.MethodGet, "/api/admin/templates/"+id+"/versions/1", "", http.StatusOK).JSON(t, &v1)
	if v1.Version != 1 || v1.Settings.IdleTimeout != "2h" {
		t.Errorf("v1 = %+v", v1)
	}
	for _, n := range []string{"3", "0", "x"} {
		h.expect("ada", http.MethodGet, "/api/admin/templates/"+id+"/versions/"+n, "", http.StatusNotFound)
	}

	// Renaming.
	var renamed gen.Template
	h.expect("ada", http.MethodPatch, "/api/admin/templates/"+id, `{"name":"golang"}`, http.StatusOK).JSON(t, &renamed)
	if renamed.Name != "golang" || renamed.Id != id {
		t.Errorf("renamed = %+v", renamed)
	}
	h.expect("ada", http.MethodPatch, "/api/admin/templates/"+id, `{"name":"no spaces"}`, http.StatusBadRequest)
	h.expect("ada", http.MethodPatch, "/api/admin/templates/"+id, `{"nom":"x"}`, http.StatusBadRequest)
	h.expect("ada", http.MethodPatch, "/api/admin/templates/nope", `{"name":"x"}`, http.StatusNotFound)

	// A declared template is read-only and hides the database one of the
	// same name.
	h.mu.Lock()
	next := testConfig()
	next.Templates = config.Templates{{Name: "golang", Spec: `{"provider":"podman"}`}}
	h.cfg = next
	h.mu.Unlock()
	if _, err := h.svc.SyncConfig(t.Context()); err != nil {
		t.Fatal(err)
	}
	h.expect("ada", http.MethodGet, "/api/admin/templates", "", http.StatusOK).JSON(t, &list)
	if len(list.Items) != 2 || list.Items[0].Id != "config:golang" || !list.Items[0].ReadOnly || list.Items[0].PublishedBy != "config" ||
		list.Items[1].HiddenByConfig == nil || list.Items[1].Usable {
		t.Errorf("with config = %+v", list.Items)
	}
	for _, req := range []struct{ method, target, body string }{
		{http.MethodPatch, "/api/admin/templates/config:golang", `{"name":"x"}`},
		{http.MethodPost, "/api/admin/templates/config:golang/versions", `{"spec":{"provider":"docker"}}`},
		{http.MethodPost, "/api/admin/templates/" + id + "/versions", `{"spec":{"provider":"other"}}`},
		{http.MethodDelete, "/api/admin/templates/config:golang", ""},
	} {
		if got := code(t, h.expect("ada", req.method, req.target, req.body, http.StatusConflict)); got != "config_managed" {
			t.Errorf("%s %s = %s", req.method, req.target, got)
		}
	}
	h.expect("ada", http.MethodPatch, "/api/admin/templates/"+id, `{"name":"golang-old"}`, http.StatusOK)

	h.expect("ada", http.MethodDelete, "/api/admin/templates/"+id, "", http.StatusNoContent)
	h.expect("ada", http.MethodDelete, "/api/admin/templates/"+id, "", http.StatusNotFound)

	// Developers can't reach the admin routes.
	h.expect("vera", http.MethodGet, "/api/admin/templates", "", http.StatusForbidden)
}

func TestUsableTemplates(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	var goT, rustT gen.Template
	h.expect("ada", http.MethodPost, "/api/admin/templates",
		`{"name":"go","spec":{"provider":"docker","description":"Go","setup_script":"export TOKEN=hunter2"}}`, http.StatusCreated).JSON(t, &goT)
	h.expect("ada", http.MethodPost, "/api/admin/templates", `{"name":"rust","spec":{"provider":"docker","warnings":["30m"]}}`, http.StatusCreated).JSON(t, &rustT)

	var list gen.TemplateSummaryList
	h.expect("vera", http.MethodGet, "/api/templates", "", http.StatusOK).JSON(t, &list)
	if len(list.Items) != 0 {
		t.Errorf("no permission sets = %+v", list)
	}
	h.expect("vera", http.MethodGet, "/api/templates/"+goT.Id, "", http.StatusNotFound)

	h.mu.Lock()
	h.perms["vera"] = permissions.Permissions{Templates: []string{goT.Id, rustT.Id}}
	h.mu.Unlock()
	h.expect("vera", http.MethodGet, "/api/templates", "", http.StatusOK).JSON(t, &list)
	if len(list.Items) != 2 {
		t.Errorf("allowed = %+v", list)
	}
	// A developer sees a summary: no setup script, publisher or problems.
	res := h.expect("vera", http.MethodGet, "/api/templates/"+goT.Id, "", http.StatusOK)
	var one gen.TemplateSummary
	res.JSON(t, &one)
	if body := string(res.Body); strings.Contains(body, "hunter2") || strings.Contains(body, "published_by") || strings.Contains(body, "problems") ||
		one.Name != "go" || one.Description != "Go" || one.Version != 1 || one.IdleTimeout != "1h" {
		t.Errorf("summary = %s", body)
	}
	// Only by id; a name isn't an id.
	h.expect("vera", http.MethodGet, "/api/templates/go", "", http.StatusNotFound)
	h.expect("vera", http.MethodGet, "/api/templates/nope", "", http.StatusNotFound)

	// A defaults change that breaks a template makes it unusable.
	h.mu.Lock()
	next := testConfig()
	next.Defaults.IdleTimeout = config.Duration(20 * time.Minute)
	next.Defaults.Warnings = nil
	h.cfg = next
	h.mu.Unlock()
	h.expect("vera", http.MethodGet, "/api/templates", "", http.StatusOK).JSON(t, &list)
	if len(list.Items) != 1 || list.Items[0].Name != "go" {
		t.Errorf("after a defaults change = %+v", list)
	}
	h.expect("vera", http.MethodGet, "/api/templates/"+rustT.Id, "", http.StatusNotFound)
	// An admin gets summaries here too.
	var admin gen.TemplateSummaryList
	res = h.expect("ada", http.MethodGet, "/api/templates", "", http.StatusOK)
	res.JSON(t, &admin)
	if len(admin.Items) != 1 || strings.Contains(string(res.Body), "hunter2") {
		t.Errorf("admin's usable = %s", res.Body)
	}
	var broken gen.Template
	h.expect("ada", http.MethodGet, "/api/admin/templates/"+rustT.Id, "", http.StatusOK).JSON(t, &broken)
	if broken.Usable || len(broken.Problems) == 0 || !strings.HasPrefix(broken.Problems[0], "warnings[0]") {
		t.Errorf("broken = %+v", broken)
	}

	h.mu.Lock()
	h.permsErr = errors.New("boom")
	h.mu.Unlock()
	h.expect("vera", http.MethodGet, "/api/templates", "", http.StatusInternalServerError)
	h.expect("vera", http.MethodGet, "/api/templates/"+goT.Id, "", http.StatusInternalServerError)
}

func TestStoreErrors(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	var tpl gen.Template
	h.expect("ada", http.MethodPost, "/api/admin/templates", `{"name":"go","spec":{"provider":"docker"}}`, http.StatusCreated).JSON(t, &tpl)
	if err := h.st.Close(); err != nil {
		t.Fatal(err)
	}
	for _, req := range []struct{ method, target, body string }{
		{http.MethodGet, "/api/templates", ""},
		{http.MethodGet, "/api/templates/" + tpl.Id, ""},
		{http.MethodGet, "/api/admin/templates", ""},
		{http.MethodGet, "/api/admin/templates/" + tpl.Id, ""},
		{http.MethodPost, "/api/admin/templates", `{"name":"x","spec":{"provider":"docker"}}`},
		{http.MethodPatch, "/api/admin/templates/" + tpl.Id, `{"name":"x"}`},
		{http.MethodDelete, "/api/admin/templates/" + tpl.Id, ""},
		{http.MethodGet, "/api/admin/templates/" + tpl.Id + "/versions", ""},
		{http.MethodPost, "/api/admin/templates/" + tpl.Id + "/versions", `{"spec":{"provider":"x"}}`},
		{http.MethodGet, "/api/admin/templates/" + tpl.Id + "/versions/1", ""},
	} {
		logged := len(h.logs.String())
		if got := code(t, h.expect("ada", req.method, req.target, req.body, http.StatusInternalServerError)); got != "internal_error" {
			t.Errorf("%s %s = %s", req.method, req.target, got)
		}
		if got := h.logs.String()[logged:]; !strings.Contains(got, "templates: a request failed") || !strings.Contains(got, "closed") ||
			!strings.Contains(got, "request_id=") {
			t.Errorf("%s %s logged %q", req.method, req.target, got)
		}
	}
}

func TestErrorCodes(t *testing.T) {
	t.Parallel()
	w := httptest.NewRecorder()
	(&api{}).writeErr(w, httptest.NewRequest(http.MethodGet, "/", http.NoBody), &templates.InvalidError{})
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), `"problems":[]`) || !strings.Contains(w.Body.String(), "The template is not valid.") {
		t.Errorf("invalid without problems = %d %s", w.Code, w.Body)
	}
}
