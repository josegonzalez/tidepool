package vmsapi_test

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/josegonzalez/tidepool/internal/api/apitest"
	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/jobs"
	"github.com/josegonzalez/tidepool/internal/permissions"
	"github.com/josegonzalez/tidepool/internal/providers"
	"github.com/josegonzalez/tidepool/internal/server"
	"github.com/josegonzalez/tidepool/internal/vms"
	"github.com/josegonzalez/tidepool/internal/vms/vmsapi"
	"github.com/josegonzalez/tidepool/internal/vms/vmstest"
)

// harness serves the routes with the principal X-Test-User names: ada
// is an admin, bob a developer whose permissions are perms. X-Test-Scope
// makes it an API token with that scope, and X-Test-Servers a vm_control
// token limited to those servers.
type harness struct {
	*vmstest.Env
	t *testing.T
	h http.Handler
	v *apitest.Validator

	mu       sync.Mutex
	perms    permissions.Permissions
	permsErr error
	// auth, when set, reads the grants on shared servers and serves the
	// sharing endpoints (grants_test.go).
	auth *auth.Service
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	return newHarnessOn(t, vmstest.New(t, nil))
}

func newHarnessOn(t *testing.T, env *vmstest.Env) *harness {
	t.Helper()
	return newHarnessWith(t, env, nil)
}

// newHarnessWith is newHarnessOn with sharing served by authSvc, when
// it isn't nil: X-Test-User cat is then a second developer.
func newHarnessWith(t *testing.T, env *vmstest.Env, authSvc *auth.Service) *harness {
	t.Helper()
	h := &harness{Env: env, t: t, v: apitest.New(t), auth: authSvc,
		perms: permissions.Permissions{Templates: []string{permissions.Any}}}
	signIn := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			p := &auth.Principal{User: auth.User{ID: vmstest.Bob, Username: "bob"}, Role: auth.RoleDeveloper, Method: auth.MethodSession}
			if r.Header.Get("X-Test-User") == "ada" {
				p.User, p.Role = auth.User{ID: vmstest.Ada, Username: "ada"}, auth.RoleAdmin
			}
			if r.Header.Get("X-Test-User") == "cat" {
				p.User = auth.User{ID: cat, Username: "cat"}
			}
			if h.auth != nil {
				p.Grants = h.auth
			}
			if s := r.Header.Get("X-Test-Scope"); s != "" {
				p.Method, p.Scope = auth.MethodToken, s
			}
			if s := r.Header.Get("X-Test-Servers"); s != "" {
				p.Method, p.Scope, p.Servers = auth.MethodToken, auth.ScopeVMControl, strings.Split(s, ",")
			}
			next.ServeHTTP(w, r.WithContext(auth.WithPrincipal(r.Context(), p)))
		})
	}
	perms := func(context.Context, string) (permissions.Permissions, error) {
		h.mu.Lock()
		defer h.mu.Unlock()
		return h.perms, h.permsErr
	}
	cfg := func() *config.Config { return h.Config }
	srv := server.New(server.Options{Config: cfg, Logger: slog.New(slog.DiscardHandler), Clock: h.Clock,
		Registry: prometheus.NewRegistry(), Middleware: []func(http.Handler) http.Handler{signIn},
		Mount: func(r chi.Router) {
			o := vmsapi.Options{Service: h.Service, Permissions: perms}
			if h.auth != nil {
				o.Sharing = h.auth
			}
			vmsapi.Mount(o)(r)
			vmsapi.MountVolumes(vmsapi.Options{Service: h.Service, Permissions: perms})(r)
			vmsapi.MountPools(h.Service)(r)
		},
		MountStreams: vmsapi.MountStreams(vmsapi.StreamOptions{Service: h.Service})})
	h.h = srv.Handler()
	return h
}

func (h *harness) do(user, method, target, body string, headers ...string) apitest.Response {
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
	for i := 0; i+1 < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	return h.v.Serve(h.t, h.h, req)
}

func (h *harness) expect(user, method, target, body string, status int, headers ...string) apitest.Response {
	h.t.Helper()
	resp := h.do(user, method, target, body, headers...)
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

// create makes a server as user and returns it with its job.
func (h *harness) create(user, body string) gen.VMAction {
	h.t.Helper()
	var out gen.VMAction
	h.expect(user, http.MethodPost, "/api/vms", body, http.StatusAccepted).JSON(h.t, &out)
	return out
}

func (h *harness) get(user, id string) gen.VM {
	h.t.Helper()
	var out gen.VM
	h.expect(user, http.MethodGet, "/api/vms/"+id, "", http.StatusOK).JSON(h.t, &out)
	return out
}

func TestLifecycle(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	created := h.create("bob", `{"name":"brave-otter","template":"go-dev","region":"remote"}`)
	if created.Vm.Name != "brave-otter" || created.Vm.State != "pending" || created.Vm.Owner != "bob" || created.Vm.Region != "remote" ||
		created.JobId == "" || created.Vm.InstanceId != nil {
		t.Fatalf("created %+v", created)
	}
	id := created.Vm.Id
	h.RunAll()
	got := h.get("bob", id)
	if got.State != "bootstrapping" || got.InstanceId == nil || len(got.Addresses.Private) != 1 {
		t.Fatalf("after create: %+v", got)
	}
	if err := h.Bootstrap(id); err != nil {
		t.Fatal(err)
	}
	if got := h.get("bob", id); got.State != "running" || got.RunningSince == nil {
		t.Fatalf("after the agent: %+v", got)
	}

	var act gen.VMAction
	h.expect("bob", http.MethodPost, "/api/vms/"+id+"/stop", "", http.StatusAccepted).JSON(t, &act)
	if act.Vm.State != "stopping" {
		t.Errorf("stop = %+v", act)
	}
	if code(t, h.expect("bob", http.MethodPost, "/api/vms/"+id+"/stop", "", http.StatusConflict)) != "conflict" {
		t.Error("stopping twice")
	}
	h.RunAll()
	h.expect("bob", http.MethodPost, "/api/vms/"+id+"/start", "", http.StatusAccepted).JSON(t, &act)
	if act.Vm.State != "bootstrapping" {
		t.Errorf("start = %+v", act)
	}
	h.RunAll()
	h.expect("bob", http.MethodDelete, "/api/vms/"+id, "", http.StatusAccepted).JSON(t, &act)
	if act.Vm.State != "terminating" {
		t.Errorf("terminate = %+v", act)
	}
	h.RunAll()
	if got := h.get("bob", id); got.State != "terminated" || got.TerminatedAt == nil {
		t.Fatalf("after terminate: %+v", got)
	}

	var evs gen.VMEventList
	h.expect("bob", http.MethodGet, "/api/vms/"+id+"/events", "", http.StatusOK).JSON(t, &evs)
	var states []string
	for _, e := range evs.Items {
		if e.Kind == "state" {
			states = append(states, e.Detail)
		}
	}
	if strings.Join(states, ",") != "pending,provisioning,bootstrapping,running,stopping,stopped,bootstrapping,terminating,terminated" {
		t.Errorf("states = %v", states)
	}
}

func TestCreateWithoutABody(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	// Bob may use only go-dev, so it is the one taken.
	created := h.create("bob", "")
	if created.Vm.Template != "go-dev" || created.Vm.Region != "local" || !vms.ValidName(created.Vm.Name) {
		t.Fatalf("created %+v", created)
	}
}

func TestCreateRefusals(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.create("bob", `{"name":"taken"}`)
	for _, tc := range []struct {
		body   string
		status int
		code   string
		field  string
	}{
		{`{"name":"taken"}`, http.StatusConflict, "name_taken", ""},
		{`{"name":"Bad"}`, http.StatusBadRequest, "bad_request", "name"},
		{`{"region":"mars"}`, http.StatusBadRequest, "bad_request", "region"},
		{`{"template":"nope"}`, http.StatusBadRequest, "bad_request", "template"},
		{`{"repo":"file:///srv/x.git"}`, http.StatusBadRequest, "bad_request", "repo"},
		{`{"repo":"https://bob:pw@example.com/x.git"}`, http.StatusBadRequest, "bad_request", "repo"},
		{`{"branch":"main"}`, http.StatusBadRequest, "bad_request", "branch"},
		{`{"preset":"work"}`, http.StatusBadRequest, "bad_request", "preset"},
		{`{"data_size":"1G"}`, http.StatusBadRequest, "bad_request", "data_size"},
		{`{"data_size":"lots"}`, http.StatusBadRequest, "bad_request", "data_size"},
		{`{"bogus":1}`, http.StatusBadRequest, "bad_request", ""},
	} {
		resp := h.do("bob", http.MethodPost, "/api/vms", tc.body)
		var e gen.Error
		resp.JSON(t, &e)
		if resp.StatusCode != tc.status || e.Error.Code != tc.code || (tc.field != "" && (*e.Error.Details)["field"] != tc.field) {
			t.Errorf("%s = %d %s", tc.body, resp.StatusCode, resp.Body)
		}
	}
	h.CreateTemplate("py", `{"provider":"fake","image":"py"}`)
	resp := h.expect("bob", http.MethodPost, "/api/vms", `{}`, http.StatusBadRequest)
	var e gen.Error
	resp.JSON(t, &e)
	if (*e.Error.Details)["field"] != "template" {
		t.Errorf("several templates: %s", resp.Body)
	}
	h.mu.Lock()
	h.permsErr = errors.New("broken")
	h.mu.Unlock()
	if code(t, h.expect("bob", http.MethodPost, "/api/vms", `{}`, http.StatusInternalServerError)) != "internal_error" {
		t.Error("permissions failure")
	}
	// An admin uses any template without permission sets.
	h.create("ada", `{"template":"py"}`)
	// A token limited to servers can't create one.
	if code(t, h.expect("bob", http.MethodPost, "/api/vms", `{}`, http.StatusForbidden, "X-Test-Servers", "x")) != "forbidden" {
		t.Error("limited token created a server")
	}
}

func TestAccess(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	bobs := h.create("bob", `{"name":"mine"}`).Vm.Id
	adas := h.create("ada", `{"name":"admins"}`).Vm.Id
	// Bob sees only his own; another's answers 404.
	for _, req := range []struct{ method, path string }{
		{http.MethodGet, "/api/vms/" + adas}, {http.MethodGet, "/api/vms/" + adas + "/events"},
		{http.MethodPost, "/api/vms/" + adas + "/stop"}, {http.MethodPost, "/api/vms/" + adas + "/start"},
		{http.MethodDelete, "/api/vms/" + adas}, {http.MethodGet, "/api/vms/nope"},
	} {
		if code(t, h.expect("bob", req.method, req.path, "", http.StatusNotFound)) != "not_found" {
			t.Errorf("%s %s", req.method, req.path)
		}
	}
	ids := func(user, query string, headers ...string) []string {
		var page gen.VMPage
		h.expect(user, http.MethodGet, "/api/vms"+query, "", http.StatusOK, headers...).JSON(t, &page)
		var out []string
		for _, v := range page.Items {
			out = append(out, v.Id)
		}
		return out
	}
	if got := ids("bob", ""); len(got) != 1 || got[0] != bobs {
		t.Errorf("bob lists %v", got)
	}
	if got := ids("bob", "?owner=ada"); len(got) != 0 {
		t.Errorf("bob lists ada's: %v", got)
	}
	if got := ids("ada", ""); len(got) != 2 {
		t.Errorf("ada lists %v", got)
	}
	if got := ids("ada", "?owner=bob"); len(got) != 1 || got[0] != bobs {
		t.Errorf("ada lists bob's: %v", got)
	}
	if got := ids("ada", "?owner="+vmstest.Bob+"&state=pending&template="+h.Template.ID); len(got) != 1 {
		t.Errorf("filtered: %v", got)
	}
	if got := ids("bob", "?name=nope"); len(got) != 0 {
		t.Errorf("by name: %v", got)
	}
	// Admins see and act on every server, signed in or with an
	// admin-scope token.
	h.get("ada", bobs)
	if got := ids("ada", "", "X-Test-Scope", auth.ScopeAdmin); len(got) != 2 {
		t.Errorf("ada's admin token lists %v", got)
	}
	h.expect("ada", http.MethodGet, "/api/vms/"+bobs, "", http.StatusOK, "X-Test-Scope", auth.ScopeAdmin)
	// An admin's read or vm_control token reaches only the admin's own.
	for _, scope := range []string{auth.ScopeRead, auth.ScopeVMControl} {
		if got := ids("ada", "?owner=bob", "X-Test-Scope", scope); len(got) != 0 {
			t.Errorf("ada's %s token lists bob's: %v", scope, got)
		}
		if got := ids("ada", "", "X-Test-Scope", scope); len(got) != 1 || got[0] != adas {
			t.Errorf("ada's %s token lists %v", scope, got)
		}
		h.expect("ada", http.MethodGet, "/api/vms/"+bobs, "", http.StatusNotFound, "X-Test-Scope", scope)
		h.expect("ada", http.MethodGet, "/api/vms/"+adas, "", http.StatusOK, "X-Test-Scope", scope)
	}
	h.expect("ada", http.MethodPost, "/api/vms/"+bobs+"/stop", "", http.StatusNotFound, "X-Test-Scope", auth.ScopeVMControl)
	// A limited token sees only its servers, and only its user's.
	if got := ids("ada", "", "X-Test-Servers", adas); len(got) != 1 || got[0] != adas {
		t.Errorf("limited lists %v", got)
	}
	if got := ids("ada", "", "X-Test-Servers", bobs); len(got) != 0 {
		t.Errorf("limited lists bob's: %v", got)
	}
	h.expect("ada", http.MethodGet, "/api/vms/"+bobs, "", http.StatusNotFound, "X-Test-Servers", adas)
	h.expect("ada", http.MethodDelete, "/api/vms/"+bobs, "", http.StatusNotFound, "X-Test-Servers", bobs)
	h.expect("bob", http.MethodDelete, "/api/vms/"+bobs, "", http.StatusAccepted, "X-Test-Servers", bobs)
}

func TestListPages(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	var made []string
	for range 3 {
		made = append(made, h.create("bob", "").Vm.Id)
	}
	var page gen.VMPage
	h.expect("bob", http.MethodGet, "/api/vms?limit=2", "", http.StatusOK).JSON(t, &page)
	if len(page.Items) != 2 || page.Items[0].Id != made[2] || page.NextCursor == nil {
		t.Fatalf("first page %+v", page)
	}
	var next gen.VMPage
	h.expect("bob", http.MethodGet, "/api/vms?limit=2&cursor="+*page.NextCursor, "", http.StatusOK).JSON(t, &next)
	if len(next.Items) != 1 || next.Items[0].Id != made[0] || next.NextCursor != nil {
		t.Fatalf("second page %+v", next)
	}
	for _, q := range []string{"?limit=0", "?limit=x", "?cursor=!!", "?cursor=eA", "?state=sleepy"} {
		h.expect("bob", http.MethodGet, "/api/vms"+q, "", http.StatusBadRequest)
	}
}

// broken is a provider for TestFailedServer.
type broken struct{}

func (broken) Call(context.Context, providers.Request) (providers.Response, error) {
	return providers.Response{}, &providers.Error{Provider: "fake", Mode: providers.ModeCreate, Kind: providers.KindUnsupported, Err: providers.ErrUnsupported}
}

func TestFailedServer(t *testing.T) {
	t.Parallel()
	h := newHarnessOn(t, vmstest.New(t, broken{}))
	created := h.create("bob", "")
	if err := h.Run(jobs.Job{ID: created.JobId}); err == nil {
		t.Fatal("the create succeeded")
	}
	got := h.get("bob", created.Vm.Id)
	if got.State != "failed" || got.Error == nil {
		t.Fatalf("%+v", got)
	}
}

func TestInternalErrors(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	id := h.create("bob", "").Vm.Id
	if _, err := h.Store.DB().Exec(`DROP TABLE vm_events`); err != nil {
		t.Fatal(err)
	}
	h.expect("bob", http.MethodGet, "/api/vms/"+id+"/events", "", http.StatusInternalServerError)
	h.expect("bob", http.MethodDelete, "/api/vms/"+id, "", http.StatusInternalServerError)
	if _, err := h.Store.DB().Exec(`DROP TABLE vms`); err != nil {
		t.Fatal(err)
	}
	h.expect("bob", http.MethodGet, "/api/vms", "", http.StatusInternalServerError)
	h.expect("bob", http.MethodGet, "/api/vms/"+id, "", http.StatusInternalServerError)
}

// TestCreateWhileDegraded: a create is refused while the template's
// provider is degraded, unless it asks to be queued, and the queued
// server shows it waits.
func TestCreateWhileDegraded(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	for range providers.DefaultDegradeAfter {
		h.Fake.FailNext(providers.ModeRegions, errors.New("down"))
		_, _ = h.Providers.Call(h.Ctx, "fake", "", providers.Request{Mode: providers.ModeRegions})
	}
	if c := code(t, h.expect("bob", http.MethodPost, "/api/vms", `{"name":"later"}`, http.StatusConflict)); c != "provider_degraded" {
		t.Errorf("code = %q", c)
	}
	out := h.create("bob", `{"name":"later","queue":true}`)
	_ = h.Drain()
	if v := h.get("bob", out.Vm.Id); !v.WaitingForProvider || v.AgentMissing {
		t.Errorf("queued server = %+v", v)
	}
}
