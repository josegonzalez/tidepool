package quotasapi

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/josegonzalez/tidepool/internal/api/apitest"
	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/permissions"
	"github.com/josegonzalez/tidepool/internal/server"
	"github.com/josegonzalez/tidepool/internal/vms"
	"github.com/josegonzalez/tidepool/internal/vms/vmstest"
)

type harness struct {
	*vmstest.Env
	t *testing.T
	h http.Handler
	v *apitest.Validator
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	e := vmstest.New(t, nil)
	h := &harness{Env: e, t: t, v: apitest.New(t)}
	signIn := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			p := &auth.Principal{User: auth.User{ID: vmstest.Bob, Username: "bob"}, Role: auth.RoleDeveloper}
			switch r.Header.Get("X-Test-User") {
			case "ada":
				p = &auth.Principal{User: auth.User{ID: vmstest.Ada, Username: "ada"}, Role: auth.RoleAdmin}
			}
			next.ServeHTTP(w, r.WithContext(auth.WithPrincipal(r.Context(), p)))
		})
	}
	srv := server.New(server.Options{Config: func() *config.Config { return e.Config }, Logger: slog.New(slog.DiscardHandler),
		Clock: e.Clock, Registry: prometheus.NewRegistry(), Middleware: []func(http.Handler) http.Handler{signIn},
		Mount: Mount(Options{Service: e.Quotas})})
	h.h = srv.Handler()
	return h
}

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

func (h *harness) running(name string) {
	h.t.Helper()
	v, job, err := h.Service.Create(h.Ctx, vms.Creator{UserID: vmstest.Bob, Username: "bob",
		Perms: permissions.Permissions{Templates: []string{permissions.Any}}}, vms.CreateRequest{Name: name})
	if err != nil {
		h.t.Fatal(err)
	}
	h.RunOK(job)
	if err := h.Bootstrap(v.ID); err != nil {
		h.t.Fatal(err)
	}
}

func TestMine(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.Fake.SetHourlyCents(30)
	h.running("a")
	h.Clock.Advance(2 * time.Hour)
	var st gen.QuotaStatus
	h.send("bob", http.MethodGet, "/api/me/quotas", "", http.StatusOK).JSON(t, &st)
	if st.Username != "bob" || st.Period != "2026-12" || st.WarnAt != 80 || !st.CostKnown || st.CostCents != 60 ||
		len(st.Quotas) != 6 {
		t.Fatalf("status = %+v", st)
	}
	for _, q := range st.Quotas {
		switch q.Quota {
		case "concurrent_vms":
			if q.Used == nil || *q.Used != 1 || q.Limit != "unlimited" || !q.Unlimited || !q.Enforced {
				t.Errorf("concurrent servers = %+v", q)
			}
		case "cost":
			if q.Used == nil || *q.Used != 0.6 {
				t.Errorf("cost = %+v", q)
			}
		case "job_hours":
			if !q.Enforced {
				t.Error("job hours aren't enforced")
			}
		}
	}
}

func TestAdminSetsAndClears(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.send("bob", http.MethodGet, "/api/admin/quotas", "", http.StatusForbidden)
	var o gen.QuotaOverride
	h.send("ada", http.MethodPut, "/api/admin/quotas/user/bob/concurrent_vms", `{"limit": "5", "action": "block"}`, http.StatusOK).JSON(t, &o)
	if o.Subject != "bob" || o.SubjectId != vmstest.Bob || o.Limit != "5" || o.Action == nil || *o.Action != "block" {
		t.Errorf("set = %+v", o)
	}
	var u gen.QuotaOverride
	h.send("ada", http.MethodPut, "/api/admin/quotas/user/"+vmstest.Bob+"/vm_hours", `{"limit": "unlimited"}`, http.StatusOK).JSON(t, &u)
	if !u.Unlimited || u.Action != nil {
		t.Errorf("unlimited set = %+v", u)
	}
	h.send("ada", http.MethodPut, "/api/admin/quotas/team/bob/cost", `{"limit": "5", "action": "warn"}`, http.StatusBadRequest)
	h.send("ada", http.MethodPut, "/api/admin/quotas/group/none/cost", `{"limit": "5", "action": "warn"}`, http.StatusNotFound)
	h.send("ada", http.MethodPut, "/api/admin/quotas/user/bob/cost", `{"limit": "5"}`, http.StatusBadRequest)
	h.send("ada", http.MethodPut, "/api/admin/quotas/user/bob/cost", `{"limit": 5}`, http.StatusBadRequest)

	var ov gen.QuotaOverview
	h.send("ada", http.MethodGet, "/api/admin/quotas", "", http.StatusOK).JSON(t, &ov)
	if len(ov.Defaults) != 6 || ov.Defaults[0].Used != nil || len(ov.Overrides) != 2 || len(ov.Users) != 2 || ov.Period != "2026-12" {
		t.Errorf("overview = %+v", ov)
	}
	for _, st := range ov.Users {
		if st.Username == "bob" && st.Quotas[0].Source != "user" {
			t.Errorf("bob's concurrent servers = %+v", st.Quotas[0])
		}
	}

	h.send("ada", http.MethodDelete, "/api/admin/quotas/user/bob/concurrent_vms", "", http.StatusNoContent)
	h.send("ada", http.MethodDelete, "/api/admin/quotas/user/bob/concurrent_vms", "", http.StatusNotFound)
	h.send("ada", http.MethodDelete, "/api/admin/quotas/team/bob/concurrent_vms", "", http.StatusBadRequest)
}

func TestGroupSettingsAndTemplates(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	if _, err := h.Store.DB().Exec(`INSERT INTO groups (id, name, created_at) VALUES ('g1', 'platform', ?)`, vmstest.Start); err != nil {
		t.Fatal(err)
	}
	h.send("ada", http.MethodPut, "/api/admin/quotas/group/platform/cost", `{"limit": "300", "action": "stop"}`, http.StatusOK)
	h.Fake.SetHourlyCents(10)
	h.running("a")
	h.Clock.Advance(time.Hour)
	var ov gen.QuotaOverview
	h.send("ada", http.MethodGet, "/api/admin/quotas", "", http.StatusOK).JSON(t, &ov)
	if len(ov.Overrides) != 1 || ov.Overrides[0].SubjectKind != "group" || len(ov.Templates) != 1 ||
		ov.Templates[0].Template != "go-dev" || ov.Templates[0].CostCents != 10 || ov.Templates[0].Hours != 1 {
		t.Errorf("overview = %+v", ov)
	}
}

func TestFailures(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	if _, err := h.Store.DB().Exec(`DROP TABLE quotas`); err != nil {
		t.Fatal(err)
	}
	h.send("bob", http.MethodGet, "/api/me/quotas", "", http.StatusInternalServerError)
	h.send("ada", http.MethodGet, "/api/admin/quotas", "", http.StatusInternalServerError)
}
