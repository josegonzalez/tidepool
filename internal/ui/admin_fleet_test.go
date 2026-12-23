package ui

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/quotas"
	"github.com/josegonzalez/tidepool/internal/vms"
	"github.com/josegonzalez/tidepool/internal/vms/vmstest"
)

func (s *vmSite) setQuota(n quotas.Name, limit, action string) {
	s.t.Helper()
	if _, err := s.Quotas.Set(s.Ctx, quotas.SubjectUser, vmstest.Bob, n, limit, action); err != nil {
		s.t.Fatal(err)
	}
}

func TestFleetPage(t *testing.T) {
	t.Parallel()
	s := newVMSite(t)
	expectPage(t, s.send(http.MethodGet, "/admin/fleet", nil, "X-Test-User", "ada"), http.StatusOK,
		"<title>Fleet · Tidepool</title>", `aria-current="page">Fleet</a>`, "No servers", "hours and cost count 2026-12 (UTC)",
		`<tr role="row" data-user="bob">`, `data-default="concurrent_vms"`, "warn at 80%")

	s.Fake.SetHourlyCents(10)
	v := s.create("bob", "costly")
	s.running(v)
	s.Clock.Advance(3 * time.Hour)
	expectPage(t, s.send(http.MethodGet, "/admin/fleet", nil, "X-Test-User", "ada"), http.StatusOK,
		`<a href="/vms/`+v.ID+`">costly</a>`, "$73.00", "By template this month", "$0.30", ">3<")

	// Set a setting, then refusals keep the form's values.
	expectRedirect(t, s.send(http.MethodPost, "/admin/fleet/quotas", url.Values{"kind": {"user"}, "subject": {"bob"},
		"quota": {"vm_hours"}, "limit": {"100"}, "action": {"block"}}, "X-Test-User", "ada"), "/admin/fleet?done=set")
	expectPage(t, s.send(http.MethodGet, "/admin/fleet?done=set", nil, "X-Test-User", "ada"), http.StatusOK,
		"The quota is set.", `data-override="user:bob:vm_hours"`, "3 / 100")
	expectPage(t, s.send(http.MethodPost, "/admin/fleet/quotas", url.Values{"kind": {"group"}, "subject": {"nope"},
		"quota": {"cost"}, "limit": {"5"}, "action": {"warn"}}, "X-Test-User", "ada"), http.StatusBadRequest,
		"No user or group has that name.", `value="nope"`)
	expectPage(t, s.send(http.MethodPost, "/admin/fleet/quotas", url.Values{"kind": {"user"}, "subject": {"bob"},
		"quota": {"cost"}, "limit": {"lots"}, "action": {"warn"}}, "X-Test-User", "ada"), http.StatusBadRequest,
		"The limit is not valid")
	if w := s.send(http.MethodPost, "/admin/fleet/quotas", nil, "X-Test-User", "ada"); w.Code != http.StatusUnsupportedMediaType {
		t.Errorf("a set without a form = %d", w.Code)
	}

	// Clear it, and again.
	clear := url.Values{"kind": {"user"}, "subject_id": {vmstest.Bob}, "quota": {"vm_hours"}}
	expectRedirect(t, s.send(http.MethodPost, "/admin/fleet/quotas/delete", clear, "X-Test-User", "ada"), "/admin/fleet?done=cleared")
	expectPage(t, s.send(http.MethodPost, "/admin/fleet/quotas/delete", clear, "X-Test-User", "ada"), http.StatusNotFound,
		"That setting is gone")
	if w := s.send(http.MethodPost, "/admin/fleet/quotas/delete", nil, "X-Test-User", "ada"); w.Code != http.StatusUnsupportedMediaType {
		t.Errorf("a clear without a form = %d", w.Code)
	}

	// A failed read shows the failure.
	if _, err := s.Store.DB().Exec(`DROP TABLE quotas`); err != nil {
		t.Fatal(err)
	}
	if w := s.send(http.MethodGet, "/admin/fleet", nil, "X-Test-User", "ada"); w.Code != http.StatusInternalServerError {
		t.Errorf("a failed fleet page = %d", w.Code)
	}
}

func TestFleetPageListsAtMost(t *testing.T) {
	t.Parallel()
	s := newVMSite(t)
	s.KnownWithoutVolumes()
	for range maxFleet + 1 {
		s.create("bob", "")
	}
	expectPage(t, s.send(http.MethodGet, "/admin/fleet", nil, "X-Test-User", "ada"), http.StatusOK,
		"Showing the newest 500.")
}

func TestFleetPageVMsFail(t *testing.T) {
	t.Parallel()
	s := newVMSite(t)
	if _, err := s.Store.DB().Exec(`ALTER TABLE vms RENAME TO servers`); err != nil {
		t.Fatal(err)
	}
	if w := s.send(http.MethodGet, "/admin/fleet", nil, "X-Test-User", "ada"); w.Code != http.StatusInternalServerError {
		t.Errorf("a failed fleet page = %d", w.Code)
	}
}

func TestQuotaRefusalsAndWarningsOnPages(t *testing.T) {
	t.Parallel()
	s := newVMSite(t)
	s.setQuota(quotas.ConcurrentVMs, "1", quotas.ActionWarn)
	first := s.create("bob", "one")
	s.running(first)

	// A create past a warn quota goes on with the warning.
	w := s.send(http.MethodPost, "/vms", url.Values{"name": {"two"}})
	if w.Code != http.StatusSeeOther {
		t.Fatalf("create = %d: %s", w.Code, w.Body)
	}
	loc := w.Header().Get("Location")
	if u, _ := url.Parse(loc); u.Query().Get(warnedParam) != "1" {
		t.Fatalf("create went to %q", loc)
	}
	expectPage(t, s.send(http.MethodGet, loc, nil), http.StatusOK, "data-quota-warning", `hx-get="`+loc+`"`,
		"Quota warning: you are past your quota of 1 concurrent servers.")

	// A block quota refuses the create.
	s.setQuota(quotas.ConcurrentVMs, "2", quotas.ActionBlock)
	expectPage(t, s.send(http.MethodPost, "/vms", url.Values{"name": {"three"}}), http.StatusConflict,
		"Over quota: you have 2 of your 2 concurrent servers running or starting; stop or terminate one first.")

	// A refused start, from the server's page and from home.
	if _, _, err := s.Service.Stop(s.Ctx, first.ID); err != nil {
		t.Fatal(err)
	}
	s.RunAll()
	if _, _, err := s.Service.Create(s.Ctx, vms.Creator{UserID: vmstest.Bob, Username: "bob",
		Perms: s.perms}, vms.CreateRequest{Name: "four"}); err != nil {
		t.Fatal(err)
	}
	page := "/vms/" + first.ID
	expectRedirect(t, s.send(http.MethodPost, page+"/start", url.Values{}), page+"?refused=quota")
	expectPage(t, s.send(http.MethodGet, page+"?refused=quota", nil), http.StatusOK,
		"The server couldn&#39;t be started: you have 2 of your 2 concurrent servers running or starting;")
	expectRedirect(t, s.send(http.MethodPost, page+"/start", url.Values{"back": {"home"}}), "/?refused=quota&vm="+first.ID)
	expectPage(t, s.send(http.MethodGet, "/?refused=quota&vm="+first.ID, nil), http.StatusOK,
		"one couldn&#39;t be started: you have 2 of your 2 concurrent servers running or starting;", "2 of 2 servers in use")
	expectPage(t, s.send(http.MethodPost, page+"/start", url.Values{}, "HX-Request", "true"), http.StatusConflict,
		"The server couldn&#39;t be started")
	// Another action isn't taken for a quota afterwards.
	expectRedirect(t, s.send(http.MethodPost, page+"/stop", url.Values{}), page+"?refused=stop")

	// A start past a warn quota goes on, with the warning on the page it
	// goes back to.
	s.setQuota(quotas.ConcurrentVMs, "2", quotas.ActionWarn)
	w = s.send(http.MethodPost, page+"/start", url.Values{"back": {"home"}})
	expectRedirect(t, w, "/?vm="+first.ID+"&warned=1")
	expectPage(t, s.send(http.MethodGet, "/?vm="+first.ID+"&warned=1", nil), http.StatusOK, "data-quota-warning")
	lacks(t, s.send(http.MethodGet, "/?vm=nope&warned=1", nil), "data-quota-warning")
}

func TestQuotaLine(t *testing.T) {
	t.Parallel()
	s := newVMSite(t)
	s.setQuota(quotas.VMHours, "10", quotas.ActionWarn)
	s.setQuota(quotas.Cost, "20", quotas.ActionWarn)
	s.Fake.SetHourlyCents(50)
	v := s.create("bob", "one")
	s.running(v)
	s.Clock.Advance(2 * time.Hour)
	expectPage(t, s.send(http.MethodGet, "/", nil), http.StatusOK, "1 server · 2 / 10 hours this month · $1.00 / $20.00 this month")
	// Without its quota data, the line is the count.
	if got := (&UI{}).quotaLine(nil, vmstest.Bob, 0); got != "No servers yet" {
		t.Errorf("quotaLine() without quotas = %q", got)
	}
	if got := (&UI{}).quotaRefusal(nil, "x", vmstest.Bob, ""); got != "x couldn't be started: one of your quotas refused it." {
		t.Errorf("quotaRefusal() without quotas = %q", got)
	}
	if got := (&UI{}).quotaNotes(nil, vmstest.Bob, ""); got != nil {
		t.Errorf("quotaNotes() without quotas = %q", got)
	}
	if _, err := s.Store.DB().Exec(`DROP TABLE quotas`); err != nil {
		t.Fatal(err)
	}
	expectPage(t, s.send(http.MethodGet, "/", nil), http.StatusOK, ">1 server<")
	if got := s.u.quotaNotes(httptest.NewRequest(http.MethodGet, "/", nil), vmstest.Bob, ""); got != nil {
		t.Errorf("quotaNotes() after a failure = %q", got)
	}
}

func TestUseText(t *testing.T) {
	t.Parallel()
	st := quotas.Status{Usage: quotas.Usage{StorageBytes: 1 << 30}, Quotas: []quotas.Quota{
		{Name: quotas.Storage, Limit: 2 << 30}, {Name: quotas.Cost, Limit: quotas.Unlimited}}}
	if got := useText(st, quotas.Storage); got != "1G / 2G" {
		t.Errorf("storage = %q", got)
	}
	if got := useText(st, quotas.Cost); got != "-" {
		t.Errorf("unknown cost = %q", got)
	}
	if got := rateText(vms.Cost{}); got != "-" {
		t.Errorf("unknown rate = %q", got)
	}
}
