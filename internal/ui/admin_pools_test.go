package ui

import (
	"net/http"
	"testing"
	"time"
)

// warmPool makes the template warm with a fixed pool of size and fills
// it: its servers are ready.
func (s *vmSite) warmPool(size string) string {
	s.t.Helper()
	tpl := s.CreateTemplate("warm", `{"provider": "fake", "image": "img", "size": "small", "regions": ["local"],
		"agent_install": "cloud_init", "pool": {"mode": "fixed", "size": `+size+`}}`)
	if err := s.Service.Refill(s.Ctx); err != nil {
		s.t.Fatal(err)
	}
	s.RunAll()
	list, err := s.Service.PoolServers(s.Ctx, tpl.ID)
	if err != nil {
		s.t.Fatal(err)
	}
	for _, v := range list {
		if err := s.Bootstrap(v.ID); err != nil {
			s.t.Fatal(err)
		}
	}
	return tpl.ID
}

func TestPoolsPage(t *testing.T) {
	t.Parallel()
	s := newVMSite(t)
	expectPage(t, s.send(http.MethodGet, "/admin/pools", nil, "X-Test-User", "ada"), http.StatusOK,
		"<title>Warm pools · Tidepool</title>", `aria-current="page">Warm pools</a>`, "No warm pools",
		"<code>quotas.pool_budget_cents</code> is off")

	s.Fake.SetHourlyCents(100)
	s.Config.Quotas.PoolBudgetCents = 250
	id := s.warmPool("2")
	s.Clock.Advance(2 * time.Hour)
	expectPage(t, s.send(http.MethodGet, "/admin/pools", nil, "X-Test-User", "ada"), http.StatusOK,
		`data-pool="`+id+`"`, `<a href="/admin/templates/`+id+`">warm</a>`, `data-pool-ready>2<`, "2h <span", "$4.00", "$2.50",
		`<meter class="pool-meter"`, `value="100"`, "data-pool-budget-exhausted", "data-pool-server=", ">ready<")

	// A pool that can't fill, and one filling.
	if _, err := s.Store.DB().Exec(`INSERT INTO pool_status (template_id, failures, last_error, failed_at) VALUES (?, 3, 'boom', ?)`,
		id, s.Clock.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Store.DB().Exec(`UPDATE vms SET state = 'bootstrapping' WHERE pool_state = 'unclaimed'`); err != nil {
		t.Fatal(err)
	}
	expectPage(t, s.send(http.MethodGet, "/admin/pools", nil, "X-Test-User", "ada"), http.StatusOK,
		"data-pool-failing", "3 failed in a row: boom")
	if _, err := s.Store.DB().Exec(`DELETE FROM pool_status`); err != nil {
		t.Fatal(err)
	}
	expectPage(t, s.send(http.MethodGet, "/admin/pools", nil, "X-Test-User", "ada"), http.StatusOK, ">filling<")

	// The fleet shows the pools' cost against the budget, and "Needs
	// attention" the spent budget.
	expectPage(t, s.send(http.MethodGet, "/admin/fleet", nil, "X-Test-User", "ada"), http.StatusOK,
		"Warm pools this month", "data-fleet-pool-exhausted", `<a class="small" href="/admin/pools">1 pool</a>`)
	expectPage(t, s.send(http.MethodGet, "/admin/needs-attention", nil, "X-Test-User", "ada"), http.StatusOK,
		"The warm pool budget is spent.")

	// A failed read shows the failure.
	if _, err := s.Store.DB().Exec(`DROP TABLE pool_status`); err != nil {
		t.Fatal(err)
	}
	if w := s.send(http.MethodGet, "/admin/pools", nil, "X-Test-User", "ada"); w.Code != http.StatusInternalServerError {
		t.Errorf("a failed pools page = %d", w.Code)
	}
	if w := s.send(http.MethodGet, "/admin/fleet", nil, "X-Test-User", "ada"); w.Code != http.StatusInternalServerError {
		t.Errorf("a failed fleet page = %d", w.Code)
	}
	if w := s.send(http.MethodGet, "/admin/needs-attention", nil, "X-Test-User", "ada"); w.Code != http.StatusInternalServerError {
		t.Errorf("a failed needs attention page = %d", w.Code)
	}
}

func TestNeedsAttentionFailingPools(t *testing.T) {
	t.Parallel()
	s := newVMSite(t)
	id := s.warmPool("1")
	if _, err := s.Store.DB().Exec(`INSERT INTO pool_status (template_id, failures, last_error, failed_at) VALUES (?, 4, 'no image', ?)`,
		id, s.Clock.Now()); err != nil {
		t.Fatal(err)
	}
	expectPage(t, s.send(http.MethodGet, "/admin/needs-attention", nil, "X-Test-User", "ada"), http.StatusOK,
		"Pools that can't fill", `data-failing-pool="`+id+`"`, "4 in a row", "no image")
}

func TestAgeText(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	for d, want := range map[time.Duration]string{-time.Minute: "0m", 5 * time.Minute: "5m", 3 * time.Hour: "3h", 50 * time.Hour: "2d"} {
		if got := ageText(now, now.Add(-d)); got != want {
			t.Errorf("ageText(%v) = %q, want %q", d, got, want)
		}
	}
}

func TestPoolProblemShows(t *testing.T) {
	t.Parallel()
	s := newVMSite(t)
	s.CreateTemplate("warm", `{"provider": "fake", "image": "img", "size": "small", "regions": ["local"],
		"agent_install": "cloud_init", "pool": {"mode": "fixed", "size": 1}}`)
	s.Config.Server.PublicURL = "http://tidepool.example.com"
	expectPage(t, s.send(http.MethodGet, "/admin/pools", nil, "X-Test-User", "ada"), http.StatusOK,
		"data-pool-failing", "data-pool-problem", "needs an https server.public_url")
	expectPage(t, s.send(http.MethodGet, "/admin/needs-attention", nil, "X-Test-User", "ada"), http.StatusOK,
		"Pools that can't fill", "needs an https server.public_url")
}
