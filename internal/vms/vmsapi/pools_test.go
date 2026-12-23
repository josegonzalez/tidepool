package vmsapi_test

import (
	"net/http"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/vms"
)

func TestPools(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.Fake.SetHourlyCents(12)
	h.Config.Quotas.PoolBudgetCents = 1000
	tpl := h.CreateTemplate("warm", `{"provider": "fake", "image": "img", "size": "small", "regions": ["local"],
		"agent_install": "cloud_init", "pool": {"mode": "fixed", "size": 2}}`)
	// Developers may not see the pools.
	h.expect("bob", http.MethodGet, "/api/admin/pools", "", http.StatusForbidden)
	var list gen.PoolList
	h.expect("ada", http.MethodGet, "/api/admin/pools", "", http.StatusOK).JSON(t, &list)
	if len(list.Items) != 1 || list.Items[0].Target != 2 || list.Items[0].Ready != 0 || list.BudgetCents == nil ||
		*list.BudgetCents != 1000 || list.Exhausted {
		t.Fatalf("pools = %+v", list)
	}
	if err := h.Service.Refill(h.Ctx); err != nil {
		t.Fatal(err)
	}
	h.RunAll()
	var servers gen.PoolServerList
	h.expect("ada", http.MethodGet, "/api/admin/pools/"+tpl.ID+"/servers", "", http.StatusOK).JSON(t, &servers)
	if len(servers.Items) != 2 || servers.Items[0].PoolState == nil || *servers.Items[0].PoolState != gen.Unclaimed {
		t.Fatalf("servers = %+v", servers)
	}
	for _, s := range servers.Items {
		if err := h.Bootstrap(s.Id); err != nil {
			t.Fatal(err)
		}
	}
	// A failure shows with its error.
	h.Clock.Advance(3 * time.Hour)
	if _, err := h.Store.DB().Exec(`INSERT INTO pool_status (template_id, failures, last_error, failed_at) VALUES (?, 3, 'boom', ?)`,
		tpl.ID, h.Clock.Now()); err != nil {
		t.Fatal(err)
	}
	h.expect("ada", http.MethodGet, "/api/admin/pools", "", http.StatusOK).JSON(t, &list)
	p := list.Items[0]
	if p.Ready != 2 || p.OldestReadyAt == nil || !p.Failing || p.LastError == nil || *p.LastError != "boom" || p.FailedAt == nil ||
		p.MaxAge != "1d" || p.SpendCents != list.SpendCents || !list.SpendKnown || list.SpendCents < 72 {
		t.Fatalf("pool = %+v, list %+v", p, list)
	}
	// A claimed server shows its state; its agent was seen a moment ago.
	for _, s := range servers.Items {
		if err := h.Service.Heartbeat(h.Ctx, s.Id, vms.Heartbeat{}); err != nil {
			t.Fatal(err)
		}
	}
	created := h.create("ada", `{"template":"warm"}`)
	if created.Vm.PoolState == nil || *created.Vm.PoolState != gen.Claimed {
		t.Fatalf("claimed = %+v", created.Vm)
	}
	// Without a budget it is null.
	h.Config.Quotas.PoolBudgetCents = config.Unlimited
	h.expect("ada", http.MethodGet, "/api/admin/pools", "", http.StatusOK).JSON(t, &list)
	if list.BudgetCents != nil {
		t.Errorf("budget = %v", *list.BudgetCents)
	}
	h.expect("ada", http.MethodGet, "/api/admin/pools/nope/servers", "", http.StatusNotFound)
}
