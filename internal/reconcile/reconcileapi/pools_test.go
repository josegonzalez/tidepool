package reconcileapi

import (
	"net/http"
	"testing"

	"github.com/josegonzalez/tidepool/internal/api/gen"
)

func TestNeedsAttentionPools(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	var list gen.NeedsAttentionList
	h.send("ada", http.MethodGet, "/api/admin/needs-attention", "", http.StatusOK).JSON(t, &list)
	if list.PoolBudgetExhausted || list.FailingPools == nil || len(list.FailingPools) != 0 {
		t.Fatalf("list without pools = %+v", list)
	}
	tpl := h.CreateTemplate("warm", `{"provider": "fake", "image": "img", "size": "small", "regions": ["local"],
		"agent_install": "cloud_init", "pool": {"mode": "fixed", "size": 1}}`)
	h.Config.Quotas.PoolBudgetCents = 0
	_, err := h.Store.DB().Exec(`INSERT INTO pool_status (template_id, failures, last_error, failed_at) VALUES (?, 3, 'boom', ?)`,
		tpl.ID, h.Clock.Now())
	check(t, err)
	h.send("ada", http.MethodGet, "/api/admin/needs-attention", "", http.StatusOK).JSON(t, &list)
	if !list.PoolBudgetExhausted || len(list.FailingPools) != 1 || list.FailingPools[0].TemplateId != tpl.ID ||
		list.FailingPools[0].Failures != 3 {
		t.Fatalf("list = %+v", list)
	}
}
