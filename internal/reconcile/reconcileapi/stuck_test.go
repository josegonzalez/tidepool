package reconcileapi

import (
	"errors"
	"net/http"
	"testing"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/providers"
)

func TestStuckJobs(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	v := h.running("one")
	_, term, err := h.Service.Terminate(h.Ctx, v.ID)
	check(t, err)
	// The terminate keeps failing: as the queue records its fifth
	// failure in a row.
	_, err = h.Store.DB().Exec(`UPDATE jobs SET attempts = 5, stuck_at = ?, error = 'boom' WHERE id = ?`, h.Clock.Now(), term.ID)
	check(t, err)
	// And a provider is degraded.
	for range providers.DefaultDegradeAfter {
		h.Fake.FailNext(providers.ModeRegions, errors.New("down"))
		_, _ = h.Providers.Call(h.Ctx, "fake", "", providers.Request{Mode: providers.ModeRegions})
	}
	var list gen.NeedsAttentionList
	h.send("ada", http.MethodGet, "/api/admin/needs-attention", "", http.StatusOK).JSON(t, &list)
	if len(list.StuckJobs) != 1 || len(list.DegradedProviders) != 1 || list.DegradedProviders[0] != "fake" {
		t.Fatalf("list = %+v", list)
	}
	sj := list.StuckJobs[0]
	if sj.Id != term.ID || sj.Kind != "vm.terminate" || sj.Attempts != 5 || sj.Error == nil || *sj.Error != "boom" ||
		sj.Vm == nil || sj.Vm.Id != v.ID || sj.StuckAt == nil || sj.NextRunAt == nil {
		t.Errorf("stuck job = %+v", sj)
	}
	h.send("bob", http.MethodPost, "/api/admin/needs-attention/jobs/"+term.ID+"/retry", "", http.StatusForbidden)
	h.send("ada", http.MethodPost, "/api/admin/needs-attention/jobs/"+term.ID+"/retry", "", http.StatusNoContent)
	h.send("ada", http.MethodPost, "/api/admin/needs-attention/jobs/nope/retry", "", http.StatusNotFound)
	_, _ = h.Store.DB().Exec(`UPDATE jobs SET stuck_at = NULL WHERE id = ?`, term.ID)
	h.send("ada", http.MethodPost, "/api/admin/needs-attention/jobs/"+term.ID+"/retry", "", http.StatusConflict)
	var n int
	check(t, h.Store.ReadDB().QueryRow(`SELECT count(*) FROM audit_events WHERE action = 'job.retry' AND target_id = ?`, term.ID).Scan(&n))
	if n != 1 {
		t.Errorf("job.retry audited %d times", n)
	}
}

func TestStuckDestroyJob(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	inst := h.orphan("aaaaaaaaaaaaaaaaaaaaaaaaaa")
	h.Clock.Advance(1)
	check(t, h.svc.Check(h.Ctx))
	items, _, err := h.svc.List(h.Ctx)
	check(t, err)
	job, err := h.svc.Destroy(h.Ctx, items[0].ID)
	check(t, err)
	_, err = h.Store.DB().Exec(`UPDATE jobs SET state = 'failed', error = 'gone' WHERE id = ?`, job.ID)
	check(t, err)
	var list gen.NeedsAttentionList
	h.send("ada", http.MethodGet, "/api/admin/needs-attention", "", http.StatusOK).JSON(t, &list)
	if len(list.StuckJobs) != 1 || list.StuckJobs[0].InstanceId == nil || *list.StuckJobs[0].InstanceId != inst ||
		list.StuckJobs[0].Provider == nil || *list.StuckJobs[0].Provider != "fake" || list.StuckJobs[0].State != gen.NeedsAttentionStuckJobStateFailed {
		t.Fatalf("stuck jobs = %+v", list.StuckJobs)
	}
	// A failed one starts over.
	h.send("ada", http.MethodPost, "/api/admin/needs-attention/jobs/"+job.ID+"/retry", "", http.StatusNoContent)
	got, err := h.Queue.Get(h.Ctx, job.ID)
	check(t, err)
	if got.State != "pending" || got.Attempts != 0 {
		t.Errorf("retried job = %+v", got)
	}
}
