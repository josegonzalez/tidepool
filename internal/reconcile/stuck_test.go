package reconcile

import (
	"errors"
	"testing"

	"github.com/josegonzalez/tidepool/internal/jobs"
	"github.com/josegonzalez/tidepool/internal/providers"
)

func TestStuckJobs(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	list, err := e.svc.StuckJobs(e.Ctx)
	if err != nil || len(list) != 0 {
		t.Fatalf("StuckJobs = %+v, %v", list, err)
	}
	v := e.running("one")
	_, term, err := e.Service.Terminate(e.Ctx, v.ID)
	check(t, err)
	_, err = e.Store.DB().Exec(`UPDATE jobs SET attempts = 5, stuck_at = ? WHERE id = ?`, e.Clock.Now(), term.ID)
	check(t, err)
	inst := e.orphan(ghost)
	items := e.checkNow()
	var orphan string
	for _, it := range items {
		if it.InstanceID == inst {
			orphan = it.ID
		}
	}
	destroy, err := e.svc.Destroy(e.Ctx, orphan)
	check(t, err)
	_, err = e.Store.DB().Exec(`UPDATE jobs SET state = 'failed', error = 'gone' WHERE id = ?`, destroy.ID)
	check(t, err)

	list, err = e.svc.StuckJobs(e.Ctx)
	if err != nil || len(list) != 2 {
		t.Fatalf("StuckJobs = %+v, %v", list, err)
	}
	for _, sj := range list {
		switch sj.Job.ID {
		case term.ID:
			if sj.VM == nil || sj.VM.ID != v.ID {
				t.Errorf("terminate = %+v", sj)
			}
		case destroy.ID:
			if sj.VM != nil || sj.InstanceID != inst || sj.ProviderName != "fake" {
				t.Errorf("destroy = %+v", sj)
			}
		default:
			t.Errorf("stuck %+v", sj)
		}
	}

	check(t, e.svc.RetryStuck(e.Ctx, destroy.ID))
	if got, _ := e.Queue.Get(e.Ctx, destroy.ID); got.State != jobs.StatePending {
		t.Errorf("retried = %+v", got)
	}
	if err := e.svc.RetryStuck(e.Ctx, destroy.ID); !errors.Is(err, ErrNotStuck) {
		t.Errorf("retrying a job that isn't stuck = %v", err)
	}
	if err := e.svc.RetryStuck(e.Ctx, "nope"); !errors.Is(err, ErrNotFound) {
		t.Errorf("retrying no job = %v", err)
	}

	if got := e.svc.DegradedProviders(); len(got) != 0 {
		t.Errorf("degraded = %v", got)
	}
	for range providers.DefaultDegradeAfter {
		e.Fake.FailNext(providers.ModeRegions, errors.New("down"))
		_, _ = e.Providers.Call(e.Ctx, "fake", "", providers.Request{Mode: providers.ModeRegions})
	}
	if got := e.svc.DegradedProviders(); len(got) != 1 || got[0] != "fake" {
		t.Errorf("degraded = %v", got)
	}
}

func TestStuckJobsFaults(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	v := e.running("one")
	_, term, err := e.Service.Terminate(e.Ctx, v.ID)
	check(t, err)
	_, err = e.Store.DB().Exec(`UPDATE jobs SET attempts = 5, stuck_at = ? WHERE id = ?`, e.Clock.Now(), term.ID)
	check(t, err)
	for _, table := range []string{"vms", "providers", "jobs"} {
		_, err := e.Store.DB().Exec(`ALTER TABLE ` + table + ` RENAME TO away`)
		check(t, err)
		if _, err := e.svc.StuckJobs(e.Ctx); err == nil {
			t.Errorf("listed without a %s table", table)
		}
		if table == "jobs" {
			if err := e.svc.RetryStuck(e.Ctx, term.ID); err == nil || errors.Is(err, ErrNotFound) {
				t.Errorf("retried without a jobs table: %v", err)
			}
		}
		_, err = e.Store.DB().Exec(`ALTER TABLE away RENAME TO ` + table)
		check(t, err)
	}
	_, err = e.Store.DB().Exec(`CREATE TRIGGER fault BEFORE INSERT ON audit_events BEGIN SELECT RAISE(ABORT, 'injected'); END`)
	check(t, err)
	if err := e.svc.RetryStuck(e.Ctx, term.ID); err == nil {
		t.Error("retried without its audit")
	}
}
