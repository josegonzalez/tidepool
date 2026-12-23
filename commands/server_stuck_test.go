package commands

import (
	"testing"

	"github.com/josegonzalez/tidepool/internal/activity"
	"github.com/josegonzalez/tidepool/internal/jobs"
)

func TestStuckJobEntry(t *testing.T) {
	t.Parallel()
	e := stuckJobEntry(jobs.Job{ID: "j1", Kind: "vm.cleanup", State: jobs.StatePending, Attempts: 5, Error: "boom"})
	if e.Kind != activity.KindJob || e.Action != "job.stuck" || e.TargetID != "j1" || e.OwnerID != "" ||
		e.Summary != "stuck  vm.cleanup failed 5 attempts in a row: boom" {
		t.Errorf("entry = %+v", e)
	}
	e = stuckJobEntry(jobs.Job{ID: "j2", Kind: "reconcile.destroy", State: jobs.StateFailed, Attempts: 1})
	if e.Summary != "stuck  reconcile.destroy failed for good" {
		t.Errorf("entry = %+v", e)
	}
}
