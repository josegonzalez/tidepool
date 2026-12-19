package vms_test

import (
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/jobs"
	"github.com/josegonzalez/tidepool/internal/providers"
	"github.com/josegonzalez/tidepool/internal/vms"
)

// TestReviewFaults: the bootstrap deadline's, the empty cleanup's, the
// hold's and the probe's writes that fail are errors or logged, and the
// sweep of held jobs logs a read that fails.
func TestReviewFaults(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	v, job := e.create(vms.CreateRequest{})
	e.runOK(job)
	e.clock.Advance(vms.JoinWindow)
	for _, event := range []string{"UPDATE OF state ON vms", "INSERT ON audit_events", "INSERT ON activity_events"} {
		drop := e.fault(event, "")
		if err := e.svc.CheckFailures(e.t.Context()); err == nil {
			t.Errorf("%s: failed the server", event)
		}
		drop()
	}
	if err := e.svc.CheckFailures(e.t.Context()); err != nil {
		t.Fatal(err)
	}
	e.wantState(v.ID, vms.StateFailed)

	// A cleanup with no instance whose writes fail.
	w, create := e.create(vms.CreateRequest{})
	e.exec(`UPDATE vms SET state = 'failed' WHERE id = ?`, w.ID)
	e.exec(`UPDATE jobs SET state = 'failed' WHERE id = ?`, create.ID)
	cleanup := e.enqueue(vms.KindCleanup, w.ID)
	for _, event := range []string{"INSERT ON vm_events", "INSERT ON audit_events"} {
		drop := e.fault(event, "")
		if err := e.run(cleanup); err == nil {
			t.Errorf("%s: cleaned up", event)
		}
		drop()
	}

	// A hold whose record fails still holds; a probe whose audit fails
	// is still released.
	e = newEnv(t)
	e.probeByCreate()
	_, queued := e.create(vms.CreateRequest{Queue: true})
	drop := e.fault("INSERT ON audit_events", "")
	if _, held := jobs.IsHold(e.run(queued)); !held {
		t.Error("not held")
	}
	e.exec(`UPDATE jobs SET next_run_at = ? WHERE id = ?`, e.clock.Now().Add(time.Hour), queued.ID)
	e.svc.Probe(e.t.Context(), "fake")
	drop()
	if !e.due(queued.ID) {
		t.Error("not released")
	}
	e.exec(`ALTER TABLE jobs RENAME TO jobs_away`)
	e.svc.ReleaseRecovered(e.t.Context())
	e.exec(`ALTER TABLE jobs_away RENAME TO jobs`)
}

// TestCleanupFaults: a cleanup whose writes fail is an error, and the
// next attempt finishes it.
func TestCleanupFaults(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	v := e.running()
	e.failStop(v)
	cleanup := e.jobsOf(v.ID, vms.KindCleanup)[0]
	for _, event := range []string{"UPDATE OF instance_id ON vms", "INSERT ON vm_events", "INSERT ON audit_events",
		"INSERT ON activity_events"} {
		drop := e.fault(event, "")
		if err := e.run(cleanup); err == nil {
			t.Errorf("%s: cleaned up", event)
		}
		drop()
	}
	e.runOK(cleanup)
}

// TestFailureCheckFaults: the checks' reads and writes that fail are
// errors.
func TestFailureCheckFaults(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	v := e.running()
	e.clock.Advance(2 * time.Minute)
	for _, event := range []string{"UPDATE OF agent_missing_at ON vms", "INSERT ON vm_events", "INSERT ON audit_events"} {
		drop := e.fault(event, "")
		if err := e.svc.CheckFailures(e.t.Context()); err == nil {
			t.Errorf("%s: checked", event)
		}
		drop()
	}
	if err := e.svc.CheckFailures(e.t.Context()); err != nil {
		t.Fatal(err)
	}
	// The flag's clearing fails with its writes.
	for _, event := range []string{"INSERT ON vm_events", "INSERT ON audit_events"} {
		drop := e.fault(event, "")
		if err := e.svc.AgentConnected(e.t.Context(), v.ID, "1.0"); err == nil {
			t.Errorf("%s: cleared", event)
		}
		drop()
	}
	_, job := e.create(vms.CreateRequest{})
	e.runOK(job)
	e.exec(`ALTER TABLE templates RENAME TO templates_away`)
	if err := e.svc.CheckFailures(e.t.Context()); err == nil {
		t.Error("checked without a templates table")
	}
	e.exec(`ALTER TABLE templates_away RENAME TO templates`)
	e.exec(`ALTER TABLE vms RENAME TO vms_away`)
	if err := e.svc.CheckFailures(e.t.Context()); err == nil {
		t.Error("checked without a vms table")
	}
	e.svc.Probe(e.t.Context(), "fake")
	e.exec(`ALTER TABLE vms_away RENAME TO vms`)
}

// TestOfflineStopFaults: an offline stop whose writes fail is an error.
func TestOfflineStopFaults(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	v := e.running()
	e.exec(`UPDATE vms SET agent_missing_at = ? WHERE id = ?`, e.clock.Now(), v.ID)
	if _, err := e.Providers.Call(e.t.Context(), "fake", "vm:"+v.ID, providers.Request{Mode: providers.ModeStop,
		InstanceID: v.InstanceID}); err != nil {
		t.Fatal(err)
	}
	job := e.enqueue(vms.KindOfflineCheck, v.ID)
	for _, event := range []string{"UPDATE OF state ON vms", "INSERT ON vm_events", "INSERT ON audit_events", "INSERT ON activity_events"} {
		drop := e.fault(event, "")
		if err := e.run(job); err == nil {
			t.Errorf("%s: stopped", event)
		}
		drop()
	}
	e.runOK(job)
	e.wantState(v.ID, vms.StateStopped)
}

// TestReleaseFault: a release that fails is logged.
func TestReleaseFault(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.exec(`ALTER TABLE jobs RENAME TO jobs_away`)
	e.svc.ProviderHealthChanged(e.t.Context(), "fake", providers.HealthHealthy)
	e.degrade()
	e.fake.FailNext(providers.ModeList, &providers.Error{Provider: "fake", Mode: providers.ModeList,
		Kind: providers.KindUnsupported, Err: providers.ErrUnsupported})
	e.svc.Probe(e.t.Context(), "fake")
	e.exec(`ALTER TABLE jobs_away RENAME TO jobs`)
}
