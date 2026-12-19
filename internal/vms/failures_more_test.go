package vms_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/jobs"
	"github.com/josegonzalez/tidepool/internal/providers"
	"github.com/josegonzalez/tidepool/internal/vms"
)

// enqueue queues a job of kind for the server id.
func (e *env) enqueue(kind, id string) jobs.Job {
	e.t.Helper()
	j, _, err := e.queue.Enqueue(e.t.Context(), kind, map[string]string{"vm_id": id}, jobs.ForVM(id))
	if err != nil {
		e.t.Fatal(err)
	}
	return j
}

// TestRunProbes probes the degraded provider each ProbeInterval.
func TestRunProbes(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.degrade()
	ctx, cancel := context.WithCancel(e.t.Context())
	done := make(chan struct{})
	go func() { e.svc.RunProbes(ctx); close(done) }()
	if err := e.clock.BlockUntil(ctx, 1); err != nil {
		t.Fatal(err)
	}
	e.clock.Advance(vms.ProbeInterval)
	deadline := time.After(10 * time.Second)
	for e.Providers.Health("fake") != providers.HealthHealthy {
		select {
		case <-deadline:
			t.Fatal("the probe didn't run")
		case <-time.After(time.Millisecond):
		}
	}
	cancel()
	<-done
}

// TestRunFailureChecks checks at once, then each FailureWait.
func TestRunFailureChecks(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	v, job := e.create(vms.CreateRequest{})
	e.runOK(job)
	ctx, cancel := context.WithCancel(e.t.Context())
	done := make(chan struct{})
	go func() { e.svc.RunFailureChecks(ctx); close(done) }()
	if err := e.clock.BlockUntil(ctx, 1); err != nil {
		t.Fatal(err)
	}
	e.clock.Advance(vms.JoinWindow)
	deadline := time.After(10 * time.Second)
	for {
		got, _ := e.svc.Get(e.t.Context(), v.ID)
		if got.State == vms.StateFailed {
			break
		}
		select {
		case <-deadline:
			t.Fatal("the check didn't run")
		case <-time.After(time.Millisecond):
		}
	}
	cancel()
	<-done
}

// TestHoldMessages names what each held job waits to do.
func TestHoldMessages(t *testing.T) {
	t.Parallel()
	for kind, want := range map[string]string{
		vms.KindCreate:       "creating the server",
		vms.KindStart:        "starting the server",
		vms.KindTerminate:    "terminating the server",
		vms.KindCleanup:      "destroying the failed server's instance",
		vms.KindOfflineCheck: "checking the server's instance",
	} {
		e := newEnv(t)
		v := e.running()
		e.degrade()
		err := e.run(e.enqueue(kind, v.ID))
		if _, ok := jobs.IsHold(err); !ok {
			t.Fatalf("%s while degraded = %v", kind, err)
		}
		if log := e.eventLog(v.ID); !strings.Contains(log, "waiting for the provider fake to recover before "+want) {
			t.Errorf("%s: log = %q", kind, log)
		}
		if details, actor := e.lastAudit(v.ID, "vm.wait"); actor != "system" || details["provider"] != "fake" || details["kind"] != kind {
			t.Errorf("%s: audited %v by %s", kind, details, actor)
		}
	}
}

// TestCleanupWaitsAndRetries: a cleanup waits for the server's other
// jobs, and a destroy that fails is retried.
func TestCleanupWaitsAndRetries(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	v := e.running()
	e.failStop(v)
	cleanup := e.jobsOf(v.ID, vms.KindCleanup)[0]
	// Another job of the server is active.
	if _, _, err := e.queue.Enqueue(e.t.Context(), "other", nil, jobs.ForVM(v.ID)); err != nil {
		t.Fatal(err)
	}
	if err := e.run(cleanup); err == nil || !strings.Contains(err.Error(), "other jobs") {
		t.Fatalf("cleanup beside another job = %v", err)
	}
	e.exec(`UPDATE jobs SET state = 'cancelled' WHERE kind = 'other'`)
	e.fake.FailNext(providers.ModeDestroy, errors.New("busy"))
	if err := e.run(cleanup); err == nil {
		t.Fatal("cleanup with a failed destroy succeeded")
	}
	e.wantState(v.ID, vms.StateFailed)
	e.runOK(cleanup)
	if got, _ := e.svc.Get(e.t.Context(), v.ID); got.InstanceID != "" {
		t.Errorf("instance kept: %q", got.InstanceID)
	}
}

// TestOfflineCheckSkips: an offline check of a server whose agent is
// back does nothing, and one the provider fails is an error.
func TestOfflineCheckSkips(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	v := e.running()
	job := e.enqueue(vms.KindOfflineCheck, v.ID)
	calls := len(e.fake.Calls())
	e.runOK(job)
	if len(e.fake.Calls()) != calls {
		t.Error("an offline check of a server whose agent isn't missing called the provider")
	}
	e.exec(`UPDATE vms SET agent_missing_at = ? WHERE id = ?`, e.clock.Now(), v.ID)
	e.fake.FailNext(providers.ModeStatus, errors.New("down"))
	if err := e.run(job); err == nil {
		t.Error("an offline check whose status failed succeeded")
	}
	e.wantState(v.ID, vms.StateRunning)
}

// TestProbeFails: a probe that fails leaves the provider degraded and
// its jobs held.
func TestProbeFails(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.degrade()
	e.fake.FailNext(providers.ModeList, errors.New("still down"))
	e.svc.Probe(e.t.Context(), "fake")
	if e.Providers.Health("fake") != providers.HealthDegraded {
		t.Error("a failed probe recovered the provider")
	}
	// A provider nobody configured has nothing to probe.
	e.svc.Probe(e.t.Context(), "nobody")
}
