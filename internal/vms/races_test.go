package vms_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/jobs"
	"github.com/josegonzalez/tidepool/internal/providers"
	"github.com/josegonzalez/tidepool/internal/providers/providertest"
	"github.com/josegonzalez/tidepool/internal/vms"
)

// eventLog returns the server's progress log, a line per event.
func (e *env) eventLog(id string) string {
	e.t.Helper()
	evs, err := e.svc.Events(e.t.Context(), id)
	if err != nil {
		e.t.Fatal(err)
	}
	var lines []string
	for _, ev := range evs {
		lines = append(lines, ev.Kind+" "+ev.Detail)
	}
	return strings.Join(lines, "\n")
}

// runQueue runs the job queue until the test ends.
func (e *env) runQueue() {
	e.t.Helper()
	ctx, cancel := context.WithCancel(e.t.Context())
	done := make(chan error, 1)
	go func() { done <- e.queue.Run(ctx) }()
	e.t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			e.t.Error(err)
		}
	})
}

func TestLastAttemptThatTimesOutFailsTheServer(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	v, job := e.create(vms.CreateRequest{})
	e.exec(`UPDATE jobs SET max_attempts = 1 WHERE id = ?`, job.ID)
	hang := e.fake.HangNext()
	e.runQueue()
	<-hang.Started
	// The attempt's timeout, its lease's renewal and the queue's next
	// look wait on the clock. It moves on by a renewal at a time, each
	// once the timers before it are waiting again: moved past the timeout
	// in one step, the queue's look could find the lease of the running
	// attempt expired before its renewal was written, and fail the job
	// as one whose worker stopped (#255).
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	if err := e.clock.BlockUntil(ctx, 3); err != nil {
		t.Fatalf("the attempt's timers: %v", err)
	}
	const step = jobs.DefaultLease / 3
	for left := vms.AttemptTimeout; left > 0; left -= step {
		e.clock.Advance(min(step, left))
		if left > step {
			if err := e.clock.BlockUntil(ctx, 3); err != nil {
				t.Fatalf("the attempt's timers, %s before its timeout: %v", left-step, err)
			}
		}
	}
	waitFor(t, func() bool { return e.state(v.ID) == vms.StateFailed })
	got, _ := e.svc.Get(t.Context(), v.ID)
	if got.Error != "the attempt timed out" {
		t.Errorf("error = %q", got.Error)
	}
}

func TestAgentConnectsWhileTheCreateRuns(t *testing.T) {
	t.Parallel()
	e := newEnvKnown(t)
	v, job := e.create(vms.CreateRequest{})
	// Pending: nothing to note, and nothing written.
	if err := e.Bootstrap(v.ID); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(e.eventLog(v.ID), "agent") {
		t.Errorf("a pending server noted its agent:\n%s", e.eventLog(v.ID))
	}
	// The agent bootstraps the instance before the create returns.
	hang := e.fake.HangNext()
	ran := make(chan error, 1)
	go func() { ran <- e.run(job) }()
	<-hang.Started
	if err := e.Bootstrap(v.ID); err != nil {
		t.Fatal(err)
	}
	e.wantState(v.ID, vms.StateProvisioning)
	// Another success of the same run notes nothing more.
	if err := e.Bootstrap(v.ID); err != nil {
		t.Fatal(err)
	}
	hang.Release()
	if err := <-ran; err != nil {
		t.Fatal(err)
	}
	e.wantState(v.ID, vms.StateRunning)
	if n := strings.Count(e.eventLog(v.ID), "succeeded while the create ran"); n != 1 {
		t.Errorf("noted %d times", n)
	}
	if log := e.eventLog(v.ID); !strings.Contains(log, "bootstrap the bootstrap succeeded while the create ran") {
		t.Errorf("progress log:\n%s", log)
	}

	// Unknown servers are ignored, and a server that can't be read is an
	// error.
	if err := e.svc.Bootstrapped(t.Context(), "nope", vms.Result{OK: true}); err != nil {
		t.Errorf("unknown server = %v", err)
	}
	e.exec(`ALTER TABLE vms RENAME TO vms_away`)
	if err := e.Bootstrap(v.ID); err == nil {
		t.Error("connected without a vms table")
	}
	e.exec(`ALTER TABLE vms_away RENAME TO vms`)
	w, _ := e.create(vms.CreateRequest{})
	e.exec(`UPDATE vms SET state = 'provisioning' WHERE id = ?`, w.ID)
	drop := e.fault("INSERT ON vm_events", "")
	if err := e.Bootstrap(w.ID); err == nil {
		t.Error("noted the agent without its progress log")
	}
	drop()
}

// onStart is the Fake, calling hook during each start.
type onStart struct {
	*providertest.Fake
	hook func()
}

func (o *onStart) Call(ctx context.Context, req providers.Request) (providers.Response, error) {
	if req.Mode == providers.ModeStart && o.hook != nil {
		o.hook()
	}
	return o.Fake.Call(ctx, req)
}

func TestStopWhileStarting(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		// stop is what happens to the server during the start's call.
		stop func(e *env, id string)
	}{
		{"stopping", func(e *env, id string) {
			if _, _, err := e.svc.Stop(e.ctx, id); err != nil {
				e.t.Fatal(err)
			}
		}},
		{"stopped", func(e *env, id string) {
			if _, _, err := e.svc.Stop(e.ctx, id); err != nil {
				e.t.Fatal(err)
			}
			e.exec(`UPDATE vms SET state = 'stopped' WHERE id = ?`, id)
			e.exec(`UPDATE jobs SET state = 'succeeded' WHERE vm_id = ? AND kind = ?`, id, vms.KindStop)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			p := &onStart{Fake: &providertest.Fake{Name: "fake"}}
			e := newEnvWith(t, p)
			v := e.running()
			_, stop, _ := e.svc.Stop(e.ctx, v.ID)
			e.runOK(stop)
			_, start, err := e.svc.Start(e.ctx, v.ID)
			if err != nil {
				t.Fatal(err)
			}
			p.hook = func() { tc.stop(e, v.ID) }
			e.runOK(start)
			p.hook = nil
			e.wantState(v.ID, vms.StateStopping)
			if log := e.eventLog(v.ID); !strings.Contains(log, "stopping it again") {
				t.Errorf("progress log:\n%s", log)
			}
			active, _ := e.queue.ActiveForVM(e.ctx, v.ID)
			if len(active) != 1 || active[0].Kind != vms.KindStop {
				t.Fatalf("active = %+v", active)
			}
			e.runOK(active[0])
			e.wantState(v.ID, vms.StateStopped)
		})
	}
}

func TestStopAgainFaults(t *testing.T) {
	t.Parallel()
	p := &onStart{Fake: &providertest.Fake{Name: "fake"}}
	e := newEnvWith(t, p)
	v := e.running()
	_, stop, _ := e.svc.Stop(e.ctx, v.ID)
	e.runOK(stop)
	_, start, _ := e.svc.Start(e.ctx, v.ID)
	p.hook = func() {
		if _, _, err := e.svc.Stop(e.ctx, v.ID); err != nil {
			t.Fatal(err)
		}
		e.exec(`UPDATE jobs SET state = 'succeeded' WHERE vm_id = ? AND kind = ?`, v.ID, vms.KindStop)
		e.exec(`CREATE TRIGGER fault BEFORE INSERT ON jobs BEGIN SELECT RAISE(ABORT, 'injected'); END`)
	}
	if err := e.run(start); err == nil {
		t.Fatal("the stop again was lost")
	}
}

// noList is the Fake without list.
type noList struct{ *providertest.Fake }

func (n noList) Call(ctx context.Context, req providers.Request) (providers.Response, error) {
	if req.Mode == providers.ModeList {
		return providers.Response{}, &providers.Error{Provider: "fake", Mode: req.Mode, Kind: providers.KindUnsupported,
			Err: providers.ErrUnsupported}
	}
	return n.Fake.Call(ctx, req)
}

func TestTerminateFindsAnUnrecordedInstance(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	v, job := e.create(vms.CreateRequest{})
	// The create made the instance but couldn't record it.
	drop := e.fault("UPDATE ON vms", "NEW.instance_id IS NOT OLD.instance_id")
	if err := e.run(job); err == nil {
		t.Fatal("recorded the instance")
	}
	drop()
	_, term, err := e.svc.Terminate(e.ctx, v.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := e.queue.Get(e.ctx, job.ID); got.State != jobs.StateCancelled {
		t.Errorf("the pending create is %s", got.State)
	}
	e.fake.FailNext(providers.ModeList, errors.New("no"))
	if err := e.run(term); err == nil {
		t.Fatal("list failure ignored")
	}
	e.runOK(term)
	e.wantState(v.ID, vms.StateTerminated)
	if log := e.eventLog(v.ID); !strings.Contains(log, "instance i-1 destroyed") {
		t.Errorf("progress log:\n%s", log)
	}
}

func TestAdoptFaults(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	v, job := e.create(vms.CreateRequest{})
	drop := e.fault("UPDATE ON vms", "NEW.instance_id IS NOT OLD.instance_id")
	if err := e.run(job); err == nil {
		t.Fatal("recorded the instance")
	}
	drop()
	for _, mode := range []providers.Mode{providers.ModeList, providers.ModeStatus} {
		e.fake.FailNext(mode, errors.New("no"))
		if err := e.run(job); err == nil {
			t.Errorf("%s failure ignored", mode)
		}
	}
	e.runOK(job)
	e.wantState(v.ID, vms.StateBootstrapping)
	if log := e.eventLog(v.ID); !strings.Contains(log, "instance i-1 found, made by an earlier attempt") {
		t.Errorf("progress log:\n%s", log)
	}
}

func TestProviderWithoutList(t *testing.T) {
	t.Parallel()
	e := newEnvWith(t, noList{&providertest.Fake{Name: "fake"}})
	v, job := e.create(vms.CreateRequest{})
	drop := e.fault("UPDATE ON vms", "NEW.instance_id IS NOT OLD.instance_id")
	if err := e.run(job); err == nil {
		t.Fatal("recorded the instance")
	}
	drop()
	// Without list the retry can't find the first instance, so it makes
	// another.
	e.runOK(job)
	got, _ := e.svc.Get(e.ctx, v.ID)
	if got.InstanceID != "i-2" {
		t.Errorf("instance = %q", got.InstanceID)
	}
	w, wjob := e.create(vms.CreateRequest{})
	e.exec(`UPDATE jobs SET state = 'cancelled' WHERE id = ?`, wjob.ID)
	_, term, _ := e.svc.Terminate(e.ctx, w.ID)
	e.runOK(term)
	e.wantState(w.ID, vms.StateTerminated)
}
