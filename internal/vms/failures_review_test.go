package vms_test

import (
	"errors"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/jobs"
	"github.com/josegonzalez/tidepool/internal/providers"
	"github.com/josegonzalez/tidepool/internal/vms"
)

// TestAgentMissingBeforeFirstBeat: an agent last seen before its server
// started running, which died before its first heartbeat since, is
// flagged missing, and its offline check follows.
func TestAgentMissingBeforeFirstBeat(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	v := e.running()
	e.exec(`UPDATE vms SET agent_last_seen_at = ? WHERE id = ?`, v.RunningSince.Add(-10*time.Second), v.ID)
	e.clock.Advance(10 * time.Minute)
	if err := e.svc.CheckFailures(e.t.Context()); err != nil {
		t.Fatal(err)
	}
	if got, _ := e.svc.Get(e.t.Context(), v.ID); !got.AgentMissing {
		t.Fatal("not missing")
	}
	details, _ := e.lastAudit(v.ID, "vm.agent_missing")
	if details["agent_last_seen_at"] != v.RunningSince.UTC().Format(time.RFC3339) {
		t.Errorf("audited %v", details)
	}
	// go-dev's offline grace is 6 hours, its action stop.
	e.clock.Advance(6*time.Hour + vms.OfflineMargin - 10*time.Minute)
	if err := e.svc.CheckFailures(e.t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := e.jobsOf(v.ID, vms.KindOfflineCheck); len(got) != 1 {
		t.Fatalf("offline checks = %d", len(got))
	}
}

// TestAgentMissingAfterRestart: a restarted server counts an agent
// missing from its start, not from the heartbeats it missed while down.
func TestAgentMissingAfterRestart(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	v := e.running()
	e.clock.Advance(time.Hour)
	conf := func() *config.Config { return *e.cfg }
	again, err := vms.New(t.Context(), vms.Options{Store: e.st, Recorder: e.Recorder, Feed: e.Feed,
		Queue: jobs.New(e.st, jobs.Options{Clock: e.clock}), Providers: e.Providers, Templates: e.tpls, Enroll: e.enroll,
		Quotas: e.Quotas, Config: conf, Clock: e.clock})
	if err != nil {
		t.Fatal(err)
	}
	check := func() bool {
		t.Helper()
		if err := again.CheckFailures(e.t.Context()); err != nil {
			t.Fatal(err)
		}
		got, _ := again.Get(e.t.Context(), v.ID)
		return got.AgentMissing
	}
	if check() {
		t.Fatal("missing at once after a restart")
	}
	e.clock.Advance(91 * time.Second)
	if !check() {
		t.Fatal("not missing three heartbeats after the restart")
	}
}

// unsupported is the Fake's answer for a mode it doesn't support.
var unsupported = &providers.Error{Provider: "fake", Mode: providers.ModeList, Kind: providers.KindUnsupported,
	Err: providers.ErrUnsupported}

// probeByCreate makes the Fake's provider degraded with no list mode and
// no instance, so its probe is a waiting create.
func (e *env) probeByCreate() {
	e.t.Helper()
	e.degrade()
	e.fake.FailNext(providers.ModeList, unsupported)
	e.svc.Probe(e.t.Context(), "fake")
}

// due reports whether the job is due now, and pushes it an hour out.
func (e *env) due(id string) bool {
	e.t.Helper()
	j, err := e.queue.Get(e.t.Context(), id)
	if err != nil {
		e.t.Fatal(err)
	}
	e.exec(`UPDATE jobs SET next_run_at = ? WHERE id = ?`, e.clock.Now().Add(time.Hour), id)
	return !j.RunAt.After(e.clock.Now())
}

// probeRun runs the create released as the probe at its last attempt,
// as the queue would see it, with its provider call failing.
func (e *env) probeRun(id string) error {
	e.t.Helper()
	if !e.due(id) {
		e.t.Fatalf("job %s wasn't released as the probe", id)
	}
	j, err := e.queue.Get(e.t.Context(), id)
	if err != nil {
		e.t.Fatal(err)
	}
	j.Attempts = j.MaxAttempts
	// Its retry's list isn't supported, so its create is the call.
	e.fake.FailNext(providers.ModeList, unsupported)
	e.fake.FailNext(providers.ModeCreate, errors.New("bad image"))
	return e.svc.RunJob(e.t.Context(), j)
}

// TestProbeCreateTries: a create released as the probe whose call fails
// waits again without spending an attempt for retries.attempts probe
// tries; its next failed probe counts, so it fails with its error and
// the next waiting create becomes the probe.
func TestProbeCreateTries(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.probeByCreate()
	v, create := e.create(vms.CreateRequest{Queue: true})
	if _, held := jobs.IsHold(e.run(create)); !held {
		t.Fatal("the queued create wasn't held")
	}
	e.due(create.ID)
	for i := range create.MaxAttempts {
		e.svc.Probe(e.t.Context(), "fake")
		if name, held := jobs.IsHold(e.probeRun(create.ID)); !held || name != "fake" {
			t.Fatalf("probe %d: the failed create wasn't held", i)
		}
		if st := e.state(v.ID); st == vms.StateFailed {
			t.Fatalf("probe %d failed the server", i)
		}
	}
	if n := e.count(`SELECT count(*) FROM audit_events WHERE target_id = ? AND action = 'vm.probe'`, v.ID); n != create.MaxAttempts {
		t.Errorf("probes audited %d times", n)
	}
	if n := e.count(`SELECT count(*) FROM audit_events WHERE target_id = ? AND action = 'vm.wait'`, v.ID); n != 1 {
		t.Errorf("hold audited %d times", n)
	}
	// Its tries are used up: the next failed probe fails it.
	e.svc.Probe(e.t.Context(), "fake")
	err := e.probeRun(create.ID)
	if _, held := jobs.IsHold(err); held || err == nil {
		t.Fatalf("a create past its probe tries = %v", err)
	}
	e.wantState(v.ID, vms.StateFailed)
	if got, _ := e.svc.Get(e.t.Context(), v.ID); got.Error != "provider fake: create: exited with status 0" {
		t.Errorf("error = %q", got.Error)
	}
	e.exec(`UPDATE jobs SET state = 'failed', held_by = NULL WHERE id = ?`, create.ID)
	// The next waiting create is the probe, and a success makes it.
	w, next := e.create(vms.CreateRequest{Queue: true})
	e.exec(`UPDATE jobs SET held_by = 'fake', next_run_at = ? WHERE id = ?`, e.clock.Now().Add(time.Hour), next.ID)
	e.svc.Probe(e.t.Context(), "fake")
	e.fake.FailNext(providers.ModeList, unsupported)
	e.runOK(next)
	e.wantState(w.ID, vms.StateBootstrapping)
}

// TestProbeCreatesAlternate: the waiting create probed least recently
// is the next probe, so two take turns.
func TestProbeCreatesAlternate(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.probeByCreate()
	_, first := e.create(vms.CreateRequest{Queue: true})
	_, second := e.create(vms.CreateRequest{Queue: true})
	e.exec(`UPDATE jobs SET held_by = 'fake', next_run_at = ? WHERE kind = ?`, e.clock.Now().Add(time.Hour), vms.KindCreate)
	for i, want := range []jobs.Job{first, second, first, second} {
		e.clock.Advance(time.Second)
		e.svc.Probe(e.t.Context(), "fake")
		other := second
		if want.ID == second.ID {
			other = first
		}
		if e.due(other.ID) {
			t.Fatalf("probe %d released the wrong create", i)
		}
		if _, held := jobs.IsHold(e.probeRun(want.ID)); !held {
			t.Fatalf("probe %d wasn't held", i)
		}
	}
}

// TestProbeMarkerDropped: a create released as the probe that never runs
// doesn't stop the provider being probed: it is dropped once it is no
// longer pending, or after two probe intervals.
func TestProbeMarkerDropped(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.probeByCreate()
	_, first := e.create(vms.CreateRequest{Queue: true})
	_, second := e.create(vms.CreateRequest{Queue: true})
	e.exec(`UPDATE jobs SET held_by = 'fake', next_run_at = ? WHERE kind = ?`, e.clock.Now().Add(time.Hour), vms.KindCreate)
	e.svc.Probe(e.t.Context(), "fake")
	if !e.due(first.ID) {
		t.Fatal("the oldest create wasn't released")
	}
	// Cancelled before it ran: the next probe releases another.
	e.exec(`UPDATE jobs SET state = 'cancelled' WHERE id = ?`, first.ID)
	e.svc.Probe(e.t.Context(), "fake")
	if !e.due(second.ID) {
		t.Fatal("the next create wasn't released")
	}
	// It never ran: the probe waits for it a while, then releases it
	// again.
	e.svc.Probe(e.t.Context(), "fake")
	if e.due(second.ID) {
		t.Fatal("released again at once")
	}
	e.clock.Advance(2 * vms.ProbeInterval)
	e.svc.Probe(e.t.Context(), "fake")
	if !e.due(second.ID) {
		t.Fatal("not released again after two probe intervals")
	}
}

// TestReleaseRecovered runs the jobs held for providers that aren't
// degraded, as after a restart, but not those of a degraded one.
func TestReleaseRecovered(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	v := e.running()
	job := e.enqueue(vms.KindStop, v.ID)
	e.exec(`UPDATE jobs SET held_by = 'fake', next_run_at = ? WHERE id = ?`, e.clock.Now().Add(time.Hour), job.ID)
	e.degrade()
	e.svc.ReleaseRecovered(e.t.Context())
	if e.due(job.ID) {
		t.Fatal("released while the provider is degraded")
	}
	e.svc.Probe(e.t.Context(), "fake")
	e.exec(`UPDATE jobs SET next_run_at = ? WHERE id = ?`, e.clock.Now().Add(time.Hour), job.ID)
	e.svc.ReleaseRecovered(e.t.Context())
	if !e.due(job.ID) {
		t.Fatal("not released once the provider is healthy")
	}
}

// TestOfflineCheckAfterRestart: a server whose agent went offline while
// the control server was down is checked soon after a restart, as its
// grace counts from when the agent was last seen.
func TestOfflineCheckAfterRestart(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	v := e.running()
	// go-dev's offline grace is 6 hours.
	e.clock.Advance(7 * time.Hour)
	conf := func() *config.Config { return *e.cfg }
	again, err := vms.New(t.Context(), vms.Options{Store: e.st, Recorder: e.Recorder, Feed: e.Feed,
		Queue: jobs.New(e.st, jobs.Options{Clock: e.clock}), Providers: e.Providers, Templates: e.tpls, Enroll: e.enroll,
		Quotas: e.Quotas, Config: conf, Clock: e.clock})
	if err != nil {
		t.Fatal(err)
	}
	e.clock.Advance(91 * time.Second)
	if err := again.CheckFailures(e.t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := e.jobsOf(v.ID, vms.KindOfflineCheck); len(got) != 1 {
		t.Fatalf("offline checks = %d", len(got))
	}
}
