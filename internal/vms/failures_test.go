package vms_test

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/jobs"
	"github.com/josegonzalez/tidepool/internal/providers"
	"github.com/josegonzalez/tidepool/internal/vms"
)

// degrade makes the Fake's provider degraded: three failed calls.
func (e *env) degrade() {
	e.t.Helper()
	for range providers.DefaultDegradeAfter {
		e.fake.FailNext(providers.ModeRegions, errors.New("down"))
		_, _ = e.Providers.Call(e.t.Context(), "fake", "", providers.Request{Mode: providers.ModeRegions})
	}
	if e.Providers.Health("fake") != providers.HealthDegraded {
		e.t.Fatal("the provider isn't degraded")
	}
}

// jobsOf returns the server's jobs of kind, oldest first.
func (e *env) jobsOf(id, kind string) []jobs.Job {
	e.t.Helper()
	rows, err := e.st.ReadDB().Query(`SELECT id FROM jobs WHERE vm_id = ? AND kind = ? ORDER BY created_at, rowid`, id, kind)
	if err != nil {
		e.t.Fatal(err)
	}
	var ids []string
	for rows.Next() {
		var jid string
		_ = rows.Scan(&jid)
		ids = append(ids, jid)
	}
	_ = rows.Close()
	var out []jobs.Job
	for _, jid := range ids {
		j, err := e.queue.Get(e.t.Context(), jid)
		if err != nil {
			e.t.Fatal(err)
		}
		out = append(out, j)
	}
	return out
}

// fail fails the running server through its stop's last attempt.
func (e *env) failStop(v vms.VM) {
	e.t.Helper()
	_, job, err := e.svc.Stop(e.ctx, v.ID)
	if err != nil {
		e.t.Fatal(err)
	}
	e.fake.FailNext(providers.ModeStop, errors.New("stuck"))
	job.Attempts = job.MaxAttempts
	if err := e.svc.RunJob(e.t.Context(), job); err == nil {
		e.t.Fatal("the stop succeeded")
	}
	e.wantState(v.ID, vms.StateFailed)
	// As the queue records it.
	e.exec(`UPDATE jobs SET state = 'failed' WHERE id = ?`, job.ID)
}

func TestFailedServerCleanup(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	v := e.running()
	e.failStop(v)
	cleanups := e.jobsOf(v.ID, vms.KindCleanup)
	if len(cleanups) != 1 || cleanups[0].MaxAttempts != 0 {
		t.Fatalf("cleanup jobs = %+v", cleanups)
	}
	e.runOK(cleanups[0])
	got, err := e.svc.Get(e.t.Context(), v.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.State != vms.StateFailed || got.InstanceID != "" || !strings.Contains(got.Error, "stop") {
		t.Fatalf("after cleanup: %+v", got)
	}
	resp, err := e.Providers.Call(e.t.Context(), "fake", "", providers.Request{Mode: providers.ModeStatus, InstanceID: v.InstanceID})
	if err != nil {
		t.Fatal(err)
	}
	var st providers.StatusResult
	_ = resp.Decode(&st)
	if st.State != providers.StateGone {
		t.Errorf("instance is %s, want gone", st.State)
	}
	details, actor := e.lastAudit(v.ID, "vm.cleanup")
	if actor != "system" || details["reason"] != "failed" {
		t.Errorf("audited %v by %s", details, actor)
	}
	if action, summary, _ := e.lastFeed(v.ID); action != "vm.cleanup" || summary != "instance destroyed  the server failed" {
		t.Errorf("feed = %s %q", action, summary)
	}
	if log := e.eventLog(v.ID); !strings.Contains(log, "instance "+v.InstanceID+" destroyed because the server failed") {
		t.Errorf("progress log = %s", log)
	}
	// Terminating it now has nothing to destroy.
	_, term, err := e.svc.Terminate(e.ctx, v.ID)
	if err != nil {
		t.Fatal(err)
	}
	e.runOK(term)
	e.wantState(v.ID, vms.StateTerminated)
}

func TestCleanupWithoutInstance(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	v, job := e.create(vms.CreateRequest{})
	e.fake.FailNext(providers.ModeCreate, errors.New("no capacity"))
	job.Attempts = job.MaxAttempts
	if err := e.svc.RunJob(e.t.Context(), job); err == nil {
		t.Fatal("the create succeeded")
	}
	e.wantState(v.ID, vms.StateFailed)
	e.exec(`UPDATE jobs SET state = 'failed' WHERE id = ?`, job.ID)
	e.runOK(e.jobsOf(v.ID, vms.KindCleanup)[0])
	if log := e.eventLog(v.ID); !strings.Contains(log, "no instance to destroy") {
		t.Errorf("progress log = %s", log)
	}
	if details, actor := e.lastAudit(v.ID, "vm.cleanup"); actor != "system" || fmt.Sprint(details["instances"]) != "[]" {
		t.Errorf("audited %v by %s", details, actor)
	}
}

func TestCleanupLeavesATerminatingServer(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	v := e.running()
	e.failStop(v)
	cleanup := e.jobsOf(v.ID, vms.KindCleanup)[0]
	if _, _, err := e.svc.Terminate(e.ctx, v.ID); err != nil {
		t.Fatal(err)
	}
	// Terminate cancelled it; were it to run, it leaves the server alone.
	if got, _ := e.queue.Get(e.t.Context(), cleanup.ID); got.State != jobs.StateCancelled {
		t.Errorf("cleanup = %s", got.State)
	}
	if err := e.svc.RunJob(e.t.Context(), cleanup); err != nil {
		t.Fatal(err)
	}
	e.wantState(v.ID, vms.StateTerminating)
}

func TestDegradedProviderHoldsJobs(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	v := e.running()
	e.degrade()
	// A user's stop is accepted, and its job waits for the provider.
	_, job, err := e.svc.Stop(e.ctx, v.ID)
	if err != nil {
		t.Fatal(err)
	}
	calls := len(e.fake.Calls())
	err = e.run(job)
	if name, ok := jobs.IsHold(err); !ok || name != "fake" {
		t.Fatalf("stop = %v, want held", err)
	}
	if len(e.fake.Calls()) != calls {
		t.Error("a held job called the provider")
	}
	if log := e.eventLog(v.ID); !strings.Contains(log, "waiting for the provider fake to recover before stopping the server") {
		t.Errorf("progress log = %s", log)
	}
	e.wantState(v.ID, vms.StateStopping)
	// A create is refused unless it asks to queue.
	if _, _, err := e.svc.Create(e.ctx, e.ada, vms.CreateRequest{}); !errors.Is(err, vms.ErrProviderDegraded) {
		t.Fatalf("create on a degraded provider = %v", err)
	}
	queued, create := e.create(vms.CreateRequest{Queue: true})
	if err := e.run(create); err == nil {
		t.Fatal("the queued create ran")
	}
	e.wantState(queued.ID, vms.StatePending)
	// The probe lists the provider, which recovers it.
	e.svc.Probe(e.t.Context(), "fake")
	if e.Providers.Health("fake") != providers.HealthHealthy {
		t.Fatal("the probe didn't recover the provider")
	}
	e.runOK(job)
	e.wantState(v.ID, vms.StateStopped)
	e.runOK(create)
	e.wantState(queued.ID, vms.StateBootstrapping)
}

func TestHeldJobsShowWaiting(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	v := e.running()
	e.degrade()
	_, job, err := e.svc.Stop(e.ctx, v.ID)
	if err != nil {
		t.Fatal(err)
	}
	// As the queue records a held attempt.
	e.exec(`UPDATE jobs SET held_by = 'fake' WHERE id = ?`, job.ID)
	got, _ := e.svc.Get(e.t.Context(), v.ID)
	if !got.WaitingForProvider {
		t.Error("not waiting for the provider")
	}
	// Recovery releases the held job at once.
	e.exec(`UPDATE jobs SET next_run_at = ? WHERE id = ?`, e.clock.Now().Add(time.Hour), job.ID)
	e.svc.ProviderHealthChanged(e.t.Context(), "fake", providers.HealthHealthy)
	if j, _ := e.queue.Get(e.t.Context(), job.ID); j.RunAt.After(e.clock.Now()) {
		t.Errorf("held job due %v", j.RunAt)
	}
	e.svc.ProviderHealthChanged(e.t.Context(), "fake", providers.HealthDegraded)
}

func TestProbeByStatus(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	v := e.running()
	e.degrade()
	e.fake.FailNext(providers.ModeList, &providers.Error{Provider: "fake", Mode: providers.ModeList,
		Kind: providers.KindUnsupported, Err: providers.ErrUnsupported})
	e.svc.Probe(e.t.Context(), "fake")
	if e.Providers.Health("fake") != providers.HealthHealthy {
		t.Fatal("the status probe didn't recover the provider")
	}
	calls := e.fake.Calls()
	if last := calls[len(calls)-1]; last.Mode != providers.ModeStatus || last.InstanceID != v.InstanceID {
		t.Errorf("probe = %+v", last)
	}
}

func TestProbeByCreate(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.degrade()
	unsupported := &providers.Error{Provider: "fake", Mode: providers.ModeList, Kind: providers.KindUnsupported,
		Err: providers.ErrUnsupported}
	e.fake.FailNext(providers.ModeList, unsupported)
	// No create waits: the probe has nothing to call.
	e.svc.Probe(e.t.Context(), "fake")
	v, create := e.create(vms.CreateRequest{Queue: true})
	e.exec(`UPDATE jobs SET held_by = 'fake', next_run_at = ? WHERE id = ?`, e.clock.Now().Add(time.Hour), create.ID)
	e.svc.Probe(e.t.Context(), "fake")
	if j, _ := e.queue.Get(e.t.Context(), create.ID); j.RunAt.After(e.clock.Now()) {
		t.Fatalf("the waiting create wasn't released as the probe: due %v", j.RunAt)
	}
	// A probe is out: another isn't released.
	e.svc.Probe(e.t.Context(), "fake")
	// The released create calls the provider although it is degraded.
	create.HeldBy = "fake"
	if err := e.run(create); err != nil {
		t.Fatal(err)
	}
	e.wantState(v.ID, vms.StateBootstrapping)
	if e.Providers.Health("fake") != providers.HealthHealthy {
		t.Error("the create's success didn't recover the provider")
	}
}

func TestDegradedMidJobHolds(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	v := e.running()
	_, job, err := e.svc.Terminate(e.ctx, v.ID)
	if err != nil {
		t.Fatal(err)
	}
	// The list call degrades it; the destroy is held.
	e.fake.FailNext(providers.ModeList, errors.New("a"), errors.New("b"), errors.New("c"))
	for range 2 {
		if err := e.run(job); err == nil {
			t.Fatal("terminate succeeded")
		}
	}
	err = e.run(job)
	if err == nil {
		t.Fatal("terminate succeeded")
	}
	err = e.run(job)
	if _, ok := jobs.IsHold(err); !ok {
		t.Fatalf("terminate of a degraded provider = %v", err)
	}
}

func TestBootstrapDeadline(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	v, job := e.create(vms.CreateRequest{})
	e.runOK(job)
	e.wantState(v.ID, vms.StateBootstrapping)
	check := func() {
		t.Helper()
		if err := e.svc.CheckFailures(e.t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	e.clock.Advance(vms.JoinWindow - time.Second)
	check()
	e.wantState(v.ID, vms.StateBootstrapping)
	e.clock.Advance(time.Second)
	check()
	e.wantState(v.ID, vms.StateFailed)
	if got, _ := e.svc.Get(e.t.Context(), v.ID); got.Error != "the agent didn't connect in time" {
		t.Errorf("error = %q", got.Error)
	}
	if details, actor := e.lastAudit(v.ID, "vm.fail"); actor != "system" || details["reason"] != vms.ReasonBootstrapDeadline ||
		details["error"] != "the agent didn't connect in time" {
		t.Errorf("audited %v by %s", details, actor)
	}
	if _, summary, _ := e.lastFeed(v.ID); summary != "failed: the agent didn't connect in time" {
		t.Errorf("feed = %q", summary)
	}
	if len(e.jobsOf(v.ID, vms.KindCleanup)) != 1 {
		t.Error("no cleanup")
	}

	// An agent that connected has the run's worst case.
	w, job := e.create(vms.CreateRequest{})
	e.runOK(job)
	if err := e.svc.AgentConnected(e.t.Context(), w.ID, "1.0"); err != nil {
		t.Fatal(err)
	}
	deadline := vms.BootstrapDeadline(e.tpl.Settings, true)
	e.clock.Advance(deadline - time.Second)
	check()
	e.wantState(w.ID, vms.StateBootstrapping)
	e.clock.Advance(time.Second)
	check()
	e.wantState(w.ID, vms.StateFailed)
	if got, _ := e.svc.Get(e.t.Context(), w.ID); got.Error != "the bootstrap didn't finish in time" {
		t.Errorf("error = %q", got.Error)
	}
}

func TestBootstrapDeadlineValues(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	set := e.tpl.Settings
	// 5 attempts from 15s: waits of 15s, 30s, 1m and 2m.
	waits := 225 * time.Second
	// The login shell's install is counted once (§7.9.2).
	want := vms.JoinWindow + time.Minute + 5*12*time.Minute + waits + 5*2*time.Minute + waits + 5*time.Minute +
		5*10*time.Minute + waits
	if got := vms.BootstrapDeadline(set, true); got != want {
		t.Errorf("deadline = %v, want %v", got, want)
	}
	set.SetupScript = "true"
	set.Retries.Attempts = 3
	set.Retries.InitialBackoff = set.Retries.InitialBackoff * 40 // 10m: the waits are capped
	steps := 3*12*time.Minute + 20*time.Minute + 3*2*time.Minute + 20*time.Minute + 3*30*time.Minute + 20*time.Minute +
		3*10*time.Minute + 20*time.Minute + 5*time.Minute
	if got := vms.BootstrapDeadline(set, true); got != vms.JoinWindow+time.Minute+steps {
		t.Errorf("deadline with a setup script = %v, want %v", got, vms.JoinWindow+time.Minute+steps)
	}
	// A volume home seed runs no home_seed step.
	set.HomeSeed.Mode = "volume"
	if got := vms.BootstrapDeadline(set, true); got != vms.JoinWindow+time.Minute+steps-3*10*time.Minute-20*time.Minute {
		t.Errorf("deadline without home_seed = %v", got)
	}
	if got := vms.BootstrapDeadline(set, false); got != vms.JoinWindow {
		t.Errorf("deadline before the agent = %v", got)
	}
}

func TestBootstrapDeadlineWaitsForJobs(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	v, _ := e.create(vms.CreateRequest{})
	e.exec(`UPDATE vms SET state = 'bootstrapping' WHERE id = ?`, v.ID)
	e.clock.Advance(time.Hour)
	if err := e.svc.CheckFailures(e.t.Context()); err != nil {
		t.Fatal(err)
	}
	// Its create job is still to run.
	e.wantState(v.ID, vms.StateBootstrapping)
}

func TestAgentMissing(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	v := e.running()
	check := func() {
		t.Helper()
		if err := e.svc.CheckFailures(e.t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	e.clock.Advance(90 * time.Second)
	check()
	if got, _ := e.svc.Get(e.t.Context(), v.ID); got.AgentMissing {
		t.Fatal("missing after 90 seconds")
	}
	e.clock.Advance(time.Second)
	check()
	got, _ := e.svc.Get(e.t.Context(), v.ID)
	if !got.AgentMissing {
		t.Fatal("not missing")
	}
	if _, actor := e.lastAudit(v.ID, "vm.agent_missing"); actor != "system" {
		t.Errorf("audited by %s", actor)
	}
	// Once only.
	check()
	if n := e.count(`SELECT count(*) FROM audit_events WHERE target_id = ? AND action = 'vm.agent_missing'`, v.ID); n != 1 {
		t.Errorf("audited %d times", n)
	}
	e.beat(v.ID, vms.Heartbeat{})
	if got, _ := e.svc.Get(e.t.Context(), v.ID); got.AgentMissing {
		t.Error("still missing after a heartbeat")
	}
	e.lastAudit(v.ID, "vm.agent_returned")
	// A tunnel opening clears it too.
	e.clock.Advance(2 * time.Minute)
	check()
	if err := e.svc.AgentConnected(e.t.Context(), v.ID, "1.0"); err != nil {
		t.Fatal(err)
	}
	if got, _ := e.svc.Get(e.t.Context(), v.ID); got.AgentMissing {
		t.Error("still missing after the tunnel opened")
	}
}

func TestAgentOfflineStop(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	v := e.running()
	check := func() {
		t.Helper()
		if err := e.svc.CheckFailures(e.t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	// go-dev's offline grace is 6 hours, its action stop.
	e.clock.Advance(6*time.Hour + vms.OfflineMargin - time.Second)
	check()
	if got := e.jobsOf(v.ID, vms.KindOfflineCheck); len(got) != 0 {
		t.Fatalf("checked early: %+v", got)
	}
	e.clock.Advance(time.Second)
	check()
	checks := e.jobsOf(v.ID, vms.KindOfflineCheck)
	if len(checks) != 1 {
		t.Fatalf("offline checks = %+v", checks)
	}
	// The instance still runs: nothing changes, and the next check waits.
	e.runOK(checks[0])
	e.wantState(v.ID, vms.StateRunning)
	check()
	if got := e.jobsOf(v.ID, vms.KindOfflineCheck); len(got) != 1 {
		t.Fatalf("checked again at once: %d", len(got))
	}
	// The agent powers it off.
	if _, err := e.Providers.Call(e.t.Context(), "fake", "vm:"+v.ID, providers.Request{Mode: providers.ModeStop,
		InstanceID: v.InstanceID}); err != nil {
		t.Fatal(err)
	}
	e.clock.Advance(vms.OfflineMargin)
	check()
	checks = e.jobsOf(v.ID, vms.KindOfflineCheck)
	e.runOK(checks[len(checks)-1])
	e.wantState(v.ID, vms.StateStopped)
	details, actor := e.lastAudit(v.ID, "vm.stop")
	if actor != "system" || details["reason"] != "agent_offline" || details["offline_grace"] != "6h" {
		t.Errorf("audited %v by %s", details, actor)
	}
	if _, summary, _ := e.lastFeed(v.ID); summary != "stopped  its agent was offline for 6h" {
		t.Errorf("feed = %q", summary)
	}
}

func TestAgentOfflineNone(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.template("stays", `{"provider": "fake", "image": "img", "size": "small", "regions": ["local"],
		"agent": {"offline_action": "none"}}`)
	v, job := e.create(vms.CreateRequest{Template: "stays"})
	e.runOK(job)
	if err := e.Bootstrap(v.ID); err != nil {
		t.Fatal(err)
	}
	e.clock.Advance(7 * time.Hour)
	if err := e.svc.CheckFailures(e.t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := e.jobsOf(v.ID, vms.KindOfflineCheck); len(got) != 0 {
		t.Fatalf("an offline action of none checked: %+v", got)
	}
}
