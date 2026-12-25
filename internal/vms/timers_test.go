package vms_test

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/jobs"
	"github.com/josegonzalez/tidepool/internal/vms"
)

// beat sends the server's agent's heartbeat now, with no activity
// unless hb says so.
func (e *env) beat(id string, hb vms.Heartbeat) {
	e.t.Helper()
	if err := e.svc.Heartbeat(e.t.Context(), id, hb); err != nil {
		e.t.Fatal(err)
	}
}

// check runs the timers and returns how many actions ran.
func (e *env) check() int {
	e.t.Helper()
	n, _, err := e.svc.CheckTimers(e.t.Context())
	if err != nil {
		e.t.Fatal(err)
	}
	return n
}

// until advances the clock by d in steps of the heartbeat's interval,
// the agent of each server in beating sending a heartbeat without
// activity at each, and checks the timers after each step. It returns
// how long passed when the first action ran, or -1 when none did.
func (e *env) until(d time.Duration, beating ...string) time.Duration {
	e.t.Helper()
	for passed := time.Duration(0); passed < d; {
		step := min(vms.HeartbeatInterval, d-passed)
		e.clock.Advance(step)
		passed += step
		for _, id := range beating {
			e.beat(id, vms.Heartbeat{})
		}
		if e.check() > 0 {
			return passed
		}
	}
	return -1
}

// quietStep is how far untilAfter advances the clock between checks while
// no action is expected.
const quietStep = 10 * time.Minute

// untilAfter is until(d), but checks the timers only every quietStep for
// the first quiet of d, with a heartbeat before each check, and in
// heartbeat steps after that. Timers act on whatever is due when they're
// checked, so an action due during the quiet part still runs at the next
// check, and untilAfter returns how long had passed then, which is short
// of any action the caller expects after quiet. A heartbeat without
// activity only records that the agent was seen, which is what the
// timers read at each check, so the longer gaps between heartbeats
// change nothing. Callers end the quiet part before the first warning
// (15 minutes ahead by default) is due, so warnings still go out on
// time. Long waits take a fraction of the steps this way.
func (e *env) untilAfter(quiet, d time.Duration, beating ...string) time.Duration {
	e.t.Helper()
	if quiet > d {
		e.t.Fatalf("untilAfter: quiet %s is longer than %s", quiet, d)
	}
	for passed := time.Duration(0); passed < quiet; {
		step := min(quietStep, quiet-passed)
		e.clock.Advance(step)
		passed += step
		for _, id := range beating {
			e.beat(id, vms.Heartbeat{})
		}
		if e.check() > 0 {
			return passed
		}
	}
	got := e.until(d-quiet, beating...)
	if got < 0 {
		return got
	}
	return quiet + got
}

// lastAudit is the details of the server's last audit entry of action,
// and its actor's kind.
func (e *env) lastAudit(id, action string) (map[string]any, string) {
	e.t.Helper()
	var details, actor string
	if err := e.st.ReadDB().QueryRow(`SELECT coalesce(details, '{}'), actor_kind FROM audit_events WHERE target_id = ? AND action = ?
		ORDER BY id DESC LIMIT 1`, id, action).Scan(&details, &actor); err != nil {
		e.t.Fatalf("no %s audit entry: %v", action, err)
	}
	var m map[string]any
	_ = json.Unmarshal([]byte(details), &m)
	return m, actor
}

// lastFeed is the summary and actor of the server's last activity feed
// entry.
func (e *env) lastFeed(id string) (action, summary string, actor *string) {
	e.t.Helper()
	if err := e.st.ReadDB().QueryRow(`SELECT action, summary, actor_id FROM activity_events WHERE target_id = ?
		ORDER BY id DESC LIMIT 1`, id).Scan(&action, &summary, &actor); err != nil {
		e.t.Fatal(err)
	}
	return action, summary, actor
}

// pendingJob is the server's pending job.
func (e *env) pendingJob(id string) jobs.Job {
	e.t.Helper()
	active, err := e.queue.ActiveForVM(e.t.Context(), id)
	if err != nil || len(active) != 1 {
		e.t.Fatalf("active jobs = %+v, %v", active, err)
	}
	return active[0]
}

func TestIdleStops(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	v := e.running()
	// go-dev takes the defaults: idle for an hour stops the server.
	if got := e.untilAfter(40*time.Minute, 2*time.Hour, v.ID); got != time.Hour {
		t.Fatalf("the idle action ran after %s, want 1h", got)
	}
	e.wantState(v.ID, vms.StateStopping)
	details, actor := e.lastAudit(v.ID, "vm.stop")
	if actor != "system" || details["reason"] != "idle" || details["idle_timeout"] != "1h" {
		t.Errorf("audited %v by %s", details, actor)
	}
	if action, summary, by := e.lastFeed(v.ID); action != "vm.stopping" || summary != "stopping  idle for 1h" || by != nil {
		t.Errorf("feed = %s %q by %v", action, summary, by)
	}
	job := e.pendingJob(v.ID)
	if job.Kind != vms.KindStop {
		t.Fatalf("job = %+v", job)
	}
	e.runOK(job)
	e.wantState(v.ID, vms.StateStopped)
	// A stopped server's idle timer stops; its lifetime of a day goes on
	// and terminates it.
	got := e.untilAfter(22*time.Hour+40*time.Minute, 24*time.Hour, v.ID)
	if got != 23*time.Hour {
		t.Fatalf("the lifetime action ran %s after the stop, want 23h", got)
	}
	e.wantState(v.ID, vms.StateTerminating)
	if details, _ := e.lastAudit(v.ID, "vm.terminate"); details["reason"] != "lifetime" || details["max_lifetime"] != "1d" {
		t.Errorf("audited %v", details)
	}
	if _, summary, _ := e.lastFeed(v.ID); summary != "terminating  reached its lifetime of 1d" {
		t.Errorf("feed = %q", summary)
	}
	if job := e.pendingJob(v.ID); job.Kind != vms.KindTerminate {
		t.Fatalf("job = %+v", job)
	}
	if e.check() != 0 {
		t.Error("a terminating server's timers ran again")
	}
}

func TestIdleTerminates(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.template("short", `{"provider": "fake", "image": "img", "size": "small", "regions": ["local"], "idle_timeout": "30m",
		"idle_action": "terminate", "warnings": ["1m"]}`)
	v, job := e.create(vms.CreateRequest{Template: "short"})
	e.runOK(job)
	if err := e.Bootstrap(v.ID); err != nil {
		t.Fatal(err)
	}
	if got := e.until(time.Hour, v.ID); got != 30*time.Minute {
		t.Fatalf("the idle action ran after %s, want 30m", got)
	}
	e.wantState(v.ID, vms.StateTerminating)
	if job := e.pendingJob(v.ID); job.Kind != vms.KindTerminate {
		t.Fatalf("job = %+v", job)
	}
	// Terminating revokes the server's agent.
	if serial := e.AgentSerial(v.ID); serial != "" {
		t.Errorf("the agent's certificate %s is still live", serial)
	}
}

func TestHeartbeatActivityHoldsIdle(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	v := e.running()
	e.until(50*time.Minute, v.ID)
	e.clock.Advance(vms.HeartbeatInterval)
	e.beat(v.ID, vms.Heartbeat{Sessions: 1})
	// Idle for an hour from that heartbeat.
	if got := e.until(2*time.Hour, v.ID); got != time.Hour {
		t.Fatalf("the idle action ran %s after the last activity, want 1h", got)
	}
}

func TestHeartbeatInputCountsFromTheInput(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	v := e.running()
	e.until(20*time.Minute, v.ID)
	typed := e.clock.Now()
	// The input is reported by later heartbeats, as the terminal's time
	// stays put; idle counts an hour from the input itself.
	for range 4 {
		e.clock.Advance(vms.HeartbeatInterval)
		e.beat(v.ID, vms.Heartbeat{InputAt: typed})
		if e.check() != 0 {
			t.Fatal("an action ran right after input")
		}
	}
	if got := e.until(2*time.Hour, v.ID); got != time.Hour-2*time.Minute {
		t.Fatalf("the idle action ran %s after the last check, want 58m (an hour after the input)", got)
	}
}

func TestGatewaySessionsHoldIdle(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	v := e.running()
	e.until(10*time.Minute, v.ID)
	e.svc.SessionOpened(v.ID)
	// A session's opening is recorded at once.
	if got, _ := e.svc.Get(t.Context(), v.ID); !got.LastActivityAt.Equal(e.clock.Now()) {
		t.Errorf("last activity = %s right after a session opened, want now", got.LastActivityAt)
	}
	// Only the first open session writes; the checks keep it current.
	e.exec(`UPDATE vms SET last_activity_at = NULL WHERE id = ?`, v.ID)
	e.svc.SessionOpened(v.ID)
	if got, _ := e.svc.Get(t.Context(), v.ID); !got.LastActivityAt.IsZero() {
		t.Errorf("a second open session wrote the last activity %s", got.LastActivityAt)
	}
	// Open sessions keep the server active however long they last.
	if got := e.untilAfter(3*time.Hour, 3*time.Hour, v.ID); got != -1 {
		t.Fatalf("the idle action ran after %s with sessions open", got)
	}
	got, _ := e.svc.Get(t.Context(), v.ID)
	if !got.LastActivityAt.Equal(e.clock.Now()) {
		t.Errorf("last activity = %s, want now %s", got.LastActivityAt, e.clock.Now())
	}
	e.svc.SessionClosed(v.ID)
	e.svc.SessionClosed(v.ID)
	// A close beyond the opens counts nothing below none.
	e.svc.SessionClosed(v.ID)
	// Idle for an hour from when the last session closed.
	if got := e.until(2*time.Hour, v.ID); got != time.Hour {
		t.Fatalf("the idle action ran %s after the sessions closed, want 1h", got)
	}
}

func TestGatewayInputHoldsIdle(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	// Only input counts: an open session without any doesn't.
	e.template("input", `{"provider": "fake", "image": "img", "size": "small", "regions": ["local"], "activity_signals": ["input"]}`)
	v, job := e.create(vms.CreateRequest{Template: "input"})
	e.runOK(job)
	if err := e.Bootstrap(v.ID); err != nil {
		t.Fatal(err)
	}
	e.svc.SessionOpened(v.ID)
	e.until(30*time.Minute, v.ID)
	e.svc.SessionInput(v.ID)
	if got := e.until(2*time.Hour, v.ID); got != time.Hour {
		t.Fatalf("the idle action ran %s after the input, want 1h", got)
	}
	e.svc.SessionClosed(v.ID)
	// The server isn't running, so what the gateway saw of it is
	// forgotten at the next check.
	e.check()

	// With no signal enabled nothing holds the timer.
	e.template("none", `{"provider": "fake", "image": "img", "size": "small", "regions": ["local"], "activity_signals": []}`)
	w, job := e.create(vms.CreateRequest{Template: "none"})
	e.runOK(job)
	if err := e.Bootstrap(w.ID); err != nil {
		t.Fatal(err)
	}
	e.svc.SessionOpened(w.ID)
	e.svc.SessionInput(w.ID)
	if got := e.until(2*time.Hour, w.ID); got != time.Hour {
		t.Fatalf("the idle action ran after %s, want 1h", got)
	}
}

func TestLifetime(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.template("stopper", `{"provider": "fake", "image": "img", "size": "small", "regions": ["local"], "max_lifetime": "2h",
		"lifetime_action": "stop"}`)
	v, job := e.create(vms.CreateRequest{Template: "stopper"})
	e.runOK(job)
	if err := e.Bootstrap(v.ID); err != nil {
		t.Fatal(err)
	}
	// An open session doesn't hold the lifetime.
	e.svc.SessionOpened(v.ID)
	if got := e.untilAfter(time.Hour+40*time.Minute, 3*time.Hour, v.ID); got != 2*time.Hour {
		t.Fatalf("the lifetime action ran after %s, want 2h", got)
	}
	e.wantState(v.ID, vms.StateStopping)
	if details, actor := e.lastAudit(v.ID, "vm.stop"); details["reason"] != "lifetime" || actor != "system" {
		t.Errorf("audited %v by %s", details, actor)
	}
	e.svc.SessionClosed(v.ID)
	e.runOK(e.pendingJob(v.ID))
	got, _ := e.svc.Get(t.Context(), v.ID)
	if got.State != vms.StateStopped || !got.LifetimeStartedAt.IsZero() {
		t.Fatalf("after the lifetime stop: %s, lifetime from %s", got.State, got.LifetimeStartedAt)
	}
	// A stopped server whose lifetime action is stop is left.
	if got := e.untilAfter(5*time.Hour, 5*time.Hour, v.ID); got != -1 {
		t.Fatalf("an action ran on the stopped server after %s", got)
	}
	// The next start begins a new lifetime.
	_, job, err := e.svc.Start(e.ctx, v.ID)
	if err != nil {
		t.Fatal(err)
	}
	e.runOK(job)
	if err := e.Bootstrap(v.ID); err != nil {
		t.Fatal(err)
	}
	got, _ = e.svc.Get(t.Context(), v.ID)
	if !got.LifetimeStartedAt.Equal(e.clock.Now()) {
		t.Fatalf("lifetime from %s, want now", got.LifetimeStartedAt)
	}
	timers, err := e.svc.TimersOf(t.Context(), got)
	if err != nil {
		t.Fatal(err)
	}
	if !timers.LifetimeAt.Equal(e.clock.Now().Add(2*time.Hour)) || !timers.IdleAt.Equal(e.clock.Now().Add(time.Hour)) ||
		timers.Offline || timers.IdleAction != vms.ActionStop || timers.LifetimeAction != vms.ActionStop {
		t.Errorf("timers = %+v", timers)
	}

	// A user's stop keeps the lifetime: the server's first run began it.
	w, job := e.create(vms.CreateRequest{Template: "go-dev"})
	e.runOK(job)
	if err := e.Bootstrap(w.ID); err != nil {
		t.Fatal(err)
	}
	e.until(time.Hour-time.Minute, w.ID)
	if _, job, err := e.svc.Stop(e.ctx, w.ID); err != nil {
		t.Fatal(err)
	} else {
		e.runOK(job)
	}
	_, job, err = e.svc.Start(e.ctx, w.ID)
	if err != nil {
		t.Fatal(err)
	}
	e.runOK(job)
	if err := e.Bootstrap(w.ID); err != nil {
		t.Fatal(err)
	}
	got, _ = e.svc.Get(t.Context(), w.ID)
	if !got.LifetimeStartedAt.Equal(vmsStartOf(t, e, w.ID)) {
		t.Errorf("lifetime from %s, want the first run", got.LifetimeStartedAt)
	}
}

// vmsStartOf is when the server first became running, from its progress
// log.
func vmsStartOf(t *testing.T, e *env, id string) time.Time {
	t.Helper()
	evs, err := e.svc.Events(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	for _, ev := range evs {
		if ev.Kind == "state" && ev.Detail == "running" {
			return ev.At
		}
	}
	t.Fatal("never running")
	return time.Time{}
}

func TestOfflineGraceHoldsIdle(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	v := e.running()
	// No heartbeat comes: the idle action waits for the offline grace
	// of 6 hours from when the agent was last seen.
	if got := e.untilAfter(5*time.Hour+40*time.Minute, 7*time.Hour); got != 6*time.Hour {
		t.Fatalf("the idle action ran after %s, want 6h", got)
	}
	e.wantState(v.ID, vms.StateStopping)
}

func TestTimerActionRechecks(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	v := e.running()
	e.until(59*time.Minute, v.ID)
	e.clock.Advance(time.Minute)
	e.beat(v.ID, vms.Heartbeat{})
	// A session that opened between the check and the action holds it.
	e.svc.SessionOpened(v.ID)
	v, _ = e.svc.Get(t.Context(), v.ID)
	if ran, err := e.svc.TimerAction(t.Context(), v, vms.ReasonIdle); err != nil || ran {
		t.Fatalf("ran = %v, %v", ran, err)
	}
	e.svc.SessionClosed(v.ID)
	e.svc.SessionClosed(v.ID)
	// Another reason than the due one does nothing either.
	e.clock.Advance(time.Hour)
	e.beat(v.ID, vms.Heartbeat{})
	if ran, err := e.svc.TimerAction(t.Context(), v, vms.ReasonLifetime); err != nil || ran {
		t.Fatalf("ran = %v, %v", ran, err)
	}
	// A server that is gone fails.
	if _, err := e.svc.TimerAction(t.Context(), vms.VM{ID: "nope", TemplateID: v.TemplateID, TemplateVersion: v.TemplateVersion},
		vms.ReasonIdle); err == nil {
		t.Error("no error for a missing server")
	}
	e.wantState(v.ID, vms.StateRunning)
}

func TestTimersFaults(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	v := e.running()
	// The warnings are sent on time, so the action is due at the idle
	// timeout.
	if got := e.until(59*time.Minute+30*time.Second, v.ID); got != -1 {
		t.Fatalf("an action ran after %s", got)
	}
	e.clock.Advance(30 * time.Second)
	e.beat(v.ID, vms.Heartbeat{})
	// A failing action is logged, and doesn't hold up other servers'.
	for _, event := range []string{"INSERT ON audit_events", "INSERT ON activity_events", "INSERT ON jobs", "INSERT ON vm_events"} {
		drop := e.fault(event, "")
		if _, _, err := e.svc.CheckTimers(t.Context()); err != nil {
			t.Errorf("%s: %v", event, err)
		}
		drop()
		e.wantState(v.ID, vms.StateRunning)
	}
	if !strings.Contains(e.Logs.String(), "running a server's timer action") {
		t.Errorf("logs = %s", e.Logs.String())
	}
	// The activity flush failing fails the check.
	e.svc.SessionInput(v.ID)
	drop := e.fault("UPDATE ON vms", "")
	if _, _, err := e.svc.CheckTimers(t.Context()); err == nil {
		t.Error("UPDATE ON vms: no error")
	}
	drop()

	// A server whose template version can't be read is left, logged.
	e.exec(`UPDATE vms SET template_version = 99 WHERE id = ?`, v.ID)
	if n, next, err := e.svc.CheckTimers(t.Context()); err != nil || n != 0 || !next.IsZero() {
		t.Fatalf("check = %d, %s, %v", n, next, err)
	}
	// Its timers are none, as for a server whose template is gone.
	v.TemplateVersion = 99
	if tm, err := e.svc.TimersOf(t.Context(), v); err != nil || tm != (vms.Timers{}) {
		t.Errorf("timers of a missing version = %+v, %v", tm, err)
	}
	e.exec(`ALTER TABLE template_versions RENAME TO template_versions_away`)
	if _, err := e.svc.TimersOf(t.Context(), v); err == nil {
		t.Error("TimersOf read no template versions")
	}
	e.exec(`ALTER TABLE template_versions_away RENAME TO template_versions`)
	e.exec(`ALTER TABLE vms RENAME TO vms_away`)
	if _, _, err := e.svc.CheckTimers(t.Context()); err == nil {
		t.Error("no error without a vms table")
	}
	e.exec(`ALTER TABLE vms_away RENAME TO vms`)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, _, err := e.svc.CheckTimers(ctx); err == nil {
		t.Error("no error for a cancelled context")
	}
}

func TestRunTimers(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	v := e.running()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { e.svc.RunTimers(ctx); close(done) }()
	// The loop waits at most TimerWait, then until the idle timer, never
	// less than a second.
	for e.state(v.ID) == vms.StateRunning {
		if err := e.clock.BlockUntil(t.Context(), 1); err != nil {
			t.Fatal(err)
		}
		e.beat(v.ID, vms.Heartbeat{})
		e.clock.Advance(vms.TimerWait)
		if e.clock.Since(v.RunningSince) > 2*time.Hour {
			t.Fatal("the loop never stopped the server")
		}
	}
	if err := e.clock.BlockUntil(t.Context(), 1); err != nil {
		t.Fatal(err)
	}
	cancel()
	<-done
	e.wantState(v.ID, vms.StateStopping)
}

func TestStopForAndTerminateFor(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	v := e.running()
	got, job, err := e.svc.StopFor(e.ctx, v.ID, "quota")
	if err != nil || got.State != vms.StateStopping || job.Kind != vms.KindStop {
		t.Fatalf("StopFor = %+v, %+v, %v", got, job, err)
	}
	if details, actor := e.lastAudit(v.ID, "vm.stop"); details["reason"] != "quota" || actor != "system" {
		t.Errorf("audited %v by %s", details, actor)
	}
	if _, summary, by := e.lastFeed(v.ID); summary != "stopping  quota" || by != nil {
		t.Errorf("feed = %q by %v", summary, by)
	}
	if _, _, err := e.svc.StopFor(e.ctx, v.ID, "quota"); err != vms.ErrState {
		t.Errorf("stopping a stopping server = %v", err)
	}
	got, job, err = e.svc.TerminateFor(e.ctx, v.ID, "quota")
	if err != nil || got.State != vms.StateTerminating || job.Kind != vms.KindTerminate {
		t.Fatalf("TerminateFor = %+v, %+v, %v", got, job, err)
	}
	if details, _ := e.lastAudit(v.ID, "vm.terminate"); details["reason"] != "quota" {
		t.Errorf("audited %v", details)
	}
	if _, _, err := e.svc.TerminateFor(e.ctx, v.ID, "quota"); err != vms.ErrState {
		t.Errorf("terminating a terminating server = %v", err)
	}
	if _, _, err := e.svc.StopFor(e.ctx, "nope", "quota"); err != vms.ErrNotFound {
		t.Errorf("stopping a missing server = %v", err)
	}
}

func TestFlushActivity(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	v := e.running()
	e.clock.Advance(10 * time.Minute)
	typed := e.clock.Now().UTC()
	e.svc.SessionInput(v.ID)
	e.clock.Advance(time.Minute)
	if err := e.svc.FlushActivity(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got, _ := e.svc.Get(t.Context(), v.ID); !got.LastActivityAt.Equal(typed) {
		t.Fatalf("last activity = %s, want the input at %s", got.LastActivityAt, typed)
	}
	// A later time a heartbeat recorded meanwhile isn't moved back.
	later := e.clock.Now().Add(time.Hour).UTC()
	e.exec(`UPDATE vms SET last_activity_at = ? WHERE id = ?`, later, v.ID)
	e.svc.SessionInput(v.ID)
	if err := e.svc.FlushActivity(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got, _ := e.svc.Get(t.Context(), v.ID); !got.LastActivityAt.Equal(later) {
		t.Fatalf("last activity = %s, want %s kept", got.LastActivityAt, later)
	}

	// Failures: a write that fails, an unreadable template, no table.
	e.svc.SessionInput(v.ID)
	e.exec(`UPDATE vms SET last_activity_at = NULL WHERE id = ?`, v.ID)
	drop := e.fault("UPDATE ON vms", "")
	if err := e.svc.FlushActivity(t.Context()); err == nil {
		t.Error("UPDATE ON vms: no error")
	}
	// The opening of a session is still counted when its write fails.
	e.svc.SessionOpened(v.ID)
	drop()
	e.svc.SessionClosed(v.ID)
	e.exec(`UPDATE vms SET template_version = 99 WHERE id = ?`, v.ID)
	if err := e.svc.FlushActivity(t.Context()); err == nil {
		t.Error("no error for an unreadable template")
	}
	e.svc.SessionOpened(v.ID)
	e.svc.SessionClosed(v.ID)
	e.exec(`ALTER TABLE vms RENAME TO vms_away`)
	if err := e.svc.FlushActivity(t.Context()); err == nil {
		t.Error("no error without a vms table")
	}
	e.svc.SessionOpened(v.ID)
	e.exec(`ALTER TABLE vms_away RENAME TO vms`)
	// A session to a server that doesn't exist is only counted.
	e.svc.SessionOpened("nope")
}

func TestPreviewTrafficIsActivity(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.template("served", `{"provider": "fake", "image": "img", "size": "small", "regions": ["local"], "activity_signals": ["previews"]}`)
	v, job := e.create(vms.CreateRequest{Template: "served"})
	e.runOK(job)
	if err := e.Bootstrap(v.ID); err != nil {
		t.Fatal(err)
	}
	e.until(30*time.Minute, v.ID)
	e.svc.PreviewTraffic(v.ID)
	if got := e.until(2*time.Hour, v.ID); got != time.Hour {
		t.Fatalf("the idle action ran %s after the preview's traffic, want 1h", got)
	}

	// Without the signal a preview's traffic holds nothing.
	e.template("quiet", `{"provider": "fake", "image": "img", "size": "small", "regions": ["local"], "activity_signals": []}`)
	w, job := e.create(vms.CreateRequest{Template: "quiet"})
	e.runOK(job)
	if err := e.Bootstrap(w.ID); err != nil {
		t.Fatal(err)
	}
	e.until(30*time.Minute, w.ID)
	e.svc.PreviewTraffic(w.ID)
	if got := e.until(2*time.Hour, w.ID); got != 30*time.Minute {
		t.Fatalf("the idle action ran after %s more, want 30m", got)
	}
}
