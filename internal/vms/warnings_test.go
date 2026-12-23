package vms_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/events"
	"github.com/josegonzalez/tidepool/internal/jobs"
	"github.com/josegonzalez/tidepool/internal/vms"
	"github.com/josegonzalez/tidepool/internal/vms/vmstest"
)

// warnings collects the warnings svc sends.
func warnings(svc *vms.Service) chan vms.Warning {
	got := make(chan vms.Warning, 32)
	svc.OnWarning(func(_ context.Context, _ vms.VM, w vms.Warning) { got <- w })
	return got
}

// nextWarning is the next warning sent; the functions told of it run in
// goroutines of their own.
func nextWarning(t *testing.T, got chan vms.Warning) vms.Warning {
	t.Helper()
	select {
	case w := <-got:
		return w
	case <-time.After(10 * time.Second):
		t.Fatal("no warning")
	}
	return vms.Warning{}
}

// noWarning checks that no warning was sent.
func noWarning(t *testing.T, got chan vms.Warning) {
	t.Helper()
	select {
	case w := <-got:
		t.Fatalf("unexpected warning %+v", w)
	default:
	}
}

// feedWarnings are the summaries of the server's warning entries in the
// activity feed, oldest first.
func (e *env) feedWarnings(id string) []string {
	e.t.Helper()
	rows, err := e.st.ReadDB().Query(`SELECT summary FROM activity_events WHERE target_id = ? AND action = 'vm.warning' ORDER BY id`, id)
	if err != nil {
		e.t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var s string
		_ = rows.Scan(&s)
		out = append(out, s)
	}
	return out
}

// sentRows is how many sent warnings the database keeps for the server.
func (e *env) sentRows(id string) int {
	e.t.Helper()
	var n int
	if err := e.st.ReadDB().QueryRow(`SELECT count(*) FROM vm_warnings WHERE vm_id = ?`, id).Scan(&n); err != nil {
		e.t.Fatal(err)
	}
	return n
}

// restart replaces the env's service with a new one on the same
// database, as a restarted control server has.
func (e *env) restart() {
	e.t.Helper()
	svc, err := vms.New(e.t.Context(), vms.Options{Store: e.st, Recorder: e.Recorder, Feed: e.Feed,
		Queue: jobs.New(e.st, jobs.Options{Clock: e.clock}), Providers: e.Providers, Templates: e.tpls, Enroll: e.enroll,
		Config: func() *config.Config { return e.Config }, SSHCAKey: e.PKI.SSHCAPublicKey, Clock: e.clock})
	if err != nil {
		e.t.Fatal(err)
	}
	e.svc = svc
}

func wantWarning(t *testing.T, w vms.Warning, reason, action string, at, warned time.Time) {
	t.Helper()
	if w.Reason != reason || w.Action != action || !w.At.Equal(at) || !w.WarnedAt.Equal(warned) {
		t.Fatalf("warning = %+v, want %s %s at %s warned at %s", w, reason, action, at, warned)
	}
}

func TestWarningsBeforeIdle(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	got := warnings(e.svc)
	v := e.running()
	start := v.RunningSince
	if e.timersOf(v.ID).Warning != nil {
		t.Fatal("a warning before any was sent")
	}
	if after := e.until(45*time.Minute, v.ID); after != -1 {
		t.Fatalf("an action ran after %s", after)
	}
	wantWarning(t, nextWarning(t, got), vms.ReasonIdle, vms.ActionStop, start.Add(time.Hour), start.Add(45*time.Minute))
	ts := e.timersOf(v.ID)
	if ts.Warning == nil || !ts.Warning.At.Equal(start.Add(time.Hour)) || !ts.IdleAt.Equal(start.Add(time.Hour)) {
		t.Fatalf("timers after the first warning = %+v, %+v", ts, ts.Warning)
	}
	if after := e.until(15*time.Minute, v.ID); after != 15*time.Minute {
		t.Fatalf("the idle action ran %s after the first warning, want 15m", after)
	}
	wantWarning(t, nextWarning(t, got), vms.ReasonIdle, vms.ActionStop, start.Add(time.Hour), start.Add(59*time.Minute))
	noWarning(t, got)
	e.wantState(v.ID, vms.StateStopping)
	feed := e.feedWarnings(v.ID)
	if len(feed) != 2 || feed[0] != "warning  stops for being idle in 15 minutes" || feed[1] != "warning  stops for being idle in 1 minute" {
		t.Fatalf("feed = %q", feed)
	}
	// Warnings change nothing, so they aren't audited.
	var n int
	_ = e.st.ReadDB().QueryRow(`SELECT count(*) FROM audit_events WHERE action = 'vm.warning'`).Scan(&n)
	if n != 0 {
		t.Errorf("%d warning audit entries", n)
	}
	// A stopped server's warnings are dropped.
	e.check()
	if e.sentRows(v.ID) != 0 {
		t.Error("a stopping server keeps its sent warnings")
	}
}

func TestWarningsPutActionBack(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	got := warnings(e.svc)
	v := e.running()
	// The control server was down past the idle timeout: the first
	// warning goes out now, and the action waits its lead.
	e.clock.Advance(2 * time.Hour)
	e.beat(v.ID, vms.Heartbeat{})
	now := e.clock.Now()
	if ran := e.check(); ran != 0 {
		t.Fatalf("%d actions ran before their warnings", ran)
	}
	wantWarning(t, nextWarning(t, got), vms.ReasonIdle, vms.ActionStop, now.Add(15*time.Minute), now)
	if ts := e.timersOf(v.ID); !ts.IdleAt.Equal(now.Add(15 * time.Minute)) {
		t.Fatalf("idle at %s, want %s", ts.IdleAt, now.Add(15*time.Minute))
	}
	// A check again sends nothing more and runs nothing.
	if ran := e.check(); ran != 0 {
		t.Fatal("the action ran on a second check")
	}
	noWarning(t, got)
	if after := e.until(15*time.Minute, v.ID); after != 15*time.Minute {
		t.Fatalf("the action ran after %s, want 15m", after)
	}
	wantWarning(t, nextWarning(t, got), vms.ReasonIdle, vms.ActionStop, now.Add(15*time.Minute), now.Add(14*time.Minute))
	e.wantState(v.ID, vms.StateStopping)
}

func TestWarningsSurviveRestart(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	v := e.running()
	start := v.RunningSince
	if after := e.until(45*time.Minute, v.ID); after != -1 {
		t.Fatalf("an action ran after %s", after)
	}
	// A restarted control server doesn't send the first warning again.
	e.restart()
	got := warnings(e.svc)
	if after := e.until(15*time.Minute, v.ID); after != 15*time.Minute {
		t.Fatalf("the action ran after %s, want 15m", after)
	}
	wantWarning(t, nextWarning(t, got), vms.ReasonIdle, vms.ActionStop, start.Add(time.Hour), start.Add(59*time.Minute))
	noWarning(t, got)
}

func TestWarningsRestartAfterDeadline(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	v := e.running()
	if after := e.until(45*time.Minute, v.ID); after != -1 {
		t.Fatalf("an action ran after %s", after)
	}
	// The control server is down past the action: the last warning still
	// gets its full lead once it is back.
	e.clock.Advance(30 * time.Minute)
	e.restart()
	got := warnings(e.svc)
	e.beat(v.ID, vms.Heartbeat{})
	now := e.clock.Now()
	if ran := e.check(); ran != 0 {
		t.Fatal("the action ran before its last warning")
	}
	wantWarning(t, nextWarning(t, got), vms.ReasonIdle, vms.ActionStop, now.Add(time.Minute), now)
	if after := e.until(time.Minute, v.ID); after != time.Minute {
		t.Fatalf("the action ran after %s, want 1m", after)
	}
}

func TestWarningsRearmOnActivity(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	got := warnings(e.svc)
	v := e.running()
	if after := e.until(45*time.Minute, v.ID); after != -1 {
		t.Fatalf("an action ran after %s", after)
	}
	nextWarning(t, got)
	sub, err := e.svc.Hub().Subscribe(events.SubscribeOptions{Filter: func(ev events.Event) bool {
		id, ok := vms.StreamVM(ev)
		return ok && id == v.ID && ev.Type == vms.StreamWarning
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer sub.Close()
	// Activity moves the deadline: the warning is over, and published so.
	e.clock.Advance(30 * time.Second)
	e.beat(v.ID, vms.Heartbeat{Sessions: 1})
	e.check()
	select {
	case ev := <-sub.C():
		if we := ev.Data.(vms.WarningEvent); we.Warning != nil || we.OwnerID != vmstest.Ada {
			t.Fatalf("event = %+v", we)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("no warning event")
	}
	if ts := e.timersOf(v.ID); ts.Warning != nil {
		t.Fatalf("warning after activity = %+v", ts.Warning)
	}
	if e.sentRows(v.ID) != 0 {
		t.Fatal("the moved deadline's warnings are kept")
	}
	// The new deadline gets its warnings again.
	active := e.clock.Now()
	if after := e.until(time.Hour, v.ID); after != time.Hour {
		t.Fatalf("the action ran after %s, want 1h", after)
	}
	wantWarning(t, nextWarning(t, got), vms.ReasonIdle, vms.ActionStop, active.Add(time.Hour), active.Add(45*time.Minute))
	wantWarning(t, nextWarning(t, got), vms.ReasonIdle, vms.ActionStop, active.Add(time.Hour), active.Add(59*time.Minute))
}

func TestWarningsPause(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	got := warnings(e.svc)
	v := e.running()
	start := v.RunningSince
	if after := e.until(45*time.Minute, v.ID); after != -1 {
		t.Fatalf("an action ran after %s", after)
	}
	nextWarning(t, got)
	// A pause of 2h re-arms the idle warnings for 3h from the start,
	// and its own end, at 2h45m, is warned of.
	e.pause(v.ID, vms.PauseRequest{Duration: 2 * time.Hour})
	if ts := e.timersOf(v.ID); ts.Warning != nil {
		t.Fatalf("warning after the pause = %+v", ts.Warning)
	}
	if after := e.until(2*time.Hour+15*time.Minute, v.ID); after != 2*time.Hour+15*time.Minute {
		t.Fatalf("the action ran after %s, want 2h15m", after)
	}
	end := start.Add(2*time.Hour + 45*time.Minute)
	wantWarning(t, nextWarning(t, got), vms.ReasonPause, "", end, end.Add(-15*time.Minute))
	wantWarning(t, nextWarning(t, got), vms.ReasonPause, "", end, end.Add(-time.Minute))
	wantWarning(t, nextWarning(t, got), vms.ReasonIdle, vms.ActionStop, start.Add(3*time.Hour), start.Add(2*time.Hour+45*time.Minute))
	wantWarning(t, nextWarning(t, got), vms.ReasonIdle, vms.ActionStop, start.Add(3*time.Hour), start.Add(2*time.Hour+59*time.Minute))
	feed := e.feedWarnings(v.ID)
	if len(feed) != 5 || feed[1] != "warning  pause ends in 15 minutes" {
		t.Fatalf("feed = %q", feed)
	}
}

// TestWarningsPauseEndsPastIdle: a server whose idle timeout passed while
// a pause held it is warned before the pause ends, of the idle action,
// which runs as the pause ends.
func TestWarningsPauseEndsPastIdle(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	got := warnings(e.svc)
	v := e.running()
	if after := e.until(59*time.Minute+30*time.Second, v.ID); after != -1 {
		t.Fatalf("an action ran after %s", after)
	}
	nextWarning(t, got)
	nextWarning(t, got)
	// The provider is degraded, so the action waits, and a pause is set.
	e.degrade()
	e.clock.Advance(time.Hour)
	e.beat(v.ID, vms.Heartbeat{})
	e.check()
	pv, _ := e.pause(v.ID, vms.PauseRequest{Duration: time.Hour})
	e.svc.Probe(e.t.Context(), "fake")
	end := pv.Pauses[len(pv.Pauses)-1].ExpiresAt
	if after := e.until(time.Hour+time.Minute, v.ID); after != time.Hour {
		t.Fatalf("the action ran after %s, want 1h", after)
	}
	// The pause's end is the idle action's: only the idle warnings say
	// it.
	wantWarning(t, nextWarning(t, got), vms.ReasonIdle, vms.ActionStop, end, end.Add(-15*time.Minute))
	wantWarning(t, nextWarning(t, got), vms.ReasonIdle, vms.ActionStop, end, end.Add(-time.Minute))
	noWarning(t, got)
}

func TestWarningsShortPause(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	got := warnings(e.svc)
	v := e.running()
	e.until(10*time.Minute, v.ID)
	pv, _ := e.pause(v.ID, vms.PauseRequest{Duration: 10 * time.Minute})
	end := pv.Pauses[len(pv.Pauses)-1].ExpiresAt
	// A warning as long as the pause or longer isn't sent.
	e.until(10*time.Minute, v.ID)
	wantWarning(t, nextWarning(t, got), vms.ReasonPause, "", end, end.Add(-time.Minute))
	noWarning(t, got)
	if w := (vms.Warning{Reason: vms.ReasonPause, At: end}).Message("brave-otter", end.Add(-time.Minute)); w != "brave-otter's pause ends in 1 minute" {
		t.Errorf("message = %q", w)
	}
}

func TestWarningsExtend(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	got := warnings(e.svc)
	e.template("short-life", `{"provider": "fake", "image": "img", "size": "small", "regions": ["local"], "max_lifetime": "2h",
		"idle_timeout": "3h"}`)
	v, job := e.create(vms.CreateRequest{Template: "short-life"})
	e.runOK(job)
	if err := e.Bootstrap(v.ID); err != nil {
		t.Fatal(err)
	}
	v, _ = e.svc.Get(t.Context(), v.ID)
	start := v.RunningSince
	if after := e.until(time.Hour+45*time.Minute, v.ID); after != -1 {
		t.Fatalf("an action ran after %s", after)
	}
	wantWarning(t, nextWarning(t, got), vms.ReasonLifetime, vms.ActionTerminate, start.Add(2*time.Hour), start.Add(time.Hour+45*time.Minute))
	if _, _, err := e.svc.Extend(e.ctx, v.ID, vms.ExtendRequest{Duration: time.Hour, By: vmstest.Ada}); err != nil {
		t.Fatal(err)
	}
	if ts := e.timersOf(v.ID); ts.Warning != nil || !ts.LifetimeAt.Equal(start.Add(3*time.Hour)) {
		t.Fatalf("after extending: %+v, %+v", ts, ts.Warning)
	}
	// The idle action, due no earlier than the lifetime's, gets no
	// warnings of its own.
	if after := e.until(time.Hour+15*time.Minute, v.ID); after != time.Hour+15*time.Minute {
		t.Fatalf("the action ran after %s, want 1h15m", after)
	}
	wantWarning(t, nextWarning(t, got), vms.ReasonLifetime, vms.ActionTerminate, start.Add(3*time.Hour), start.Add(2*time.Hour+45*time.Minute))
	wantWarning(t, nextWarning(t, got), vms.ReasonLifetime, vms.ActionTerminate, start.Add(3*time.Hour), start.Add(2*time.Hour+59*time.Minute))
	noWarning(t, got)
	e.wantState(v.ID, vms.StateTerminating)
	if feed := e.feedWarnings(v.ID); len(feed) != 3 || feed[0] != "warning  terminates for reaching its lifetime in 15 minutes" {
		t.Fatalf("feed = %q", feed)
	}
}

func TestWarningsNoneConfigured(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	got := warnings(e.svc)
	e.template("quiet", `{"provider": "fake", "image": "img", "size": "small", "regions": ["local"], "warnings": []}`)
	v, job := e.create(vms.CreateRequest{Template: "quiet"})
	e.runOK(job)
	if err := e.Bootstrap(v.ID); err != nil {
		t.Fatal(err)
	}
	// With no warning times, the action runs at its time.
	if after := e.until(time.Hour, v.ID); after != time.Hour {
		t.Fatalf("the action ran after %s, want 1h", after)
	}
	noWarning(t, got)
}

func TestWarningsFaults(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	v := e.running()
	e.clock.Advance(2 * time.Hour)
	e.beat(v.ID, vms.Heartbeat{})
	// A warning that can't be recorded holds the action.
	drop := e.fault("INSERT ON vm_warnings", "")
	if ran := e.check(); ran != 0 {
		t.Fatal("the action ran without its warnings")
	}
	drop()
	e.wantState(v.ID, vms.StateRunning)
	if !strings.Contains(e.Logs.String(), "sending a server's warnings") {
		t.Error("the failure wasn't logged")
	}
	// Pruning that fails is logged, and the check goes on.
	if _, err := e.st.DB().Exec(`INSERT INTO vm_warnings (vm_id, reason, deadline, lead_seconds, sent_at) VALUES ('gone', 'idle', 1, 60, ?)`,
		e.clock.Now()); err != nil {
		t.Fatal(err)
	}
	drop = e.fault("DELETE ON vm_warnings", "")
	if ran := e.check(); ran != 0 {
		t.Fatal("the action ran without its warnings")
	}
	drop()
	if !strings.Contains(e.Logs.String(), "pruning sent warnings") {
		t.Error("the prune failure wasn't logged")
	}
}

func TestHumanize(t *testing.T) {
	t.Parallel()
	for d, want := range map[time.Duration]string{
		-time.Second: "0 seconds", time.Second: "1 second", 45 * time.Second: "45 seconds", 59*time.Second + 600*time.Millisecond: "1 minute",
		time.Minute: "1 minute", 15*time.Minute - time.Second: "15 minutes", time.Hour: "1 hour",
		2*time.Hour + 30*time.Minute: "2 hours 30 minutes", 25*time.Hour + time.Minute: "25 hours 1 minute",
	} {
		if got := vms.Humanize(d); got != want {
			t.Errorf("Humanize(%s) = %q, want %q", d, got, want)
		}
	}
	now := time.Now()
	w := vms.Warning{Reason: vms.ReasonIdle, Action: vms.ActionTerminate, At: now.Add(time.Minute)}
	if got := w.Message("brave-otter", now); got != "brave-otter terminates for being idle in 1 minute" {
		t.Errorf("message = %q", got)
	}
}
