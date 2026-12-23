package vms_test

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/events"
	"github.com/josegonzalez/tidepool/internal/jobs"
	"github.com/josegonzalez/tidepool/internal/vms"
	"github.com/josegonzalez/tidepool/internal/vms/vmstest"
)

// sentLog keeps the warnings a service sends, in order. The functions
// told of a warning are called within the timer check, so a test reads
// them once its check returns.
type sentLog struct {
	mu  sync.Mutex
	got []vms.Warning
}

// warnings collects the warnings svc sends.
func warnings(svc *vms.Service) *sentLog {
	l := &sentLog{}
	svc.OnWarning(func(_ context.Context, _ vms.VM, w vms.Warning) {
		l.mu.Lock()
		defer l.mu.Unlock()
		l.got = append(l.got, w)
	})
	return l
}

// nextWarning is the oldest warning sent that the test hasn't read.
func nextWarning(t *testing.T, l *sentLog) vms.Warning {
	t.Helper()
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.got) == 0 {
		t.Fatal("no warning")
	}
	w := l.got[0]
	l.got = l.got[1:]
	return w
}

// noWarning checks that no warning was sent that the test hasn't read.
func noWarning(t *testing.T, l *sentLog) {
	t.Helper()
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.got) > 0 {
		t.Fatalf("unexpected warnings %+v", l.got)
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
	// The control server is down past the action. The first warning
	// stands, so the action isn't put back again: it runs, with no last
	// warning saying "in 0 seconds".
	e.clock.Advance(30 * time.Minute)
	e.restart()
	got := warnings(e.svc)
	e.beat(v.ID, vms.Heartbeat{})
	if ran := e.check(); ran != 1 {
		t.Fatalf("%d actions ran, want the idle action", ran)
	}
	noWarning(t, got)
	if feed := e.feedWarnings(v.ID); len(feed) != 1 {
		t.Fatalf("feed = %q", feed)
	}
	e.wantState(v.ID, vms.StateStopping)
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
	// The new deadline gets its warnings again; the old one's are kept
	// until it passes.
	active := e.clock.Now()
	if after := e.until(time.Hour, v.ID); after != time.Hour {
		t.Fatalf("the action ran after %s, want 1h", after)
	}
	wantWarning(t, nextWarning(t, got), vms.ReasonIdle, vms.ActionStop, active.Add(time.Hour), active.Add(45*time.Minute))
	wantWarning(t, nextWarning(t, got), vms.ReasonIdle, vms.ActionStop, active.Add(time.Hour), active.Add(59*time.Minute))
	noWarning(t, got)
	e.check()
	if n := e.sentRows(v.ID); n != 0 {
		t.Fatalf("a stopping server keeps %d sent warnings", n)
	}
}

func TestWarningsPause(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	got := warnings(e.svc)
	v := e.running()
	start := v.RunningSince
	e.jump(45*time.Minute, v.ID)
	nextWarning(t, got)
	// A pause of 2h re-arms the idle warnings for 3h from the start,
	// and its own end, at 2h45m, is warned of.
	e.pause(v.ID, vms.PauseRequest{Duration: 2 * time.Hour})
	if ts := e.timersOf(v.ID); ts.Warning != nil {
		t.Fatalf("warning after the pause = %+v", ts.Warning)
	}
	e.jump(time.Hour+44*time.Minute, v.ID)
	noWarning(t, got)
	e.jump(time.Minute, v.ID)
	e.jump(14*time.Minute, v.ID)
	e.jump(time.Minute, v.ID)
	e.jump(14*time.Minute, v.ID)
	if after := e.until(time.Minute, v.ID); after != time.Minute {
		t.Fatalf("the action ran after %s, want 1m", after)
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
	e.jump(time.Hour+45*time.Minute, v.ID)
	wantWarning(t, nextWarning(t, got), vms.ReasonLifetime, vms.ActionTerminate, start.Add(2*time.Hour), start.Add(time.Hour+45*time.Minute))
	if _, _, err := e.svc.Extend(e.ctx, v.ID, vms.ExtendRequest{Duration: time.Hour, By: vmstest.Ada}); err != nil {
		t.Fatal(err)
	}
	if ts := e.timersOf(v.ID); ts.Warning != nil || !ts.LifetimeAt.Equal(start.Add(3*time.Hour)) {
		t.Fatalf("after extending: %+v, %+v", ts, ts.Warning)
	}
	// The idle action, due no earlier than the lifetime's, gets no
	// warnings of its own.
	e.jump(59*time.Minute, v.ID)
	noWarning(t, got)
	e.jump(time.Minute, v.ID)
	e.jump(14*time.Minute, v.ID)
	if after := e.until(time.Minute, v.ID); after != time.Minute {
		t.Fatalf("the action ran after %s, want 1m", after)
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

// jump moves the clock d on at once, the server's agent seen when id is
// given, and checks the timers, failing when an action runs: unlike
// until, which checks every heartbeat, it suits a test that knows when
// each warning is due.
func (e *env) jump(d time.Duration, id ...string) {
	e.t.Helper()
	e.clock.Advance(d)
	for _, v := range id {
		e.beat(v, vms.Heartbeat{})
	}
	if ran := e.check(); ran != 0 {
		e.t.Fatalf("%d actions ran", ran)
	}
}

// shortLife makes a running server of a template whose lifetime, 2h,
// ends before its idle timeout, 3h, and returns it.
func (e *env) shortLife() vms.VM {
	e.t.Helper()
	e.template("short-life", `{"provider": "fake", "image": "img", "size": "small", "regions": ["local"], "max_lifetime": "2h",
		"idle_timeout": "3h"}`)
	v, job := e.create(vms.CreateRequest{Template: "short-life"})
	e.runOK(job)
	if err := e.Bootstrap(v.ID); err != nil {
		e.t.Fatal(err)
	}
	v, _ = e.svc.Get(e.t.Context(), v.ID)
	return v
}

// TestWarningsShortExtensions: extensions shorter than the warning's
// lead, inside its window, add only their own length, and send no
// warning again.
func TestWarningsShortExtensions(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	got := warnings(e.svc)
	v := e.shortLife()
	start := v.RunningSince
	e.jump(time.Hour+45*time.Minute, v.ID)
	wantWarning(t, nextWarning(t, got), vms.ReasonLifetime, vms.ActionTerminate, start.Add(2*time.Hour), start.Add(time.Hour+45*time.Minute))
	for i := range 30 {
		if _, _, err := e.svc.Extend(e.ctx, v.ID, vms.ExtendRequest{Duration: time.Second, By: vmstest.Ada}); err != nil {
			t.Fatal(err)
		}
		e.check()
		ts := e.timersOf(v.ID)
		if at := start.Add(2*time.Hour + time.Duration(i+1)*time.Second); !ts.LifetimeAt.Equal(at) || ts.Warning == nil || !ts.Warning.At.Equal(at) {
			t.Fatalf("after %d extensions: lifetime at %s, warning %+v, want %s", i+1, ts.LifetimeAt, ts.Warning, at)
		}
	}
	noWarning(t, got)
	end := start.Add(2*time.Hour + 30*time.Second)
	if after := e.until(16*time.Minute, v.ID); after != 15*time.Minute+30*time.Second {
		t.Fatalf("the action ran after %s, want 15m30s", after)
	}
	wantWarning(t, nextWarning(t, got), vms.ReasonLifetime, vms.ActionTerminate, end, end.Add(-time.Minute))
	noWarning(t, got)
}

// TestWarningsShortPauses: pauses shorter than the warning's lead, inside
// its window, add only their own length.
func TestWarningsShortPauses(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	got := warnings(e.svc)
	v := e.running()
	start := v.RunningSince
	e.jump(45*time.Minute, v.ID)
	nextWarning(t, got)
	for range 30 {
		e.pause(v.ID, vms.PauseRequest{Duration: time.Second})
		e.check()
		e.clock.Advance(time.Second)
		e.check()
	}
	noWarning(t, got)
	ts := e.timersOf(v.ID)
	end := start.Add(time.Hour + 30*time.Second)
	if !ts.IdleAt.Equal(end) || ts.Warning == nil || !ts.Warning.At.Equal(end) {
		t.Fatalf("after the pauses: idle at %s, warning %+v, want %s", ts.IdleAt, ts.Warning, end)
	}
	// 45m30s have passed; the action runs at 1h0m30s.
	if after := e.until(15*time.Minute+30*time.Second, v.ID); after != 15*time.Minute {
		t.Fatalf("the action ran after %s, want 15m", after)
	}
	wantWarning(t, nextWarning(t, got), vms.ReasonIdle, vms.ActionStop, end, end.Add(-time.Minute))
	noWarning(t, got)
}

// TestWarningsPauseThenUnpause: a long pause removed soon after it was
// set, near the deadline, gives back no full lead: the deadline moves by
// the time the pause held it.
func TestWarningsPauseThenUnpause(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	got := warnings(e.svc)
	v := e.running()
	start := v.RunningSince
	e.jump(45*time.Minute, v.ID)
	e.jump(5*time.Minute, v.ID)
	nextWarning(t, got)
	e.pause(v.ID, vms.PauseRequest{Duration: 2 * time.Hour})
	e.check()
	if ts := e.timersOf(v.ID); ts.Warning != nil {
		t.Fatalf("warning while paused = %+v", ts.Warning)
	}
	e.clock.Advance(time.Minute)
	if _, err := e.svc.Unpause(e.ctx, v.ID, vmstest.Ada); err != nil {
		t.Fatal(err)
	}
	e.check()
	noWarning(t, got)
	end := start.Add(time.Hour + time.Minute)
	ts := e.timersOf(v.ID)
	if !ts.IdleAt.Equal(end) || ts.Warning == nil || !ts.Warning.At.Equal(end) {
		t.Fatalf("after the unpause: idle at %s, warning %+v, want %s", ts.IdleAt, ts.Warning, end)
	}
	if after := e.until(10*time.Minute, v.ID); after != 10*time.Minute {
		t.Fatalf("the action ran after %s, want 10m", after)
	}
	wantWarning(t, nextWarning(t, got), vms.ReasonIdle, vms.ActionStop, end, end.Add(-time.Minute))
	noWarning(t, got)
}

// TestWarningsRestartPastBoth: a control server down past both deadlines
// sends only the lifetime's warning, whose action runs first.
func TestWarningsRestartPastBoth(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.template("both", `{"provider": "fake", "image": "img", "size": "small", "regions": ["local"], "max_lifetime": "2h",
		"idle_timeout": "1h"}`)
	v, job := e.create(vms.CreateRequest{Template: "both"})
	e.runOK(job)
	if err := e.Bootstrap(v.ID); err != nil {
		t.Fatal(err)
	}
	e.clock.Advance(3 * time.Hour)
	e.restart()
	got := warnings(e.svc)
	e.beat(v.ID, vms.Heartbeat{})
	now := e.clock.Now()
	if ran := e.check(); ran != 0 {
		t.Fatal("an action ran before its warning")
	}
	wantWarning(t, nextWarning(t, got), vms.ReasonLifetime, vms.ActionTerminate, now.Add(15*time.Minute), now)
	noWarning(t, got)
	if after := e.until(15*time.Minute, v.ID); after != 15*time.Minute {
		t.Fatalf("the action ran after %s, want 15m", after)
	}
	wantWarning(t, nextWarning(t, got), vms.ReasonLifetime, vms.ActionTerminate, now.Add(15*time.Minute), now.Add(14*time.Minute))
	noWarning(t, got)
	e.wantState(v.ID, vms.StateTerminating)
}

// TestWarningsPauseCycle: a pause long enough to have a warning sent for
// its later deadline, removed at once, holds the lifetime only for the
// time it was in force: the warning of the later deadline doesn't hold
// the action past the deadline brought forward.
func TestWarningsPauseCycle(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	got := warnings(e.svc)
	v := e.shortLife()
	start := v.RunningSince
	e.jump(time.Hour+45*time.Minute, v.ID)
	e.jump(14*time.Minute, v.ID)
	e.jump(55*time.Second, v.ID)
	nextWarning(t, got)
	nextWarning(t, got)
	// 5s before the lifetime ends, a pause of 15m5s moves it 15m5s
	// later, and 10s on, its 15m warning goes out.
	e.pause(v.ID, vms.PauseRequest{Duration: 15*time.Minute + 5*time.Second})
	e.check()
	e.clock.Advance(10 * time.Second)
	e.check()
	wantWarning(t, nextWarning(t, got), vms.ReasonLifetime, vms.ActionTerminate, start.Add(2*time.Hour+15*time.Minute+5*time.Second), e.clock.Now())
	// The pause's own end, 15m on, is warned of too.
	wantWarning(t, nextWarning(t, got), vms.ReasonPause, "", start.Add(2*time.Hour+15*time.Minute), e.clock.Now())
	// Removing it brings the lifetime back to 10s past its end, the time
	// the pause held it, and the action runs then.
	if _, err := e.svc.Unpause(e.ctx, v.ID, vmstest.Ada); err != nil {
		t.Fatal(err)
	}
	if ran := e.check(); ran != 0 {
		t.Fatal("the action ran before its deadline")
	}
	// The last warning, whose time passed with the first deadline, says
	// so again.
	end := start.Add(2*time.Hour + 10*time.Second)
	wantWarning(t, nextWarning(t, got), vms.ReasonLifetime, vms.ActionTerminate, end, e.clock.Now())
	if ts := e.timersOf(v.ID); !ts.LifetimeAt.Equal(end) {
		t.Fatalf("lifetime at %s, want %s", ts.LifetimeAt, end)
	}
	e.clock.Advance(5 * time.Second)
	if ran := e.check(); ran != 1 {
		t.Fatalf("%d actions ran at the deadline, want 1", ran)
	}
	noWarning(t, got)
	e.wantState(v.ID, vms.StateTerminating)
}

// TestWarningsLongPauseRemoved: a 2h pause of the lifetime removed after
// a minute, in the warning window, moves the deadline by that minute.
func TestWarningsLongPauseRemoved(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	got := warnings(e.svc)
	v := e.shortLife()
	start := v.RunningSince
	e.jump(time.Hour+45*time.Minute, v.ID)
	e.jump(5*time.Minute, v.ID)
	nextWarning(t, got)
	e.pause(v.ID, vms.PauseRequest{Duration: 2 * time.Hour})
	e.check()
	e.clock.Advance(time.Minute)
	if _, err := e.svc.Unpause(e.ctx, v.ID, vmstest.Ada); err != nil {
		t.Fatal(err)
	}
	e.check()
	noWarning(t, got)
	end := start.Add(2*time.Hour + time.Minute)
	if ts := e.timersOf(v.ID); !ts.LifetimeAt.Equal(end) || ts.Warning == nil || !ts.Warning.At.Equal(end) {
		t.Fatalf("lifetime at %s, warning %+v, want %s", ts.LifetimeAt, ts.Warning, end)
	}
	if after := e.until(10*time.Minute, v.ID); after != 10*time.Minute {
		t.Fatalf("the action ran after %s, want 10m", after)
	}
	wantWarning(t, nextWarning(t, got), vms.ReasonLifetime, vms.ActionTerminate, end, end.Add(-time.Minute))
	noWarning(t, got)
}

// TestWarningsAgentBack: an idle deadline the offline grace held, which
// comes forward when the agent comes back, still waits for the warning
// sent for it.
func TestWarningsAgentBack(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	got := warnings(e.svc)
	v := e.running()
	start := v.RunningSince
	// No heartbeat comes: the idle action waits for the offline grace of
	// 6 hours, which is warned of.
	e.jump(5*time.Hour + 45*time.Minute)
	end := start.Add(6 * time.Hour)
	wantWarning(t, nextWarning(t, got), vms.ReasonIdle, vms.ActionStop, end, start.Add(5*time.Hour+45*time.Minute))
	// The agent comes back with no activity: the idle timeout passed long
	// ago, but the action still runs at the warned time.
	e.clock.Advance(5 * time.Minute)
	e.beat(v.ID, vms.Heartbeat{})
	if ran := e.check(); ran != 0 {
		t.Fatal("the action ran before the warned time")
	}
	noWarning(t, got)
	if ts := e.timersOf(v.ID); !ts.IdleAt.Equal(end) || ts.Warning == nil || !ts.Warning.At.Equal(end) {
		t.Fatalf("idle at %s, warning %+v, want %s", ts.IdleAt, ts.Warning, end)
	}
	if after := e.until(10*time.Minute, v.ID); after != 10*time.Minute {
		t.Fatalf("the action ran after %s, want 10m", after)
	}
	wantWarning(t, nextWarning(t, got), vms.ReasonIdle, vms.ActionStop, end, end.Add(-time.Minute))
	noWarning(t, got)
	if feed := e.feedWarnings(v.ID); len(feed) != 2 || feed[1] != "warning  stops for being idle in 1 minute" {
		t.Fatalf("feed = %q", feed)
	}
}
