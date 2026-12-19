package vms_test

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/vms"
	"github.com/josegonzalez/tidepool/internal/vms/vmstest"
)

// wantProblem checks that err is an invalid field whose problem has
// want.
func wantProblem(t *testing.T, err error, field, want string) {
	t.Helper()
	wantInvalid(t, err, field)
	if ie, _ := errors.AsType[*vms.InvalidError](err); !strings.Contains(ie.Problem, want) {
		t.Errorf("problem = %q, want %q in it", ie.Problem, want)
	}
}

func TestPauseMaxTotalLifetime(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.template("capped", `{"provider": "fake", "image": "img", "size": "small", "regions": ["local"], "idle_timeout": "10d",
		"max_lifetime": "10d", "pause": {"max": "1d", "max_total": "30h"}}`)
	v, job := e.create(vms.CreateRequest{Template: "capped"})
	e.runOK(job)
	if err := e.Bootstrap(v.ID); err != nil {
		t.Fatal(err)
	}
	e.pause(v.ID, vms.PauseRequest{})
	e.clock.Advance(20 * time.Hour)
	// Renewing the pause counts the 20 hours it held: 10 are left.
	_, _, err := e.svc.Pause(e.ctx, v.ID, vms.PauseRequest{By: vmstest.Ada, Duration: 11 * time.Hour})
	wantProblem(t, err, "duration", "is more than the 10h the template's pause.max_total of 30h leaves this lifetime")
	e.pause(v.ID, vms.PauseRequest{Duration: 10 * time.Hour})
	got, ov := e.pause(v.ID, vms.PauseRequest{Duration: 12 * time.Hour, Admin: true})
	if ov == nil || ov.Limit() != "pause.max_total=30h" {
		t.Fatalf("override = %+v", ov)
	}
	if len(got.Pauses) != 1 {
		t.Errorf("pauses = %+v, want the one renewed", got.Pauses)
	}
	// In a later month the lifetime's pauses still count.
	e.clock.Set(time.Date(2027, 1, 2, 0, 0, 0, 0, time.UTC))
	if _, ov := e.pause(v.ID, vms.PauseRequest{Duration: time.Hour, Admin: true}); ov == nil || ov.Limit() != "pause.max_total=30h" {
		t.Errorf("override in the next month = %+v", ov)
	}
}

func TestPauseMaxTotalMonth(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.template("capped", `{"provider": "fake", "image": "img", "size": "small", "regions": ["local"],
		"pause": {"max": "1d", "max_total": "30h"}}`)
	// A pending server has no lifetime yet, so its pauses count against
	// the month alone.
	v, _ := e.create(vms.CreateRequest{Template: "capped"})
	e.pause(v.ID, vms.PauseRequest{})
	e.clock.Advance(20 * time.Hour)
	if _, err := e.svc.Unpause(e.ctx, v.ID, vmstest.Ada); err != nil {
		t.Fatal(err)
	}
	_, _, err := e.svc.Pause(e.ctx, v.ID, vms.PauseRequest{By: vmstest.Ada, Duration: 11 * time.Hour})
	wantProblem(t, err, "duration", "leaves this month")
	e.pause(v.ID, vms.PauseRequest{Duration: 10 * time.Hour})
	// The next month starts afresh, and a pause into the month after
	// counts only its part of this one.
	e.clock.Set(time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC))
	e.pause(v.ID, vms.PauseRequest{})
	e.clock.Set(time.Date(2027, 1, 31, 20, 0, 0, 0, time.UTC))
	e.pause(v.ID, vms.PauseRequest{Duration: 6 * time.Hour})
}

func TestPauseRenewsOnlyWithTheSameHold(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	v := e.running()
	e.pause(v.ID, vms.PauseRequest{Duration: time.Hour})
	// A pause in force that held the lifetime differently, as set under
	// an earlier template version, ends and a new one begins.
	e.exec(`UPDATE pauses SET holds_lifetime = 0 WHERE vm_id = ?`, v.ID)
	e.clock.Advance(time.Minute)
	got, _ := e.pause(v.ID, vms.PauseRequest{Duration: time.Hour})
	if len(got.Pauses) != 2 || !got.Pauses[0].RemovedAt.Equal(e.clock.Now()) || !got.Pauses[1].HoldsLifetime {
		t.Fatalf("pauses = %+v", got.Pauses)
	}
}

func TestPauseDeadlinesDontWrap(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.template("ages", `{"provider": "fake", "image": "img", "size": "small", "regions": ["local"], "idle_timeout": "200y",
		"max_lifetime": "200y"}`)
	v, job := e.create(vms.CreateRequest{Template: "ages"})
	e.runOK(job)
	if err := e.Bootstrap(v.ID); err != nil {
		t.Fatal(err)
	}
	e.pause(v.ID, vms.PauseRequest{Admin: true, ExpiresAt: e.clock.Now().Add(99 * 365 * 24 * time.Hour)})
	for range 3 {
		if _, _, err := e.svc.Extend(e.ctx, v.ID, vms.ExtendRequest{Duration: 30 * 365 * 24 * time.Hour, By: vmstest.Ada, Admin: true}); err != nil {
			t.Fatal(err)
		}
	}
	tm := e.timersOf(v.ID)
	now := e.clock.Now()
	if !tm.LifetimeAt.After(now) || !tm.IdleAt.After(now) {
		t.Fatalf("timers = %+v, want both deadlines ahead", tm)
	}
	if e.check() != 0 {
		t.Fatal("an action ran")
	}
}

func TestTimersWithoutTemplate(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	doomed := e.template("doomed", `{"provider": "fake", "image": "img", "size": "small", "regions": ["local"]}`)
	v, job := e.create(vms.CreateRequest{Template: "doomed"})
	e.runOK(job)
	if err := e.Bootstrap(v.ID); err != nil {
		t.Fatal(err)
	}
	e.pause(v.ID, vms.PauseRequest{Duration: time.Hour})
	_, job, err := e.svc.Terminate(e.ctx, v.ID)
	if err != nil {
		t.Fatal(err)
	}
	e.runOK(job)
	e.wantState(v.ID, vms.StateTerminated)
	if err := e.tpls.Delete(e.ctx, doomed.ID); err != nil {
		t.Fatal(err)
	}
	got, err := e.svc.Get(t.Context(), v.ID)
	if err != nil {
		t.Fatal(err)
	}
	if tm, err := e.svc.TimersOf(t.Context(), got); err != nil || tm != (vms.Timers{}) {
		t.Fatalf("timers of a terminated server = %+v, %v", tm, err)
	}
	// A live server whose template is gone has none either.
	live := e.running()
	e.exec(`UPDATE vms SET template_id = 'gone' WHERE id = ?`, live.ID)
	live, _ = e.svc.Get(t.Context(), live.ID)
	if tm, err := e.svc.TimersOf(t.Context(), live); err != nil || tm != (vms.Timers{}) {
		t.Fatalf("timers without a template = %+v, %v", tm, err)
	}
}

func TestPrunePauses(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	kept, gone := e.running(), e.running()
	e.clock.Advance(time.Minute)
	for _, id := range []string{kept.ID, gone.ID} {
		e.pause(id, vms.PauseRequest{Duration: time.Hour})
		if _, err := e.svc.Unpause(e.ctx, id, vmstest.Ada); err != nil {
			t.Fatal(err)
		}
	}
	_, job, err := e.svc.Terminate(e.ctx, gone.ID)
	if err != nil {
		t.Fatal(err)
	}
	e.runOK(job)
	// Still this month, both stay.
	e.check()
	if n := e.count(`SELECT count(*) FROM pauses`); n != 2 {
		t.Fatalf("%d pauses this month, want 2", n)
	}
	// In the next month the terminated server's pause goes, while the
	// running server's stays: it ended within its lifetime.
	e.clock.Set(time.Date(2027, 1, 2, 0, 0, 0, 0, time.UTC))
	e.beat(kept.ID, vms.Heartbeat{})
	e.check()
	if n := e.count(`SELECT count(*) FROM pauses WHERE vm_id = ?`, kept.ID); n != 1 {
		t.Errorf("%d pauses of the running server, want 1", n)
	}
	if n := e.count(`SELECT count(*) FROM pauses WHERE vm_id = ?`, gone.ID); n != 0 {
		t.Errorf("%d pauses of the terminated server, want 0", n)
	}
}

func TestPauseFaults(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	v := e.running()
	for _, event := range []string{"INSERT ON pauses", "INSERT ON audit_events", "INSERT ON activity_events", "INSERT ON vm_events"} {
		drop := e.fault(event, "")
		if _, _, err := e.svc.Pause(e.ctx, v.ID, vms.PauseRequest{By: vmstest.Ada, Duration: time.Hour}); err == nil {
			t.Errorf("pause with %s failing: no error", event)
		}
		drop()
	}
	e.pause(v.ID, vms.PauseRequest{Duration: time.Hour})
	for _, event := range []string{"UPDATE ON pauses", "INSERT ON audit_events", "INSERT ON activity_events", "INSERT ON vm_events"} {
		drop := e.fault(event, "")
		if _, err := e.svc.Unpause(e.ctx, v.ID, vmstest.Ada); err == nil {
			t.Errorf("unpause with %s failing: no error", event)
		}
		drop()
	}
	drop := e.fault("UPDATE ON pauses", "")
	if _, _, err := e.svc.Pause(e.ctx, v.ID, vms.PauseRequest{By: vmstest.Ada, Duration: time.Hour}); err == nil {
		t.Error("renewing with UPDATE ON pauses failing: no error")
	}
	drop()
	e.exec(`UPDATE pauses SET holds_lifetime = 0 WHERE vm_id = ?`, v.ID)
	drop = e.fault("UPDATE ON pauses", "")
	if _, _, err := e.svc.Pause(e.ctx, v.ID, vms.PauseRequest{By: vmstest.Ada, Duration: time.Hour}); err == nil {
		t.Error("replacing with UPDATE ON pauses failing: no error")
	}
	drop()
	for _, event := range []string{"UPDATE ON vms", "INSERT ON audit_events", "INSERT ON activity_events", "INSERT ON vm_events"} {
		drop := e.fault(event, "")
		if _, _, err := e.svc.Extend(e.ctx, v.ID, vms.ExtendRequest{By: vmstest.Ada, Duration: time.Hour}); err == nil {
			t.Errorf("extend with %s failing: no error", event)
		}
		drop()
	}
	if _, _, err := e.svc.Rules(t.Context(), v); err != nil {
		t.Fatal(err)
	}
	e.exec(`ALTER TABLE template_versions RENAME TO template_versions_away`)
	if _, _, err := e.svc.Pause(e.ctx, v.ID, vms.PauseRequest{By: vmstest.Ada}); err == nil {
		t.Error("pause without template versions: no error")
	}
	if _, _, err := e.svc.Extend(e.ctx, v.ID, vms.ExtendRequest{By: vmstest.Ada, Duration: time.Hour}); err == nil {
		t.Error("extend without template versions: no error")
	}
	if _, _, err := e.svc.Rules(t.Context(), v); err == nil {
		t.Error("rules without template versions: no error")
	}
	e.exec(`ALTER TABLE template_versions_away RENAME TO template_versions`)
}
