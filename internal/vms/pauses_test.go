package vms_test

import (
	"errors"
	"math"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/vms"
	"github.com/josegonzalez/tidepool/internal/vms/vmstest"
)

// pause pauses the server as ada, failing the test on an error.
func (e *env) pause(id string, req vms.PauseRequest) (vms.VM, *vms.Override) {
	e.t.Helper()
	if req.By == "" {
		req.By = vmstest.Ada
	}
	v, ov, err := e.svc.Pause(e.ctx, id, req)
	if err != nil {
		e.t.Fatal(err)
	}
	return v, ov
}

// timersOf returns the server's timers now.
func (e *env) timersOf(id string) vms.Timers {
	e.t.Helper()
	v, err := e.svc.Get(e.t.Context(), id)
	if err != nil {
		e.t.Fatal(err)
	}
	t, err := e.svc.TimersOf(e.t.Context(), v)
	if err != nil {
		e.t.Fatal(err)
	}
	return t
}

func wantInvalid(t *testing.T, err error, field string) {
	t.Helper()
	ie, ok := errors.AsType[*vms.InvalidError](err)
	if !ok || ie.Field != field {
		t.Fatalf("err = %v, want an invalid %s", err, field)
	}
}

func TestPauseHoldsIdle(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	v := e.running()
	e.until(40*time.Minute, v.ID)
	got, ov := e.pause(v.ID, vms.PauseRequest{Duration: 30 * time.Minute})
	if ov != nil {
		t.Errorf("override = %+v", ov)
	}
	p, ok := got.PauseAt(e.clock.Now())
	if !ok || p.SetByName != "ada" || !p.HoldsLifetime || p.Override || !p.ExpiresAt.Equal(e.clock.Now().Add(30*time.Minute)) {
		t.Fatalf("pause = %+v, %v", p, ok)
	}
	tm := e.timersOf(v.ID)
	if tm.Pause == nil || !tm.IdleAt.Equal(e.clock.Now().Add(50*time.Minute)) {
		t.Errorf("timers = %+v, want the idle action 50m from now", tm)
	}
	details, actor := e.lastAudit(v.ID, "vm.pause")
	if actor != "user" || details["duration"] != "30m" || details["holds_lifetime"] != true || details["replaced"] != false ||
		details["override"] != nil {
		t.Errorf("audited %v by %s", details, actor)
	}
	if action, summary, by := e.lastFeed(v.ID); action != "vm.pause" || summary != "paused for 30m" || by == nil {
		t.Errorf("feed = %s %q by %v", action, summary, by)
	}
	// The 20 minutes the idle timer had left run once the pause ends.
	if got := e.until(2*time.Hour, v.ID); got != 50*time.Minute {
		t.Fatalf("the idle action ran %s after the pause, want 50m", got)
	}
}

func TestUnpauseResumesWhereItWas(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	v := e.running()
	if _, err := e.svc.Unpause(e.ctx, v.ID, vmstest.Ada); !errors.Is(err, vms.ErrNotPaused) {
		t.Fatalf("unpause without a pause = %v", err)
	}
	e.until(40*time.Minute, v.ID)
	e.pause(v.ID, vms.PauseRequest{Duration: time.Hour})
	if e.until(10*time.Minute, v.ID) != -1 {
		t.Fatal("an action ran while paused")
	}
	got, err := e.svc.Unpause(e.ctx, v.ID, vmstest.Ada)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := got.PauseAt(e.clock.Now()); ok {
		t.Error("the pause is still in force")
	}
	if details, _ := e.lastAudit(v.ID, "vm.unpause"); details["set_by"] != "ada" || details["override"] != false {
		t.Errorf("audited %v", details)
	}
	if got := e.until(time.Hour, v.ID); got != 20*time.Minute {
		t.Fatalf("the idle action ran %s after the unpause, want 20m", got)
	}
}

func TestPauseHoldsLifetime(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name  string
		holds string
		want  time.Duration
	}{{"holds", "true", 2 * time.Hour}, {"idle only", "false", time.Hour}} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t)
			e.template("short", `{"provider": "fake", "image": "img", "size": "small", "regions": ["local"], "idle_timeout": "10h",
				"max_lifetime": "2h", "warnings": ["1m"], "pause": {"max": "1h", "holds_lifetime": `+tc.holds+`}}`)
			v, job := e.create(vms.CreateRequest{Template: "short"})
			e.runOK(job)
			if err := e.Bootstrap(v.ID); err != nil {
				t.Fatal(err)
			}
			e.until(time.Hour, v.ID)
			e.pause(v.ID, vms.PauseRequest{})
			if got := e.until(3*time.Hour, v.ID); got != tc.want {
				t.Fatalf("the lifetime action ran %s after the pause, want %s", got, tc.want)
			}
			if details, _ := e.lastAudit(v.ID, "vm.terminate"); details["reason"] != "lifetime" {
				t.Errorf("audited %v", details)
			}
		})
	}
}

func TestPauseLimits(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	v := e.running()
	now := e.clock.Now()
	_, _, err := e.svc.Pause(e.ctx, v.ID, vms.PauseRequest{By: vmstest.Ada, Duration: 25 * time.Hour})
	wantInvalid(t, err, "duration")
	_, _, err = e.svc.Pause(e.ctx, v.ID, vms.PauseRequest{By: vmstest.Ada, ExpiresAt: now.Add(-time.Minute)})
	wantInvalid(t, err, "expires_at")
	_, _, err = e.svc.Pause(e.ctx, v.ID, vms.PauseRequest{By: vmstest.Ada, ExpiresAt: now.Add(25 * time.Hour)})
	wantInvalid(t, err, "expires_at")
	// With neither, the pause lasts the template's longest pause.
	got, _ := e.pause(v.ID, vms.PauseRequest{})
	if p, _ := got.PauseAt(now); !p.ExpiresAt.Equal(now.Add(24 * time.Hour)) {
		t.Errorf("expires at %s, want a day from now", p.ExpiresAt)
	}
	// An admin may go past it, as an override, in place of the pause:
	// the pause in force goes on to the new expiry.
	got, ov := e.pause(v.ID, vms.PauseRequest{Duration: 48 * time.Hour, Admin: true})
	if ov == nil || ov.Limit() != "pause.max=1d" {
		t.Fatalf("override = %+v", ov)
	}
	if p, _ := got.PauseAt(now); !p.Override || len(got.Pauses) != 1 || !p.ExpiresAt.Equal(now.Add(48*time.Hour)) {
		t.Errorf("pauses = %+v", got.Pauses)
	}
	details, _ := e.lastAudit(v.ID, "vm.pause")
	if details["override"] != true || details["limit"] != "pause.max=1d" || details["replaced"] != true ||
		details["replaced_set_by"] != "ada" || details["replaced_override"] != false ||
		details["replaced_expires_at"] != now.Add(24*time.Hour).Format(time.RFC3339) {
		t.Errorf("audited %v", details)
	}
	// A pause past 100 years is refused, even for an admin.
	_, _, err = e.svc.Pause(e.ctx, v.ID, vms.PauseRequest{By: vmstest.Ada, Admin: true,
		ExpiresAt: time.Date(9999, 1, 1, 0, 0, 0, 0, time.UTC)})
	wantInvalid(t, err, "expires_at")
	if _, summary, _ := e.lastFeed(v.ID); summary != "paused for 2d (admin override)" {
		t.Errorf("feed = %q", summary)
	}
	if _, _, err := e.svc.Pause(e.ctx, "nope", vms.PauseRequest{}); !errors.Is(err, vms.ErrNotFound) {
		t.Errorf("pausing a missing server = %v", err)
	}
	if _, err := e.svc.Unpause(e.ctx, "nope", vmstest.Ada); !errors.Is(err, vms.ErrNotFound) {
		t.Errorf("unpausing a missing server = %v", err)
	}
	if _, _, err := e.svc.Terminate(e.ctx, v.ID); err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.svc.Pause(e.ctx, v.ID, vms.PauseRequest{}); !errors.Is(err, vms.ErrState) {
		t.Errorf("pausing a terminating server = %v", err)
	}
	if _, err := e.svc.Unpause(e.ctx, v.ID, vmstest.Ada); !errors.Is(err, vms.ErrState) {
		t.Errorf("unpausing a terminating server = %v", err)
	}
}

func TestPauseOff(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.template("locked", `{"provider": "fake", "image": "img", "size": "small", "regions": ["local"],
		"pause": {"allowed": false}, "extend": {"allowed": false}}`)
	v, job := e.create(vms.CreateRequest{Template: "locked"})
	if _, _, err := e.svc.Pause(e.ctx, v.ID, vms.PauseRequest{By: vmstest.Ada}); !errors.Is(err, vms.ErrPauseOff) {
		t.Fatalf("pause = %v", err)
	}
	if _, ov := e.pause(v.ID, vms.PauseRequest{Duration: time.Hour, Admin: true}); ov == nil || ov.Limit() != "pause.allowed=false" {
		t.Errorf("override = %+v", ov)
	}
	// With pausing off and no longest pause, an admin names how long.
	e.template("nomax", `{"provider": "fake", "image": "img", "size": "small", "regions": ["local"],
		"pause": {"allowed": false, "max": "off", "max_total": "off"}}`)
	nomax, _ := e.create(vms.CreateRequest{Template: "nomax"})
	_, _, err := e.svc.Pause(e.ctx, nomax.ID, vms.PauseRequest{By: vmstest.Ada, Admin: true})
	wantInvalid(t, err, "duration")
	if _, _, err := e.svc.Pause(e.ctx, nomax.ID, vms.PauseRequest{By: vmstest.Ada, ExpiresAt: e.clock.Now().Add(-time.Hour)}); !errors.Is(err, vms.ErrPauseOff) {
		t.Errorf("a past pause where pausing is off = %v, want pausing off first", err)
	}
	// A pending server's lifetime hasn't begun.
	if _, _, err := e.svc.Extend(e.ctx, v.ID, vms.ExtendRequest{Duration: time.Hour, By: vmstest.Ada}); !errors.Is(err, vms.ErrNoLifetime) {
		t.Fatalf("extending a pending server = %v", err)
	}
	e.runOK(job)
	if err := e.Bootstrap(v.ID); err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.svc.Extend(e.ctx, v.ID, vms.ExtendRequest{Duration: time.Hour, By: vmstest.Ada}); !errors.Is(err, vms.ErrExtendOff) {
		t.Fatalf("extend = %v", err)
	}
	_, ov, err := e.svc.Extend(e.ctx, v.ID, vms.ExtendRequest{Duration: time.Hour, By: vmstest.Ada, Admin: true})
	if err != nil || ov == nil || ov.Limit() != "extend.allowed=false" {
		t.Fatalf("admin extend = %+v, %v", ov, err)
	}
}

func TestCreatePaused(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	v, _ := e.create(vms.CreateRequest{Pause: 2 * time.Hour})
	if p, ok := v.PauseAt(e.clock.Now()); !ok || !p.ExpiresAt.Equal(e.clock.Now().Add(2*time.Hour)) {
		t.Fatalf("pause = %+v, %v", p, ok)
	}
	if _, _, err := e.svc.Create(e.ctx, e.ada, vms.CreateRequest{Pause: 25 * time.Hour}); err == nil {
		t.Fatal("a pause past the longest was taken")
	} else {
		wantInvalid(t, err, "pause")
	}
	got, err := e.svc.List(t.Context(), vms.Filter{})
	if err != nil || len(got) != 1 || len(got[0].Pauses) != 1 {
		t.Fatalf("list = %+v, %v", got, err)
	}
}

func TestExtend(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	v := e.running()
	before := e.timersOf(v.ID).LifetimeAt
	got, ov, err := e.svc.Extend(e.ctx, v.ID, vms.ExtendRequest{Duration: 2 * time.Hour, By: vmstest.Ada})
	if err != nil || ov != nil || got.LifetimeExtension != 2*time.Hour {
		t.Fatalf("extend = %+v, %+v, %v", got, ov, err)
	}
	tm := e.timersOf(v.ID)
	if !tm.LifetimeAt.Equal(before.Add(2*time.Hour)) || tm.LifetimeExtension != 2*time.Hour {
		t.Errorf("lifetime at %s, want %s", tm.LifetimeAt, before.Add(2*time.Hour))
	}
	details, _ := e.lastAudit(v.ID, "vm.extend")
	if details["duration"] != "2h" || details["total"] != "2h" || details["lifetime_ends_at"] != tm.LifetimeAt.Format(time.RFC3339) {
		t.Errorf("audited %v", details)
	}
	if action, summary, _ := e.lastFeed(v.ID); action != "vm.extend" || summary != "lifetime extended by 2h" {
		t.Errorf("feed = %s %q", action, summary)
	}
	// The extensions add up to at most a day.
	_, _, err = e.svc.Extend(e.ctx, v.ID, vms.ExtendRequest{Duration: 23 * time.Hour, By: vmstest.Ada})
	wantInvalid(t, err, "duration")
	_, _, err = e.svc.Extend(e.ctx, v.ID, vms.ExtendRequest{Duration: time.Millisecond, By: vmstest.Ada})
	wantInvalid(t, err, "duration")
	got, ov, err = e.svc.Extend(e.ctx, v.ID, vms.ExtendRequest{Duration: 23 * time.Hour, By: vmstest.Ada, Admin: true})
	if err != nil || ov == nil || ov.Limit() != "extend.max_total=1d" || got.LifetimeExtension != 25*time.Hour {
		t.Fatalf("admin extend = %+v, %+v, %v", got, ov, err)
	}
	if details, _ := e.lastAudit(v.ID, "vm.extend"); details["override"] != true || details["limit"] != "extend.max_total=1d" {
		t.Errorf("audited %v", details)
	}
	if _, summary, _ := e.lastFeed(v.ID); summary != "lifetime extended by 23h (admin override)" {
		t.Errorf("feed = %q", summary)
	}
	// Extensions never add up past 100 years, even for an admin, nor
	// wrap around.
	_, _, err = e.svc.Extend(e.ctx, v.ID, vms.ExtendRequest{Duration: 100 * 365 * 24 * time.Hour, By: vmstest.Ada, Admin: true})
	wantInvalid(t, err, "duration")
	_, _, err = e.svc.Extend(e.ctx, v.ID, vms.ExtendRequest{Duration: math.MaxInt64, By: vmstest.Ada, Admin: true})
	wantInvalid(t, err, "duration")
	if _, _, err := e.svc.Extend(e.ctx, "nope", vms.ExtendRequest{Duration: time.Hour}); !errors.Is(err, vms.ErrNotFound) {
		t.Errorf("extending a missing server = %v", err)
	}
	if _, _, err := e.svc.Terminate(e.ctx, v.ID); err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.svc.Extend(e.ctx, v.ID, vms.ExtendRequest{Duration: time.Hour}); !errors.Is(err, vms.ErrState) {
		t.Errorf("extending a terminating server = %v", err)
	}
}

func TestLifetimeStopEndsExtensions(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.template("short", `{"provider": "fake", "image": "img", "size": "small", "regions": ["local"], "idle_timeout": "10h",
		"max_lifetime": "2h", "lifetime_action": "stop", "warnings": ["1m"]}`)
	v, job := e.create(vms.CreateRequest{Template: "short"})
	e.runOK(job)
	if err := e.Bootstrap(v.ID); err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.svc.Extend(e.ctx, v.ID, vms.ExtendRequest{Duration: time.Hour, By: vmstest.Ada}); err != nil {
		t.Fatal(err)
	}
	if got := e.untilAfter(2*time.Hour+40*time.Minute, 4*time.Hour, v.ID); got != 3*time.Hour {
		t.Fatalf("the lifetime action ran after %s, want 3h", got)
	}
	got, _ := e.svc.Get(t.Context(), v.ID)
	if got.LifetimeExtension != 0 || !got.LifetimeStartedAt.IsZero() {
		t.Errorf("after a lifetime stop: extension %s, lifetime from %s", got.LifetimeExtension, got.LifetimeStartedAt)
	}
}

func TestPauseEnd(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	p := vms.Pause{CreatedAt: at, ExpiresAt: at.Add(time.Hour), RemovedAt: at.Add(2 * time.Hour)}
	if !p.End().Equal(p.ExpiresAt) {
		t.Errorf("end = %s, want the expiry", p.End())
	}
	p.RemovedAt = at.Add(time.Minute)
	if !p.End().Equal(p.RemovedAt) {
		t.Errorf("end = %s, want the removal", p.End())
	}
}
