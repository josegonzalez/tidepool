package vms_test

import (
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/vms"
	"github.com/josegonzalez/tidepool/internal/vms/vmstest"
)

// legacyTemplate makes a template and then stores spec as its version,
// as a version saved before the saving rules refused it would be.
func (e *env) legacyTemplate(name, spec string) {
	e.t.Helper()
	tpl := e.template(name, `{"provider": "fake", "image": "img", "size": "small", "regions": ["local"]}`)
	sp, err := config.ParseTemplateSpec([]byte(spec))
	if err != nil {
		e.t.Fatal(err)
	}
	e.exec(`UPDATE template_versions SET spec = ? WHERE template_id = ?`, string(sp), tpl.ID)
}

// wantExpires checks that the server's pause in force ends d from now.
func (e *env) wantExpires(v vms.VM, d time.Duration) {
	e.t.Helper()
	p, ok := v.PauseAt(e.clock.Now())
	if !ok || !p.ExpiresAt.Equal(e.clock.Now().Add(d)) {
		e.t.Fatalf("pause = %+v, %v; want one ending in %s", p, ok, d)
	}
}

func TestPauseNoDurationFitsTheLifetimeTotal(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	// A version saved before pause.max had to be within pause.max_total
	// still loads.
	e.legacyTemplate("legacy", `{"provider": "fake", "image": "img", "size": "small", "regions": ["local"], "idle_timeout": "10d",
		"max_lifetime": "10d", "pause": {"max": "2d", "max_total": "30h"}}`)
	v, job := e.create(vms.CreateRequest{Template: "legacy"})
	e.runOK(job)
	if err := e.Bootstrap(v.ID); err != nil {
		t.Fatal(err)
	}
	// A fresh lifetime leaves all of pause.max_total, less than pause.max.
	got, ov := e.pause(v.ID, vms.PauseRequest{})
	if ov != nil {
		t.Errorf("override = %+v", ov)
	}
	e.wantExpires(got, 30*time.Hour)
	e.clock.Advance(20 * time.Hour)
	// Renewing with no duration asks for the 10 hours left.
	got, _ = e.pause(v.ID, vms.PauseRequest{})
	e.wantExpires(got, 10*time.Hour)
	if details, _ := e.lastAudit(v.ID, "vm.pause"); details["duration"] != "10h" {
		t.Errorf("audit duration = %v", details["duration"])
	}
	// An explicit duration over what is left is still refused.
	_, _, err := e.svc.Pause(e.ctx, v.ID, vms.PauseRequest{By: vmstest.Ada, Duration: 11 * time.Hour})
	wantProblem(t, err, "duration", "is more than the 10h the template's pause.max_total of 30h leaves this lifetime")
	// Once nothing is left, no duration is refused too.
	e.clock.Advance(10 * time.Hour)
	_, _, err = e.svc.Pause(e.ctx, v.ID, vms.PauseRequest{By: vmstest.Ada})
	wantProblem(t, err, "duration", "is more than the 0s the template's pause.max_total of 30h leaves this lifetime")
	// An admin with no duration still asks for all of pause.max, as an
	// override.
	got, ov = e.pause(v.ID, vms.PauseRequest{Admin: true})
	if ov == nil || ov.Limit() != "pause.max_total=30h" {
		t.Fatalf("override = %+v", ov)
	}
	e.wantExpires(got, 48*time.Hour)
}

func TestPauseNoDurationFitsTheMonthTotal(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.legacyTemplate("legacy", `{"provider": "fake", "image": "img", "size": "small", "regions": ["local"],
		"pause": {"max": "2d", "max_total": "30h"}}`)
	// A pending server has no lifetime yet, so its pauses count against
	// the month alone.
	v, _ := e.create(vms.CreateRequest{Template: "legacy"})
	e.pause(v.ID, vms.PauseRequest{Duration: 20 * time.Hour})
	e.clock.Advance(20 * time.Hour)
	got, _ := e.pause(v.ID, vms.PauseRequest{})
	e.wantExpires(got, 10*time.Hour)
	e.clock.Advance(10 * time.Hour)
	_, _, err := e.svc.Pause(e.ctx, v.ID, vms.PauseRequest{By: vmstest.Ada})
	wantProblem(t, err, "duration", "is more than the 0s the template's pause.max_total of 30h leaves this month")
	// Near a month's end only the part before the next month counts
	// toward this one, so the 4 hours the month leaves don't shorten it.
	e.clock.Set(time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC))
	e.pause(v.ID, vms.PauseRequest{Duration: 26 * time.Hour})
	e.clock.Set(time.Date(2027, 1, 31, 20, 0, 0, 0, time.UTC))
	got, _ = e.pause(v.ID, vms.PauseRequest{})
	e.wantExpires(got, 30*time.Hour)
}
