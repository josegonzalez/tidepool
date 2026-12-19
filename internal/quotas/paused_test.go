package quotas_test

import (
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/vms"
	"github.com/josegonzalez/tidepool/internal/vms/vmstest"
)

// TestPausedTimeLeavesServerHours checks that the time a server spends
// paused doesn't count toward its owner's server hours, in its open
// period and in the ledger's, across the end of a month, while its cost
// accrues as usual.
func TestPausedTimeLeavesServerHours(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.Clock.Set(time.Date(2026, 12, 31, 20, 0, 0, 0, time.UTC))
	e.Fake.SetHourlyCents(10)
	v := e.running("a")
	e.Clock.Advance(time.Hour) // 21:00, an hour unpaused
	// Paused from 21:00 to 03:00 on January 1, across the month's end.
	_, _, err := e.Service.Pause(e.Ctx, v.ID, vms.PauseRequest{Duration: 6 * time.Hour, By: vmstest.Bob})
	e.check(err)
	e.Clock.Advance(2 * time.Hour) // 23:00
	u := e.usage(vmstest.Bob)
	if !near(u.VMHours, 1) || !near(u.CostCents, 30) {
		t.Errorf("December's usage while paused = %+v, want 1 hour and 30 cents", u)
	}
	e.Clock.Advance(5 * time.Hour) // 04:00 on January 1: paused until 03:00
	u = e.usage(vmstest.Bob)
	if !near(u.VMHours, 1) || !near(u.CostCents, 40) {
		t.Errorf("January's usage = %+v, want 1 hour and 40 cents", u)
	}
	// Closed into the ledger, split at the month's end, the same.
	e.stop(v.ID)
	if n := e.count(`SELECT count(*) FROM cost_ledger WHERE vm_id = ?`, v.ID); n != 2 {
		t.Errorf("%d ledger rows, want 2", n)
	}
	u = e.usage(vmstest.Bob)
	if !near(u.VMHours, 1) || !near(u.CostCents, 40) {
		t.Errorf("January's usage after the stop = %+v", u)
	}
	// A pause removed early stops counting when it is removed.
	_, job, err := e.Service.Start(e.Ctx, v.ID)
	e.check(err)
	e.RunOK(job)
	e.check(e.Bootstrap(v.ID))
	_, _, err = e.Service.Pause(e.Ctx, v.ID, vms.PauseRequest{Duration: 4 * time.Hour, By: vmstest.Bob})
	e.check(err)
	e.Clock.Advance(time.Hour)
	_, err = e.Service.Unpause(e.Ctx, v.ID, vmstest.Bob)
	e.check(err)
	e.Clock.Advance(time.Hour)
	u = e.usage(vmstest.Bob)
	if !near(u.VMHours, 2) || !near(u.CostCents, 60) {
		t.Errorf("usage after an early unpause = %+v, want 2 hours and 60 cents", u)
	}
}
