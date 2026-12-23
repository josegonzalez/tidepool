package vms_test

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/quotas"
	"github.com/josegonzalez/tidepool/internal/vms"
	"github.com/josegonzalez/tidepool/internal/vms/vmstest"
)

func (e *env) count(q string, args ...any) int {
	e.t.Helper()
	var n int
	if err := e.st.DB().QueryRow(q, args...).Scan(&n); err != nil {
		e.t.Fatal(err)
	}
	return n
}

func (e *env) cents(q string, args ...any) float64 {
	e.t.Helper()
	var c float64
	if err := e.st.DB().QueryRow(q, args...).Scan(&c); err != nil {
		e.t.Fatal(err)
	}
	return c
}

func TestCostLedger(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.clock.Set(time.Date(2026, 11, 30, 22, 0, 0, 0, time.UTC))
	e.fake.SetHourlyCents(10)
	v := e.running()
	if !v.Cost.Known || v.Cost.HourlyCents != 10 || v.Cost.MonthlyCents() != 7300 {
		t.Errorf("cost = %+v", v.Cost)
	}
	// Across the month's end, then stopped: two rows. Stopping still
	// accrues.
	e.clock.Advance(3 * time.Hour)
	_, job, err := e.svc.Stop(e.ctx, v.ID)
	if err != nil {
		t.Fatal(err)
	}
	e.runOK(job)
	if n := e.count(`SELECT count(*) FROM cost_ledger WHERE vm_id = ?`, v.ID); n != 2 {
		t.Errorf("%d rows across the month's end, want 2", n)
	}
	if c := e.cents(`SELECT sum(estimate_cents) FROM cost_ledger WHERE vm_id = ?`, v.ID); c != 30 {
		t.Errorf("%v cents, want 30", c)
	}
	// Stopped doesn't accrue.
	e.clock.Advance(time.Hour)

	// A start with a new rate closes the bootstrapping period at the old.
	e.fake.SetHourlyCents(20)
	_, job, err = e.svc.Start(e.ctx, v.ID)
	if err != nil {
		t.Fatal(err)
	}
	e.clock.Advance(time.Hour)
	e.runOK(job)
	e.clock.Advance(time.Hour)
	if err := e.Bootstrap(v.ID); err != nil {
		t.Fatal(err)
	}
	_, job, err = e.svc.Terminate(e.ctx, v.ID)
	if err != nil {
		t.Fatal(err)
	}
	if c := e.cents(`SELECT sum(estimate_cents) FROM cost_ledger WHERE vm_id = ?`, v.ID); c != 30+10+20 {
		t.Errorf("%v cents after the rate changed, want 60", c)
	}
	if c := e.cents(`SELECT hourly_cents FROM cost_ledger WHERE vm_id = ? ORDER BY period_start DESC LIMIT 1`, v.ID); c != 20 {
		t.Errorf("the last period's rate = %v, want 20", c)
	}
	e.runOK(job)
}

func TestCostLedgerUnknownRateAndPool(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	v := e.running()
	if v.Cost.Known {
		t.Errorf("cost without an estimate = %+v", v.Cost)
	}
	e.exec(`UPDATE vms SET pool_state = 'unclaimed' WHERE id = ?`, v.ID)
	e.clock.Advance(time.Hour)
	if _, _, err := e.svc.Terminate(e.ctx, v.ID); err != nil {
		t.Fatal(err)
	}
	if n := e.count(`SELECT count(*) FROM cost_ledger WHERE vm_id = ? AND billed_to = 'pool' AND hourly_cents IS NULL
		AND estimate_cents = 0`, v.ID); n != 1 {
		t.Errorf("%d pool rows without a rate, want 1", n)
	}
}

func TestCostLedgerFailures(t *testing.T) {
	t.Parallel()
	for _, c := range []struct{ name, fault string }{
		{"ledger", `CREATE TRIGGER fault BEFORE INSERT ON cost_ledger BEGIN SELECT RAISE(ABORT, 'injected'); END`},
		{"close", `CREATE TRIGGER fault BEFORE UPDATE OF accrued_at ON vms WHEN NEW.accrued_at IS NULL
			BEGIN SELECT RAISE(ABORT, 'injected'); END`},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t)
			v := e.running()
			e.clock.Advance(time.Hour)
			e.exec(c.fault)
			if _, _, err := e.svc.Terminate(e.ctx, v.ID); err == nil {
				t.Error("a terminate that couldn't close its period succeeded")
			}
			e.wantState(v.ID, vms.StateRunning)
		})
	}
	t.Run("open", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t)
		v, job := e.create(vms.CreateRequest{})
		e.runOK(job)
		_ = v
		e.exec(`CREATE TRIGGER fault BEFORE UPDATE OF accrued_at ON vms WHEN NEW.accrued_at IS NOT NULL
			BEGIN SELECT RAISE(ABORT, 'injected'); END`)
		e.fake.SetHourlyCents(5)
		// The create's job went to bootstrapping, which opened the
		// period; a start's open fails the same way. Make a second server
		// and check its create job fails.
		_, job2 := e.create(vms.CreateRequest{Name: "second"})
		if err := e.run(job2); err == nil {
			t.Error("a create that couldn't open its period succeeded")
		}
	})
	// The cost is advisory: a new rate that can't be recorded is logged,
	// and the start goes on with the old one.
	for i, fault := range []string{
		`CREATE TRIGGER fault BEFORE UPDATE OF cost_hourly_cents ON vms BEGIN SELECT RAISE(ABORT, 'injected'); END`,
		`CREATE TRIGGER fault BEFORE INSERT ON cost_ledger BEGIN SELECT RAISE(ABORT, 'injected'); END`,
		`CREATE TRIGGER fault BEFORE UPDATE OF accrued_at ON vms BEGIN SELECT RAISE(ABORT, 'injected'); END`,
		`ALTER TABLE vms RENAME COLUMN accrued_at TO opened_at`,
	} {
		t.Run(fmt.Sprintf("rate %d", i), func(t *testing.T) {
			t.Parallel()
			e := newEnv(t)
			e.fake.SetHourlyCents(5)
			v := e.running()
			e.clock.Advance(time.Hour)
			if _, _, err := e.svc.Stop(e.ctx, v.ID); err != nil {
				t.Fatal(err)
			}
			e.RunAll()
			e.fake.SetHourlyCents(6)
			_, job, err := e.svc.Start(e.ctx, v.ID)
			if err != nil {
				t.Fatal(err)
			}
			e.exec(fault)
			// The open period has a length to close.
			e.clock.Advance(time.Minute)
			if err := e.run(job); err != nil {
				t.Errorf("a start whose rate couldn't be kept failed: %v", err)
			}
			if !strings.Contains(e.Logs.String(), "vms: recording the provider's cost estimate") {
				t.Errorf("the failure wasn't logged: %q", e.Logs.String())
			}
		})
	}
}

func TestStopFor(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	v := e.running()
	got, job, err := e.svc.StopFor(e.ctx, v.ID, "quota")
	if err != nil || got.State != vms.StateStopping || job.ID == "" {
		t.Fatalf("StopFor() = %+v, %+v, %v", got, job, err)
	}
	if n := e.count(`SELECT count(*) FROM audit_events WHERE action = 'vm.stop' AND actor_kind = 'system' AND target_id = ?
		AND details LIKE '%"reason":"quota"%'`, v.ID); n != 1 {
		t.Errorf("%d vm.stop entries by the system for quota, want 1", n)
	}
	e.runOK(job)
	if _, _, err := e.svc.StopFor(e.ctx, v.ID, "quota"); !errors.Is(err, vms.ErrState) {
		t.Errorf("stopping a stopped server = %v", err)
	}
	// A failed entry fails the stop.
	w := e.running()
	e.exec(`CREATE TRIGGER fault BEFORE INSERT ON audit_events BEGIN SELECT RAISE(ABORT, 'injected'); END`)
	e.Recorder.Flush()
	if _, _, err := e.svc.StopFor(e.ctx, w.ID, "quota"); err == nil {
		t.Error("StopFor() succeeded without its entry")
	}
}

func TestStartRecordsQuotaWarnings(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.Config.Quotas.ConcurrentVMs.Limit = 1
	e.Config.Quotas.ConcurrentVMs.Action = quotas.ActionWarn
	v := e.running()
	if _, _, err := e.svc.Stop(e.ctx, v.ID); err != nil {
		t.Fatal(err)
	}
	e.RunAll()
	w, job := e.create(vms.CreateRequest{Name: "other"})
	e.runOK(job)
	_ = w
	got, _, err := e.svc.Start(e.ctx, v.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Warnings) != 1 || !strings.Contains(got.Warnings[0], "concurrent servers") {
		t.Errorf("warnings = %q", got.Warnings)
	}
	if n := e.count(`SELECT count(*) FROM activity_events WHERE action = 'quota.warn' AND owner_id = ?`, vmstest.Ada); n != 1 {
		t.Errorf("%d quota.warn activity entries, want 1", n)
	}
}

func TestOutOfRangeEstimateIsIgnored(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.fake.SetHourlyCents(5)
	v := e.running()
	e.clock.Advance(time.Hour)
	if _, _, err := e.svc.Stop(e.ctx, v.ID); err != nil {
		t.Fatal(err)
	}
	e.RunAll()
	// A provider's rate out of range counts as no estimate: the last
	// rate stays, and why is logged.
	e.fake.SetHourlyCents(-40)
	_, job, err := e.svc.Start(e.ctx, v.ID)
	if err != nil {
		t.Fatal(err)
	}
	e.runOK(job)
	if got, _ := e.svc.Get(e.ctx, v.ID); got.Cost.HourlyCents != 5 {
		t.Errorf("rate = %v, want the old 5", got.Cost.HourlyCents)
	}
	if !strings.Contains(e.Logs.String(), "ignoring the provider's cost estimate") || !strings.Contains(e.Logs.String(), "-40") {
		t.Errorf("logs = %q", e.Logs.String())
	}
}

func TestAdoptOpensACostPeriod(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	v, err := e.svc.Adopt(e.ctx, e.adoptReq("back"))
	if err != nil {
		t.Fatal(err)
	}
	if v.State != vms.StateBootstrapping {
		t.Fatalf("adopted as %s", v.State)
	}
	if n := e.count(`SELECT count(*) FROM vms WHERE id = ? AND accrued_at = ?`, v.ID, e.clock.Now()); n != 1 {
		t.Error("an adopted bootstrapping server has no open cost period")
	}
	e.clock.Advance(2 * time.Hour)
	if _, _, err := e.svc.Terminate(e.ctx, v.ID); err != nil {
		t.Fatal(err)
	}
	if n := e.count(`SELECT count(*) FROM cost_ledger WHERE vm_id = ?`, v.ID); n != 1 {
		t.Errorf("%d ledger rows for the adopted server, want 1", n)
	}
}
