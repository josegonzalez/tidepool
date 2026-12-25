package quotas_test

import (
	"context"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/logtest"
	"github.com/josegonzalez/tidepool/internal/quotas"
	"github.com/josegonzalez/tidepool/internal/vms"
	"github.com/josegonzalez/tidepool/internal/vms/vmstest"
)

func TestBadRowsFailReads(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	for _, c := range []struct{ name, q string }{
		{"ledger", `INSERT INTO cost_ledger (vm_id, period_start, period_end, estimate_cents, billed_to)
			VALUES ('v', 'garbage', '2026-12-17 13:00:00+00:00', 0, 'u2')`},
		{"open", `UPDATE vms SET accrued_at = 'garbage'`},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t)
			e.running("a")
			e.Clock.Advance(time.Hour)
			e.exec(c.q)
			if _, err := e.Quotas.Status(ctx, vmstest.Bob); err == nil {
				t.Error("Status() read a bad row")
			}
			if _, err := e.Quotas.TemplateCosts(ctx); err == nil {
				t.Error("TemplateCosts() read a bad row")
			}
		})
	}
}

func TestTemplateCostsAcrossTemplatesAndMonths(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.Clock.Set(time.Date(2026, 11, 30, 23, 0, 0, 0, time.UTC))
	e.running("a")
	tpl := e.CreateTemplate("alpha", `{"provider": "fake", "image": "x", "size": "small", "regions": ["local"]}`)
	v, job, err := e.Service.Create(e.Ctx, e.creator(vmstest.Bob, "bob"), vms.CreateRequest{Name: "b", Template: tpl.Name})
	e.check(err)
	e.RunOK(job)
	e.check(e.Bootstrap(v.ID))
	e.Clock.Set(time.Date(2026, 12, 1, 2, 0, 0, 0, time.UTC))
	costs, err := e.Quotas.TemplateCosts(context.Background())
	e.check(err)
	// go-dev's server counts from the month's start, alpha's since it
	// was made.
	if len(costs) != 2 || costs[0].TemplateName != "alpha" || !near(costs[0].Hours, 2) || !near(costs[1].Hours, 2) {
		t.Errorf("TemplateCosts() = %+v", costs)
	}
	e.exec(`ALTER TABLE templates RENAME TO tpls`)
	if _, err := e.Quotas.Overview(context.Background()); err == nil {
		t.Error("Overview() read without templates")
	}
}

func TestNewDefaultsAndRunLogsFailures(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	if s := quotas.New(quotas.Options{Store: e.Store, Config: func() *config.Config { return e.Config }}); s == nil {
		t.Fatal("New() = nil")
	}
	var logs logtest.Buffer
	s := quotas.New(quotas.Options{Store: e.Store, Recorder: e.Recorder, Feed: e.Feed, Clock: e.Clock,
		Config: func() *config.Config { return e.Config }, Logger: slog.New(slog.NewTextHandler(&logs, nil))})
	e.running("a")
	e.exec(`DROP TABLE quotas`)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { s.Run(ctx); close(done) }()
	e.check(e.Clock.BlockUntil(t.Context(), 1))
	e.Clock.Advance(quotas.SweepInterval)
	if err := logs.WaitFor(t.Context(), "quotas: sweeping"); err != nil {
		t.Errorf("the failed sweep wasn't logged: %v", err)
	}
	cancel()
	<-done
}

// TestReadFailures breaks a table each quotas read relies on and checks
// the failure comes back rather than a wrong answer.
func TestReadFailures(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	for _, c := range []struct {
		name   string
		break_ string
		call   func(e *env) error
	}{
		{"effective", `DROP TABLE quotas`, func(e *env) error { _, err := e.Quotas.Status(ctx, vmstest.Bob); return err }},
		{"count", `ALTER TABLE vms DROP COLUMN is_job`, func(e *env) error { _, err := e.Quotas.Status(ctx, vmstest.Bob); return err }},
		{"ledger", `DROP TABLE cost_ledger`, func(e *env) error { _, err := e.Quotas.Status(ctx, vmstest.Bob); return err }},
		{"open", `ALTER TABLE vms DROP COLUMN cost_hourly_cents`, func(e *env) error {
			_, err := e.Quotas.Status(ctx, vmstest.Bob)
			return err
		}},
		{"users", `ALTER TABLE users RENAME TO people`, func(e *env) error { _, err := e.Quotas.Statuses(ctx); return err }},
		{"status of users", `DROP TABLE quotas`, func(e *env) error { _, err := e.Quotas.Statuses(ctx); return err }},
		{"overrides", `DROP TABLE quotas`, func(e *env) error { _, err := e.Quotas.Overrides(ctx); return err }},
		{"overview overrides", `DROP TABLE quotas`, func(e *env) error { _, err := e.Quotas.Overview(ctx); return err }},
		{"overview users", `ALTER TABLE users RENAME TO people`, func(e *env) error { _, err := e.Quotas.Overview(ctx); return err }},
		{"overview templates", `DROP TABLE cost_ledger`, func(e *env) error {
			// Statuses reads the ledger too; Overview fails on either.
			_, err := e.Quotas.Overview(ctx)
			return err
		}},
		{"template ledger", `DROP TABLE cost_ledger`, func(e *env) error { _, err := e.Quotas.TemplateCosts(ctx); return err }},
		{"template open", `ALTER TABLE vms DROP COLUMN cost_hourly_cents`, func(e *env) error {
			_, err := e.Quotas.TemplateCosts(ctx)
			return err
		}},
		{"template names", `ALTER TABLE templates RENAME TO tpls`, func(e *env) error { _, err := e.Quotas.TemplateCosts(ctx); return err }},
		{"sweep users", `ALTER TABLE vms RENAME COLUMN owner_id TO owner`, func(e *env) error { _, err := e.Quotas.Sweep(ctx); return err }},
		{"check", `DROP TABLE quotas`, func(e *env) error { _, err := e.create("x"); return err }},
		{"check usage", `DROP TABLE cost_ledger`, func(e *env) error { _, err := e.create("x"); return err }},
		{"check warning", `CREATE TRIGGER fault BEFORE INSERT ON quota_warnings BEGIN SELECT RAISE(ABORT, 'injected'); END`,
			func(e *env) error {
				e.set(quotas.SubjectUser, vmstest.Bob, quotas.ConcurrentVMs, "0", quotas.ActionWarn)
				_, err := e.create("x")
				return err
			}},
		{"explain", `DROP TABLE quotas`, func(e *env) error { _, err := e.Quotas.Explain(ctx, vmstest.Bob, ""); return err }},
		{"set", `CREATE TRIGGER fault BEFORE INSERT ON quotas BEGIN SELECT RAISE(ABORT, 'injected'); END`, func(e *env) error {
			_, err := e.Quotas.Set(ctx, quotas.SubjectUser, vmstest.Bob, quotas.Cost, "1", "warn")
			return err
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t)
			e.running("a")
			e.Clock.Advance(time.Hour)
			e.exec(c.break_)
			if err := c.call(e); err == nil {
				t.Error("no error")
			}
		})
	}
}

func TestUsageOfEachQuota(t *testing.T) {
	t.Parallel()
	u := quotas.Usage{ConcurrentVMs: 1, StorageBytes: 2, VMHours: 3, CostCents: 400, ConcurrentJobs: 5, JobHours: 6}
	for n, want := range map[quotas.Name]float64{quotas.ConcurrentVMs: 1, quotas.Storage: 2, quotas.VMHours: 3, quotas.Cost: 4,
		quotas.ConcurrentJobs: 5, quotas.JobHours: 6} {
		if got := u.Of(n); got != want {
			t.Errorf("Of(%s) = %v, want %v", n, got, want)
		}
	}
}

func TestGroupsBetweenBlockAndStop(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.group("g1", "a", vmstest.Bob)
	e.group("g2", "b", vmstest.Bob)
	e.set(quotas.SubjectGroup, "g1", quotas.ConcurrentVMs, "5", quotas.ActionStop)
	e.set(quotas.SubjectGroup, "g2", quotas.ConcurrentVMs, "5", quotas.ActionBlock)
	if q := e.effective(vmstest.Bob)[quotas.ConcurrentVMs]; q.Action != quotas.ActionBlock {
		t.Errorf("block should be milder than stop: %+v", q)
	}
}

// TestSweepLogsAUsersFailure checks a user whose sweep fails is logged and
// the sweep goes on to the next user.
func TestSweepLogsAUsersFailure(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	for _, c := range []struct{ name, fault string }{
		{"effective", `DROP TABLE quotas`},
		{"usage", `DROP TABLE cost_ledger`},
		{"warning", `CREATE TRIGGER fault BEFORE INSERT ON quota_warnings BEGIN SELECT RAISE(ABORT, 'injected'); END`},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t)
			e.running("a")
			e.set(quotas.SubjectUser, vmstest.Bob, quotas.VMHours, "1", quotas.ActionWarn)
			e.Clock.Advance(time.Hour)
			e.exec(c.fault)
			if n, err := e.Quotas.Sweep(ctx); err != nil || n != 0 {
				t.Errorf("Sweep() = %d, %v", n, err)
			}
			if !strings.Contains(e.Logs.String(), "quotas: sweeping a user") {
				t.Errorf("logs = %q", e.Logs.String())
			}
		})
	}
	// Ada's failure doesn't keep bob's servers from stopping.
	e := newEnv(t)
	e.Quotas.OnStop(func(ctx context.Context, id string) error {
		_, _, err := e.Service.StopFor(ctx, id, "quota")
		return err
	})
	v, job, err := e.Service.Create(e.Ctx, e.creator(vmstest.Ada, "ada"), vms.CreateRequest{Name: "hers"})
	e.check(err)
	e.RunOK(job)
	e.check(e.Bootstrap(v.ID))
	e.running("his")
	e.set(quotas.SubjectUser, vmstest.Ada, quotas.VMHours, "0", quotas.ActionStop)
	e.set(quotas.SubjectUser, vmstest.Bob, quotas.VMHours, "0", quotas.ActionStop)
	e.exec(`CREATE TRIGGER fault BEFORE INSERT ON quota_warnings WHEN NEW.user_id = 'u1' BEGIN SELECT RAISE(ABORT, 'injected'); END`)
	if n, err := e.Quotas.Sweep(ctx); err != nil || n != 1 {
		t.Errorf("Sweep() = %d, %v, want bob's 1 server stopped", n, err)
	}
	if !strings.Contains(e.Logs.String(), "user=u1") {
		t.Errorf("logs = %q", e.Logs.String())
	}
}

// TestReadyPoolServersCostNoOne checks an unclaimed pool server's open
// period counts toward neither its owner nor its template (§7.21.2).
func TestReadyPoolServersCostNoOne(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.Fake.SetHourlyCents(10)
	v := e.running("pooled")
	e.exec(`UPDATE vms SET pool_state = 'unclaimed' WHERE id = ?`, v.ID)
	e.Clock.Advance(time.Hour)
	if u := e.usage(vmstest.Bob); u.VMHours != 0 || u.CostCents != 0 {
		t.Errorf("usage = %+v", u)
	}
	costs, err := e.Quotas.TemplateCosts(context.Background())
	e.check(err)
	if len(costs) != 0 {
		t.Errorf("TemplateCosts() = %+v", costs)
	}
}
