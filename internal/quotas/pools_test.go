package quotas_test

import (
	"math"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/vms/vmstest"
)

func TestPoolSpend(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	sp, err := e.Quotas.PoolSpend(e.Ctx)
	e.check(err)
	if sp.Cents != 0 || sp.Known || len(sp.ByTemplate) != 0 {
		t.Fatalf("empty spend = %+v", sp)
	}
	now := e.Clock.Now()
	month := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC)
	// Last month's period doesn't count; this month's, with and without
	// an estimate, do; a user's doesn't.
	e.exec(`INSERT INTO cost_ledger (vm_id, template_id, period_start, period_end, hourly_cents, estimate_cents, billed_to) VALUES
		('a', 't1', ?, ?, 10, 50, 'pool'), ('b', 't1', ?, ?, 10, 30, 'pool'), ('c', 't2', ?, ?, NULL, 0, 'pool'),
		('d', 't1', ?, ?, 10, 99, ?)`,
		month.Add(-48*time.Hour), month.Add(-time.Hour), month, month.Add(3*time.Hour), month, month.Add(time.Hour),
		month, month.Add(time.Hour), vmstest.Ada)
	// An unclaimed server accruing since last month counts from the
	// month's start; one without a rate counts nothing.
	e.exec(`INSERT INTO vms (id, seq, owner_id, name, template_id, template_version, provider_id, region, arch, state, pool_state,
		created_at, updated_at, accrued_at, cost_hourly_cents) VALUES
		('p1', 100, '', 'pool-p1', 't2', 1, 'config:fake', 'local', 'amd64', 'running', 'unclaimed', ?, ?, ?, 2),
		('p2', 101, '', 'pool-p2', 't2', 1, 'config:fake', 'local', 'amd64', 'running', 'unclaimed', ?, ?, ?, NULL)`,
		month.Add(-time.Hour), month, month.Add(-time.Hour), now, now, now)
	sp, err = e.Quotas.PoolSpend(e.Ctx)
	e.check(err)
	open := now.Sub(month).Hours() * 2
	if math.Abs(sp.Cents-(30+open)) > 0.001 || !sp.Known || sp.ByTemplate["t1"] != 30 || math.Abs(sp.ByTemplate["t2"]-open) > 0.001 {
		t.Fatalf("spend = %+v, open %v", sp, open)
	}

	e.exec(`ALTER TABLE vms RENAME TO vms_away`)
	if _, err := e.Quotas.PoolSpend(e.Ctx); err == nil {
		t.Error("no error without a vms table")
	}
	e.exec(`ALTER TABLE vms_away RENAME TO vms`)
	e.exec(`ALTER TABLE cost_ledger RENAME TO ledger_away`)
	if _, err := e.Quotas.PoolSpend(e.Ctx); err == nil {
		t.Error("no error without a ledger")
	}
}
