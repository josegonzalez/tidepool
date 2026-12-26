package vms

import (
	"context"
	"database/sql"
	"slices"
	"time"

	"github.com/josegonzalez/tidepool/internal/providers"
	"github.com/josegonzalez/tidepool/internal/quotas"
)

// The cost ledger (§7.21.2): a server accrues its instance's hours, and
// the hourly rate its provider last reported, while it has a
// live instance: in quotas.AccruingStates, and while a terminate tries to
// push its sync home, as the owner's programs run on meanwhile
// (finalPushDueTx). A terminate with nothing to push ends the period at
// once, so an owner doesn't pay for a provider that is slow to destroy
// the instance. accrued_at marks when its open
// period started; the period is closed into cost_ledger rows, one per
// UTC month it spans, when the server leaves those states and when its
// rate changes. Volumes accrue their monthly rates once they arrive
// (M8).

// accrues reports whether a server in state st accrues.
func accrues(st State) bool { return slices.Contains(quotas.AccruingStates, string(st)) }

// accrueTx opens or closes the server's cost period for its move to the
// state to, at now.
func (s *Service) accrueTx(ctx context.Context, tx *sql.Tx, id string, to State, now time.Time) error {
	var open sql.NullTime
	if err := tx.QueryRowContext(ctx, `SELECT accrued_at FROM vms WHERE id = ?`, id).Scan(&open); err != nil {
		return err
	}
	on := accrues(to)
	if to == StateTerminating {
		var err error
		if on, err = finalPushDueTx(ctx, tx, id); err != nil {
			return err
		}
	}
	switch {
	case open.Valid && !on:
		if err := s.closePeriodTx(ctx, tx, id, now); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `UPDATE vms SET accrued_at = NULL WHERE id = ?`, id)
		return err
	case !open.Valid && on:
		_, err := tx.ExecContext(ctx, `UPDATE vms SET accrued_at = ? WHERE id = ?`, now, id)
		return err
	}
	return nil
}

// finalPushDueTx reports whether the server holds its sync home's write
// lease with a finished restore, so its terminate pushes the home first.
func finalPushDueTx(ctx context.Context, tx *sql.Tx, id string) (bool, error) {
	var due bool
	err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM sync_homes WHERE lease_vm_id = ? AND lease_ready = 1)`, id).Scan(&due)
	return due, err
}

// closePeriodTx writes the server's open period, from accrued_at to now,
// into the ledger at its current rate, split at UTC month boundaries.
// It leaves accrued_at as it is.
func (s *Service) closePeriodTx(ctx context.Context, tx *sql.Tx, id string, now time.Time) error {
	var owner, template string
	var pool sql.NullString
	var from sql.NullTime
	var rate sql.NullFloat64
	var job bool
	if err := tx.QueryRowContext(ctx, `SELECT owner_id, template_id, pool_state, accrued_at, cost_hourly_cents, is_job FROM vms WHERE id = ?`,
		id).Scan(&owner, &template, &pool, &from, &rate, &job); err != nil {
		return err
	}
	if !from.Valid {
		return nil
	}
	billed := owner
	if pool.String == PoolUnclaimed {
		billed = "pool"
	}
	return s.ledgerTx(ctx, tx, ledgerRow{vmID: id, template: template, billed: billed, rate: rate, job: job}, from.Time, now)
}

// ledgerRow is what a cost period is for: a server's instance (vmID) or
// a volume (volumeID), at an hourly rate (null for none).
type ledgerRow struct {
	vmID, volumeID, template, billed string
	rate                             sql.NullFloat64
	// job is set for a job server's period (§7.31).
	job bool
}

// ledgerTx writes the period from..now of r into the ledger, split at
// UTC month boundaries.
func (s *Service) ledgerTx(ctx context.Context, tx *sql.Tx, r ledgerRow, from, now time.Time) error {
	start, end := from.UTC(), now.UTC()
	for start.Before(end) {
		stop := quotas.MonthStart(start).AddDate(0, 1, 0)
		if stop.After(end) {
			stop = end
		}
		cents := 0.0
		if r.rate.Valid {
			cents = stop.Sub(start).Hours() * r.rate.Float64
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO cost_ledger (vm_id, volume_id, template_id, period_start, period_end,
			hourly_cents, estimate_cents, billed_to, job) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`, nullStr(r.vmID), nullStr(r.volumeID),
			r.template, start, stop, r.rate, cents, r.billed, r.job); err != nil {
			return err
		}
		start = stop
	}
	return nil
}

// setRate records the hourly rate of the provider's estimate for the
// server's instance. A response without one keeps the last. While the
// server accrues, a new rate closes the period at the old one first. The
// cost is advisory, so a failure is logged and the create or start goes
// on; it runs to the end even when the job's context is cancelled. An
// estimate the provider package dropped as out of range is logged and
// counts as none.
func (s *Service) setRate(ctx context.Context, id string, resp providers.Response) {
	if resp.CostProblem != "" {
		s.log.Warn("vms: ignoring the provider's cost estimate", "vm", id, "problem", resp.CostProblem)
	}
	est := resp.CostEstimate
	if est == nil {
		return
	}
	ctx = context.WithoutCancel(ctx)
	err := s.st.Tx(ctx, func(tx *sql.Tx) error {
		var old sql.NullFloat64
		var open sql.NullTime
		if err := tx.QueryRowContext(ctx, `SELECT cost_hourly_cents, accrued_at FROM vms WHERE id = ?`, id).Scan(&old, &open); err != nil {
			return err
		}
		if old.Valid && old.Float64 == est.HourlyCents {
			return nil
		}
		now := s.clock.Now().UTC()
		if open.Valid {
			if err := s.closePeriodTx(ctx, tx, id, now); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `UPDATE vms SET accrued_at = ? WHERE id = ?`, now, id); err != nil {
				return err
			}
		}
		_, err := tx.ExecContext(ctx, `UPDATE vms SET cost_hourly_cents = ? WHERE id = ?`, est.HourlyCents, id)
		return err
	})
	if err != nil {
		s.log.Error("vms: recording the provider's cost estimate", "vm", id, "error", err.Error())
	}
}

// HoursPerMonth is the hours a monthly rate counts: 730, a year's
// hours over 12.
const HoursPerMonth = 730

// Cost is a server's estimated cost.
type Cost struct {
	// HourlyCents is its provider's last hourly estimate; Known is false
	// when the provider reported none.
	HourlyCents float64
	Known       bool
}

// MonthlyCents is the hourly rate over a month of HoursPerMonth.
func (c Cost) MonthlyCents() float64 { return c.HourlyCents * HoursPerMonth }
