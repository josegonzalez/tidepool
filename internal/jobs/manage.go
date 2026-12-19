package jobs

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

var (
	// ErrNotFailed means Retry or Dismiss was given a job that isn't failed.
	ErrNotFailed = errors.New("jobs: job is not failed")
	// ErrDuplicate means Retry would make a second pending or running job
	// with the same kind and dedupe key.
	ErrDuplicate = errors.New("jobs: a job with the same kind and dedupe key is pending or running")
)

// Retry makes a failed job pending again, due now, with its attempts reset
// and its last error kept until the next attempt. It returns ErrNotFound,
// ErrNotFailed, or ErrDuplicate when another job holds its dedupe key.
func (q *Queue) Retry(ctx context.Context, id string) error {
	err := q.store.Tx(ctx, func(tx *sql.Tx) error {
		job, err := failedJob(ctx, tx, id)
		if err != nil {
			return err
		}
		if job.DedupeKey != "" {
			var n int
			if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM jobs WHERE kind = ? AND dedupe_key = ?
				AND state IN ('pending', 'running')`, job.Kind, job.DedupeKey).Scan(&n); err != nil {
				return fmt.Errorf("jobs: looking up %s job %q: %w", job.Kind, job.DedupeKey, err)
			}
			if n > 0 {
				return ErrDuplicate
			}
		}
		now := q.clock.Now().UTC()
		if _, err := tx.ExecContext(ctx, `UPDATE jobs SET state = 'pending', attempts = 0, next_run_at = ?,
			updated_at = ?, finished_at = NULL, dismissed_at = NULL, stuck_at = NULL WHERE id = ?`, now, now, id); err != nil {
			return fmt.Errorf("jobs: retrying job %s: %w", id, err)
		}
		return nil
	})
	if err != nil {
		return err
	}
	q.notify()
	return nil
}

// Dismiss marks a failed job as handled without retrying it, so pruning
// removes it once Options.Retention has passed. Dismissing a job twice
// keeps the first time. It returns ErrNotFound or ErrNotFailed.
func (q *Queue) Dismiss(ctx context.Context, id string) error {
	return q.store.Tx(ctx, func(tx *sql.Tx) error {
		if _, err := failedJob(ctx, tx, id); err != nil {
			return err
		}
		now := q.clock.Now().UTC()
		if _, err := tx.ExecContext(ctx, `UPDATE jobs SET dismissed_at = ?, updated_at = ?
			WHERE id = ? AND dismissed_at IS NULL`, now, now, id); err != nil {
			return fmt.Errorf("jobs: dismissing job %s: %w", id, err)
		}
		return nil
	})
}

// failedJob reads the job with id in tx, failing unless it is failed.
func failedJob(ctx context.Context, tx *sql.Tx, id string) (Job, error) {
	job, err := scanJob(tx.QueryRowContext(ctx, `SELECT `+jobColumns+` FROM jobs WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return Job{}, ErrNotFound
	}
	if err != nil {
		return Job{}, fmt.Errorf("jobs: reading job %s: %w", id, err)
	}
	if job.State != StateFailed {
		return Job{}, ErrNotFailed
	}
	return job, nil
}

// Prune deletes succeeded and cancelled jobs that finished, and failed
// jobs that were dismissed, longer than Options.Retention ago, and returns
// how many it deleted. Failed jobs nobody has dismissed are kept. It
// deletes in batches, so other writes run between them. Run prunes every
// Options.PruneInterval.
func (q *Queue) Prune(ctx context.Context) (int64, error) {
	cutoff := q.clock.Now().UTC().Add(-q.opts.Retention)
	var total int64
	for {
		res, err := q.store.DB().ExecContext(ctx, `DELETE FROM jobs WHERE id IN (SELECT id FROM jobs WHERE
			(state IN ('succeeded', 'cancelled') AND finished_at < ?) OR (state = 'failed' AND dismissed_at < ?)
			LIMIT ?)`, cutoff, cutoff, q.pruneBatch)
		if err != nil {
			return total, fmt.Errorf("jobs: pruning jobs: %w", err)
		}
		n, _ := res.RowsAffected() // SQLite always reports it
		total += n
		if n < int64(q.pruneBatch) {
			return total, nil
		}
	}
}
