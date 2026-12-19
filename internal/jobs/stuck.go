package jobs

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
)

// StuckAfter is how many attempts in a row a job that retries until it
// succeeds fails, attempts cut short by an expired lease included, before
// it is stuck: it needs an admin (§7.34.2).
const StuckAfter = 5

// ErrNotStuck means RetryNow was given a job that isn't stuck.
var ErrNotStuck = errors.New("jobs: job is not stuck")

// OnStuck adds fn, called once for each job that retries until it
// succeeds when it becomes stuck: it failed StuckAfter attempts in a row,
// or failed for good with a permanent error. It is called again only
// after an admin's Retry of a failed job. It panics after Run has
// started.
func (q *Queue) OnStuck(fn func(context.Context, Job)) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.started {
		panic("jobs: OnStuck after Run")
	}
	q.onStuck = append(q.onStuck, fn)
}

// stuck calls the OnStuck hooks with the job with id.
func (q *Queue) stuck(ctx context.Context, id string) {
	q.mu.Lock()
	hooks := slices.Clone(q.onStuck)
	q.mu.Unlock()
	if len(hooks) == 0 {
		return
	}
	job, err := q.Get(ctx, id)
	if err != nil {
		q.log.Error("jobs: reading a stuck job", "id", id, "err", err)
		return
	}
	q.log.Warn("jobs: job is stuck", "id", id, "kind", job.Kind, "attempts", job.Attempts)
	for _, fn := range hooks {
		fn(ctx, job)
	}
}

// stuckWhere selects the stuck jobs: those that retry until they succeed
// and are still to run after StuckAfter failures in a row, and those that
// failed for good and no admin dismissed.
const stuckWhere = `max_attempts = 0 AND ((state IN ('pending', 'running') AND stuck_at IS NOT NULL)
	OR (state = 'failed' AND dismissed_at IS NULL))`

// Stuck returns the stuck jobs, oldest first.
func (q *Queue) Stuck(ctx context.Context) ([]Job, error) {
	rows, err := q.store.ReadDB().QueryContext(ctx, `SELECT `+jobColumns+` FROM jobs WHERE `+stuckWhere+`
		ORDER BY created_at, rowid`)
	if err != nil {
		return nil, fmt.Errorf("jobs: listing stuck jobs: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []Job
	for rows.Next() {
		// The columns are the table's, so Scan can't fail.
		j, _ := scanJob(rows)
		out = append(out, j)
	}
	return out, rows.Err()
}

// RetryNow runs a stuck job again at once: a pending one is made due
// now, keeping its attempts, and a failed one is retried as Retry does.
// It returns ErrNotFound, ErrNotStuck for a job that isn't stuck or is
// running, or Retry's errors.
func (q *Queue) RetryNow(ctx context.Context, id string) error {
	var failed bool
	err := q.store.Tx(ctx, func(tx *sql.Tx) error {
		var state State
		var stuck bool
		err := tx.QueryRowContext(ctx, `SELECT state, `+stuckWhere+` FROM jobs WHERE id = ?`, id).Scan(&state, &stuck)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return fmt.Errorf("jobs: reading job %s: %w", id, err)
		}
		if !stuck || state == StateRunning {
			return ErrNotStuck
		}
		if state == StateFailed {
			failed = true
			return nil
		}
		now := q.clock.Now().UTC()
		if _, err := tx.ExecContext(ctx, `UPDATE jobs SET next_run_at = ?, updated_at = ? WHERE id = ?`, now, now, id); err != nil {
			return fmt.Errorf("jobs: retrying job %s: %w", id, err)
		}
		return nil
	})
	if err != nil {
		return err
	}
	if failed {
		return q.Retry(ctx, id)
	}
	q.notify()
	return nil
}
