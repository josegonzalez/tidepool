package jobs

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/josegonzalez/tidepool/internal/clock"
)

// The causes a handler's context is cancelled with. Their messages are
// safe to store.
var (
	errCancelled      = Safe(errors.New("jobs: job cancelled"))
	errLeaseLost      = Safe(errors.New("jobs: lease lost"))
	errShutdown       = Safe(errors.New("jobs: queue shutting down"))
	errAttemptTimeout = errors.New("jobs: the attempt timed out")
)

// leaseExpiredMsg is the error stored on a job whose worker stopped.
const leaseExpiredMsg = "the worker stopped during an attempt and its lease expired"

const (
	// finishTries is how many times a worker tries to record an attempt.
	finishTries = 3
	// finishRetryWait is the wait between those tries.
	finishRetryWait = time.Second
)

// claimed is a job a worker holds: its lease and the context its handler
// runs with.
type claimed struct {
	Job
	token   string
	expires time.Time
	kind    kindConfig
	ctx     context.Context
	cancel  context.CancelCauseFunc
}

// Run claims and runs jobs until ctx ends, then shuts down as the package
// doc describes. It returns nil after a shutdown, or ErrStarted when the
// queue already ran.
func (q *Queue) Run(ctx context.Context) error {
	q.mu.Lock()
	if q.started {
		q.mu.Unlock()
		return ErrStarted
	}
	q.started = true
	q.mu.Unlock()
	// The first pass looks for work anyway, so a wake from before Run is
	// spent.
	select {
	case <-q.wake:
	default:
	}

	// Handlers outlive ctx by up to the shutdown timeout.
	base, stopHandlers := context.WithCancelCause(context.WithoutCancel(ctx))
	defer stopHandlers(nil)
	done := make(chan struct{}, q.opts.Workers)
	active := 0
	nextPrune := q.clock.Now()
	for ctx.Err() == nil {
		if !q.clock.Now().Before(nextPrune) {
			if n, err := q.Prune(ctx); err != nil && ctx.Err() == nil {
				q.log.Error("jobs: pruning", "err", err)
			} else if n > 0 {
				q.log.Info("jobs: pruned finished jobs", "count", n)
			}
			nextPrune = q.clock.Now().Add(q.opts.PruneInterval)
		}
		wait := q.clock.Until(nextPrune)
		if free := q.opts.Workers - active; free > 0 {
			jobs, next, err := q.claim(ctx, base, free)
			if err != nil && ctx.Err() == nil {
				q.log.Error("jobs: claiming jobs", "err", err)
			}
			for _, j := range jobs {
				active++
				q.start(j, done)
			}
			wait = min(wait, q.opts.PollInterval)
			if active < q.opts.Workers && !next.IsZero() {
				wait = min(wait, q.clock.Until(next))
			}
			if wait <= 0 {
				continue
			}
		}
		timer := q.clock.NewTimer(wait)
		if q.waitHook != nil {
			q.waitHook(wait, active)
		}
		select {
		case <-ctx.Done():
		case <-q.wake:
		case <-done:
			active--
		case <-timer.C():
		}
		timer.Stop()
	}
	q.drain(stopHandlers, done, active)
	return nil
}

// drain waits for active handlers to finish. After the shutdown timeout it
// cancels them, and after the timeout again it returns without them.
func (q *Queue) drain(stop context.CancelCauseFunc, done <-chan struct{}, active int) {
	if active == 0 {
		return
	}
	timer := q.clock.NewTimer(q.opts.ShutdownTimeout)
	defer timer.Stop()
	q.hookWait(q.opts.ShutdownTimeout, active)
	cancelled := false
	for active > 0 {
		select {
		case <-done:
			active--
		case <-timer.C():
			if cancelled {
				q.log.Error("jobs: handlers did not return after cancellation, leaving them; their jobs run again once their leases expire",
					"running", active)
				return
			}
			q.log.Warn("jobs: shutdown timeout passed, cancelling handlers", "running", active)
			stop(errShutdown)
			cancelled = true
			timer.Reset(q.opts.ShutdownTimeout)
			q.hookWait(q.opts.ShutdownTimeout, active)
		}
	}
}

func (q *Queue) hookWait(wait time.Duration, active int) {
	if q.waitHook != nil {
		q.waitHook(wait, active)
	}
}

// claim fails or reschedules jobs whose lease expired, claims up to n due
// jobs within each kind's concurrency cap, and returns them with the time
// the next job it could claim comes due, or zero when none will. Each
// claimed job is in q.running before the claim commits, so a Cancel that
// commits after it finds the handler's cancel function.
func (q *Queue) claim(ctx context.Context, base context.Context, n int) ([]claimed, time.Time, error) {
	q.mu.Lock()
	kinds := make([]string, 0, len(q.handlers))
	for k := range q.handlers {
		kinds = append(kinds, k)
	}
	mine := make([]string, 0, len(q.running))
	busy := map[string]int{}
	for id, r := range q.running {
		mine = append(mine, id)
		busy[r.kind]++
	}
	cfgs := make(map[string]kindConfig, len(q.handlers))
	for k, c := range q.handlers {
		cfgs[k] = c
	}
	q.mu.Unlock()
	if len(kinds) == 0 {
		return nil, time.Time{}, nil
	}
	sort.Strings(kinds)
	// allow is how many jobs of each kind this claim may take.
	allow := map[string]int{}
	for _, k := range kinds {
		a := n
		if c := cfgs[k].concurrency; c > 0 {
			a = min(a, c-busy[k])
		}
		allow[k] = a
	}

	var (
		out           []claimed
		next          time.Time
		registered    []claimed
		expiredFailed bool
		expiredStuck  []string
	)
	err := q.store.Tx(ctx, func(tx *sql.Tx) error {
		now := q.clock.Now().UTC()
		// The lists are bound as JSON arrays, so each query's SQL is the
		// same however many kinds and jobs there are, and the store's
		// statement cache reuses it.
		kindIn := `kind IN (SELECT value FROM json_each(?)) AND id NOT IN (SELECT value FROM json_each(?))`
		kindArgs := []any{jsonList(kinds), jsonList(mine)}

		var err error
		if expiredFailed, expiredStuck, err = q.expire(ctx, tx, now, kindIn, kindArgs); err != nil {
			return err
		}

		for _, k := range kinds {
			if allow[k] <= 0 {
				continue
			}
			rows, err := tx.QueryContext(ctx, `SELECT `+jobColumns+` FROM jobs WHERE kind = ?
				AND id NOT IN (SELECT value FROM json_each(?))
				AND ((state = 'pending' AND next_run_at <= ?) OR (state = 'running' AND lease_expires_at <= ?))
				ORDER BY next_run_at, created_at, id LIMIT ?`, k, jsonList(mine), now, now, allow[k])
			if err != nil {
				return fmt.Errorf("finding due jobs: %w", err)
			}
			for rows.Next() {
				j, err := scanJob(rows)
				if err != nil {
					_ = rows.Close()
					return fmt.Errorf("reading due jobs: %w", err)
				}
				out = append(out, claimed{Job: j, kind: cfgs[k]})
			}
			if err := rows.Close(); err != nil {
				return fmt.Errorf("reading due jobs: %w", err)
			}
		}
		sort.Slice(out, func(a, b int) bool {
			x, y := out[a], out[b]
			if !x.RunAt.Equal(y.RunAt) {
				return x.RunAt.Before(y.RunAt)
			}
			if !x.CreatedAt.Equal(y.CreatedAt) {
				return x.CreatedAt.Before(y.CreatedAt)
			}
			return x.ID < y.ID
		})
		out = out[:min(len(out), n)]

		expires := now.Add(q.opts.Lease)
		claimedIDs := make([]string, 0, len(out))
		for i := range out {
			j := &out[i]
			expired := 0
			if j.State == StateRunning {
				expired = 1
			}
			// The handler sees the provider the job was held for, if
			// any, so it tells a recheck from a first hold; the row
			// stops showing it while the attempt runs.
			j.State = StateRunning
			j.Attempts++
			j.LeaseExpiries += expired
			j.UpdatedAt = now
			j.token = newID()
			j.expires = expires
			claimedIDs = append(claimedIDs, j.ID)
			allow[j.Kind]--
			if _, err := tx.ExecContext(ctx, `UPDATE jobs SET state = 'running', attempts = ?, lease_token = ?,
				lease_expires_at = ?, lease_expiries = ?, updated_at = ?, held_by = NULL WHERE id = ?`,
				j.Attempts, j.token, expires, j.LeaseExpiries, now, j.ID); err != nil {
				return fmt.Errorf("claiming job %s: %w", j.ID, err)
			}
			j.ctx, j.cancel = context.WithCancelCause(base)
			q.mu.Lock()
			q.running[j.ID] = runEntry{kind: j.Kind, cancel: j.cancel}
			q.mu.Unlock()
			registered = append(registered, *j)
		}

		// The next job due among the kinds with room left: the earliest
		// pending one, or the earliest lease to expire among the jobs
		// other queues run.
		var open []string
		for _, k := range kinds {
			if allow[k] > 0 {
				open = append(open, k)
			}
		}
		if len(out) == n || len(open) == 0 {
			return nil
		}
		filter := `kind IN (SELECT value FROM json_each(?)) AND id NOT IN (SELECT value FROM json_each(?))`
		filterArgs := []any{jsonList(open), jsonList(slices.Concat(mine, claimedIDs))}
		for _, query := range []string{
			`SELECT next_run_at FROM jobs WHERE state = 'pending' AND ` + filter + ` ORDER BY next_run_at LIMIT 1`,
			`SELECT lease_expires_at FROM jobs WHERE state = 'running' AND ` + filter + ` ORDER BY lease_expires_at LIMIT 1`,
		} {
			var t time.Time
			err := tx.QueryRowContext(ctx, query, filterArgs...).Scan(&t)
			if errors.Is(err, sql.ErrNoRows) {
				continue
			}
			if err != nil {
				return fmt.Errorf("finding the next due job: %w", err)
			}
			if next.IsZero() || t.Before(next) {
				next = t
			}
		}
		return nil
	})
	if err != nil {
		q.mu.Lock()
		for _, j := range registered {
			delete(q.running, j.ID)
		}
		q.mu.Unlock()
		for _, j := range registered {
			j.cancel(nil)
		}
		return nil, time.Time{}, fmt.Errorf("jobs: %w", err)
	}
	for _, id := range expiredStuck {
		q.stuck(ctx, id)
	}
	if expiredFailed {
		q.mu.Lock()
		hooks := slices.Clone(q.onExpire)
		q.mu.Unlock()
		for _, fn := range hooks {
			fn(ctx)
		}
	}
	return out, next, nil
}

// expire handles the jobs of kinds (selected by kindIn) whose lease has
// expired: one out of attempts is failed, and one that retries forever
// goes back to pending after its backoff, so a job that keeps stopping its
// worker doesn't run back to back. Others are claimed again by the caller.
func (q *Queue) expire(ctx context.Context, tx *sql.Tx, now time.Time, kindIn string, kindArgs []any) (failed bool, stuck []string, err error) {
	// #nosec G202 -- kindIn holds only placeholders; every value is bound.
	res, err := tx.ExecContext(ctx, `UPDATE jobs SET state = 'failed', error = ?,
		lease_token = NULL, lease_expires_at = NULL, lease_expiries = lease_expiries + 1, updated_at = ?, finished_at = ?
		WHERE state = 'running' AND lease_expires_at <= ? AND max_attempts > 0 AND attempts >= max_attempts
		AND `+kindIn, append([]any{leaseExpiredMsg, now, now, now}, kindArgs...)...)
	if err != nil {
		return false, nil, fmt.Errorf("failing expired jobs: %w", err)
	}
	// SQLite always reports the rows an UPDATE changed.
	n, _ := res.RowsAffected()
	failed = n > 0
	// #nosec G202 -- kindIn holds only placeholders; every value is bound.
	rows, err := tx.QueryContext(ctx, `SELECT id, attempts, initial_backoff_ms, stuck_at IS NOT NULL FROM jobs WHERE state = 'running'
		AND lease_expires_at <= ? AND max_attempts = 0 AND `+kindIn, append([]any{now}, kindArgs...)...)
	if err != nil {
		return failed, nil, fmt.Errorf("finding expired jobs: %w", err)
	}
	type expiredJob struct {
		id        string
		attempts  int
		backoffMS int64
		wasStuck  bool
	}
	var expired []expiredJob
	for rows.Next() {
		var e expiredJob
		if err := rows.Scan(&e.id, &e.attempts, &e.backoffMS, &e.wasStuck); err != nil {
			_ = rows.Close()
			return failed, nil, fmt.Errorf("reading expired jobs: %w", err)
		}
		expired = append(expired, e)
	}
	if err := rows.Close(); err != nil {
		return failed, nil, fmt.Errorf("reading expired jobs: %w", err)
	}
	for _, e := range expired {
		var stuckAt any
		if e.attempts >= StuckAfter {
			stuckAt = now
			if !e.wasStuck {
				stuck = append(stuck, e.id)
			}
		}
		if _, err := tx.ExecContext(ctx, `UPDATE jobs SET state = 'pending', next_run_at = ?, error = ?,
			lease_token = NULL, lease_expires_at = NULL, lease_expiries = lease_expiries + 1, updated_at = ?,
			stuck_at = coalesce(stuck_at, ?) WHERE id = ?`,
			now.Add(q.backoff(e.attempts, time.Duration(e.backoffMS)*time.Millisecond)), leaseExpiredMsg, now, stuckAt, e.id); err != nil {
			return failed, nil, fmt.Errorf("rescheduling expired job %s: %w", e.id, err)
		}
	}
	return failed, stuck, nil
}

// start runs j's handler on a new goroutine, which sends on done when the
// job's result is written.
func (q *Queue) start(j claimed, done chan<- struct{}) {
	go func() {
		defer func() { done <- struct{}{} }()
		defer j.cancel(nil)
		// The timers are armed before the handler starts.
		timeout := q.clock.AfterFunc(j.kind.timeout, func() {
			j.cancel(Safe(fmt.Errorf("%w after %v", errAttemptTimeout, j.kind.timeout)))
		})
		stopBeat, beatDone := make(chan struct{}), make(chan struct{})
		go q.heartbeat(j, q.clock.NewTimer(q.opts.Lease/3), stopBeat, beatDone)
		var err error
		if j.ctx.Err() != nil {
			// Cancelled between the claim and now.
			err = context.Cause(j.ctx)
		} else {
			err = call(j.ctx, j.kind.handler, j.Job)
		}
		timeout.Stop()
		close(stopBeat)
		<-beatDone
		q.finish(j, err, context.Cause(j.ctx))
		q.mu.Lock()
		delete(q.running, j.ID)
		q.mu.Unlock()
	}()
}

// panicError is a handler's panic.
type panicError struct{ value any }

func (e *panicError) Error() string { return fmt.Sprintf("handler panicked: %v", e.value) }

// call runs h, turning a panic into an error.
func call(ctx context.Context, h Handler, job Job) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = &panicError{value: r}
		}
	}()
	return h(ctx, job)
}

// dbTimeout bounds a worker's lease renewal and result write, shorter than
// the renewal interval.
func (q *Queue) dbTimeout() time.Duration {
	return q.opts.Lease / 6
}

// heartbeat renews j's lease every third of the lease until stop closes.
// When the lease is lost, or renewals keep failing until less than one
// interval of it is left, it cancels the handler and stops, so the job
// never runs in two places.
func (q *Queue) heartbeat(j claimed, timer clock.Timer, stop <-chan struct{}, done chan<- struct{}) {
	defer close(done)
	defer timer.Stop()
	interval := q.opts.Lease / 3
	expires := j.expires
	log := q.log.With("id", j.ID, "kind", j.Kind)
	for {
		select {
		case <-stop:
			return
		case <-timer.C():
		}
		now := q.clock.Now().UTC()
		ctx, cancel := context.WithTimeout(context.Background(), q.dbTimeout())
		res, err := q.store.DB().ExecContext(ctx, `UPDATE jobs SET lease_expires_at = ?, updated_at = ?
			WHERE id = ? AND lease_token = ? AND state = 'running'`, now.Add(q.opts.Lease), now, j.ID, j.token)
		cancel()
		if err != nil {
			if expires.Sub(now) <= interval {
				log.Error("jobs: renewing lease keeps failing, cancelling handler before the lease expires", "err", err)
				j.cancel(errLeaseLost)
				return
			}
			log.Error("jobs: renewing lease", "err", err)
		} else if n, _ := res.RowsAffected(); n == 0 {
			log.Warn("jobs: lost lease, cancelling handler")
			j.cancel(errLeaseLost)
			return
		} else {
			expires = now.Add(q.opts.Lease)
		}
		timer.Reset(interval)
	}
}

// finish writes the result of j's attempt, unless the job was cancelled
// or another worker took it. A failed write is tried again briefly; if it
// still fails, the job runs again once its lease expires.
func (q *Queue) finish(j claimed, herr, cause error) {
	now := q.clock.Now().UTC()
	log := q.log.With("id", j.ID, "kind", j.Kind, "attempt", j.Attempts)
	var (
		set  string
		args []any
	)
	var perm *permanentError
	// A job that retries until it succeeds is stuck once it failed
	// StuckAfter attempts in a row, or failed for good (OnStuck).
	newlyStuck := false
	switch {
	case herr == nil:
		set = `state = 'succeeded', error = NULL, finished_at = ?`
		args = []any{now}
	case errors.Is(cause, errShutdown):
		log.Info("jobs: attempt interrupted by shutdown, will run again", "err", herr)
		set = `state = 'pending', attempts = attempts - 1, next_run_at = ?, error = ?`
		args = []any{now, q.storedError(log, herr)}
	case isHold(herr):
		provider, _ := IsHold(herr)
		log.Info("jobs: attempt held for a degraded provider", "provider", provider)
		// The error stays the last real failure's; held_by says it waits.
		set = `state = 'pending', attempts = attempts - 1, next_run_at = ?, held_by = ?`
		args = []any{now.Add(HoldRecheck), holdKey(provider)}
	case isDefer(herr):
		log.Info("jobs: attempt deferred", "reason", herr.Error())
		set = `state = 'pending', attempts = attempts - 1, next_run_at = ?, error = ?`
		args = []any{now.Add(DeferWait), herr.Error()}
	case errors.As(herr, &perm) || (j.MaxAttempts > 0 && j.Attempts >= j.MaxAttempts):
		log.Error("jobs: job failed", "err", herr)
		set = `state = 'failed', error = ?, finished_at = ?`
		args = []any{q.storedError(log, herr), now}
		newlyStuck = j.MaxAttempts == 0 && j.StuckAt.IsZero()
	default:
		at := now.Add(q.backoff(j.Attempts, j.InitialBackoff))
		log.Warn("jobs: attempt failed, will retry", "err", herr, "retry_at", at)
		set = `state = 'pending', next_run_at = ?, error = ?`
		args = []any{at, q.storedError(log, herr)}
		if j.MaxAttempts == 0 && j.Attempts >= StuckAfter {
			set += `, stuck_at = coalesce(stuck_at, ?)`
			args = append(args, now)
			newlyStuck = j.StuckAt.IsZero()
		}
	}
	args = append(args, now, j.ID, j.token)
	query := `UPDATE jobs SET ` + set + `, lease_token = NULL, lease_expires_at = NULL, lease_expiries = 0,
		updated_at = ? WHERE id = ? AND lease_token = ? AND state = 'running'`
	for try := 1; ; try++ {
		ctx, cancel := context.WithTimeout(context.Background(), q.dbTimeout())
		res, err := q.store.DB().ExecContext(ctx, query, args...)
		cancel()
		if err == nil {
			// SQLite always reports the rows an UPDATE changed.
			if n, _ := res.RowsAffected(); n > 0 && newlyStuck {
				q.stuck(context.Background(), j.ID)
			}
			return
		}
		if try == finishTries {
			log.Error("jobs: recording attempt failed; the job will run again once its lease expires", "err", err)
			return
		}
		log.Warn("jobs: recording attempt failed, trying again", "err", err)
		<-q.clock.After(finishRetryWait)
	}
}

// maxStoredError caps the length of a stored error.
const maxStoredError = 4 << 10

// genericError is stored in place of an error not marked Safe.
const genericError = "the attempt failed; the server log has the details"

// storedError is the one place an attempt's error becomes the text stored
// on the job, which users see: a panic is stored as "handler panicked", an
// error not marked Safe as a generic message, and every message is cut to
// 4 KiB. The caller logs the full error.
func (q *Queue) storedError(log *slog.Logger, err error) string {
	var (
		p    *panicError
		safe *safeError
		msg  string
	)
	switch {
	case errors.As(err, &p):
		log.Error("jobs: handler panicked", "panic", fmt.Sprint(p.value))
		msg = "handler panicked"
	case errors.As(err, &safe):
		msg = safe.Error()
	default:
		msg = genericError
	}
	if len(msg) > maxStoredError {
		msg = strings.ToValidUTF8(msg[:maxStoredError], "")
	}
	return msg
}

// backoff returns the wait after the given failed attempt: initial, or
// the queue's InitialBackoff when zero, doubled attempt-1 times, at most
// MaxBackoff.
func (q *Queue) backoff(attempt int, initial time.Duration) time.Duration {
	d := q.opts.InitialBackoff
	if initial > 0 {
		d = initial
	}
	for i := 1; i < attempt && d < q.opts.MaxBackoff; i++ {
		d *= 2
	}
	return min(d, q.opts.MaxBackoff)
}

// jsonList returns ss as a JSON array, for json_each(?) in a query.
func jsonList(ss []string) string {
	b, _ := json.Marshal(append([]string{}, ss...))
	return string(b)
}
