package jobs

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
)

// HoldRecheck is how long a held job waits before it looks at its
// provider again, should no Release come: as when another process saw
// the provider recover.
const HoldRecheck = 5 * time.Minute

type holdError struct{ provider string }

func (e *holdError) Error() string {
	return "waiting for the provider " + e.provider + " to recover"
}

// Hold is a handler's answer for a job that must wait for the named
// provider, which is degraded (§7.34.4): the attempt doesn't count, and
// the job goes back to pending until Release names the provider, or
// HoldRecheck has passed. Its error says so, safe to show.
func Hold(provider string) error { return &holdError{provider: provider} }

// IsHold reports whether err is a Hold, and the provider it names.
func IsHold(err error) (string, bool) {
	if h, ok := errors.AsType[*holdError](err); ok {
		return h.provider, true
	}
	return "", false
}

func isHold(err error) bool { _, ok := IsHold(err); return ok }

// DeferWait is how long a deferred job waits before it runs again.
const DeferWait = 30 * time.Second

type deferError struct{ reason string }

func (e *deferError) Error() string { return e.reason }

// Defer is a handler's answer for a job that must wait for something
// other than its provider, such as the server's other jobs: the attempt
// doesn't count, the job never becomes stuck, and it runs again after
// DeferWait. reason is its error, safe to show.
func Defer(reason string) error { return &deferError{reason: reason} }

func isDefer(err error) bool {
	_, ok := errors.AsType[*deferError](err)
	return ok
}

// Holders returns the providers jobs are held for, as their held_by
// keys.
func (q *Queue) Holders(ctx context.Context) ([]string, error) {
	rows, err := q.store.ReadDB().QueryContext(ctx, `SELECT DISTINCT held_by FROM jobs WHERE state = 'pending'
		AND held_by IS NOT NULL ORDER BY held_by`)
	if err != nil {
		return nil, fmt.Errorf("jobs: listing the providers jobs are held for: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var name string
		// The column is text, so Scan can't fail.
		_ = rows.Scan(&name)
		out = append(out, name)
	}
	return out, rows.Err()
}

// holdKey is the held_by value of a provider: its name, lowercased, as
// provider names are matched.
func holdKey(provider string) string { return strings.ToLower(provider) }

// Release makes every job held for the provider due now, so they run in
// the order they were made, and returns how many it released.
func (q *Queue) Release(ctx context.Context, provider string) (int64, error) {
	now := q.clock.Now().UTC()
	res, err := q.store.DB().ExecContext(ctx, `UPDATE jobs SET next_run_at = ?, updated_at = ?
		WHERE state = 'pending' AND held_by = ?`, now, now, holdKey(provider))
	if err != nil {
		return 0, fmt.Errorf("jobs: releasing the jobs held for %s: %w", provider, err)
	}
	// SQLite always reports the rows an UPDATE changed.
	n, _ := res.RowsAffected()
	if n > 0 {
		q.notify()
	}
	return n, nil
}

// Wake makes a pending job due now, and reports whether it was pending.
func (q *Queue) Wake(ctx context.Context, id string) (bool, error) {
	now := q.clock.Now().UTC()
	res, err := q.store.DB().ExecContext(ctx, `UPDATE jobs SET next_run_at = ?, updated_at = ? WHERE id = ? AND state = 'pending'`,
		now, now, id)
	if err != nil {
		return false, fmt.Errorf("jobs: waking job %s: %w", id, err)
	}
	// SQLite always reports the rows an UPDATE changed.
	n, _ := res.RowsAffected()
	if n > 0 {
		q.notify()
	}
	return n > 0, nil
}

// Held returns the jobs held for the provider, oldest first.
func (q *Queue) Held(ctx context.Context, provider string) ([]Job, error) {
	rows, err := q.store.ReadDB().QueryContext(ctx, `SELECT `+jobColumns+` FROM jobs WHERE state = 'pending' AND held_by = ?
		ORDER BY created_at, rowid`, holdKey(provider))
	if err != nil {
		return nil, fmt.Errorf("jobs: listing the jobs held for %s: %w", provider, err)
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
