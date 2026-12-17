package audit

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	// PurgeAction is the action of the entry an admin purge records.
	// Purges never delete a successful one; only retention does.
	PurgeAction = "audit.purge"
	// PurgeDeniedAction is the action of a purge request that was
	// refused before it ran: not signed in, not allowed, or invalid.
	PurgeDeniedAction = "audit.purge_denied"
	// ExportAction is the action of the entry an export records.
	ExportAction = "audit.export"
)

// MaxReasonBytes caps a purge's reason.
const MaxReasonBytes = 1000

// ErrCountChanged means a purge's ExpectedCount isn't the number of
// entries that match now. The error is a *CountChangedError.
var ErrCountChanged = errors.New("audit: the number of matching entries changed")

// CountChangedError says how many entries match now.
type CountChangedError struct{ Expected, Matched int64 }

func (e *CountChangedError) Error() string {
	return fmt.Sprintf("%s: expected %d, %d match now", ErrCountChanged, e.Expected, e.Matched)
}

// Is reports whether target is ErrCountChanged.
func (e *CountChangedError) Is(target error) bool { return target == ErrCountChanged }

// PurgeError is a purge that failed after it started deleting: Deleted
// entries are gone, and the rest are not.
type PurgeError struct {
	Deleted int64
	Err     error
}

func (e *PurgeError) Error() string {
	return fmt.Sprintf("audit: purge stopped after deleting %d entries: %v", e.Deleted, e.Err)
}

func (e *PurgeError) Unwrap() error { return e.Err }

// PurgeRequest is what an admin purge removes, and why.
type PurgeRequest struct {
	Filter Filter
	// Reason says why, and is recorded.
	Reason string
	// DryRun only counts the matching entries.
	DryRun bool
	// ExpectedCount is the count of a dry run, and is required for a real
	// purge: the purge runs only when it still matches that many entries.
	ExpectedCount *int64
}

// PurgeMatching deletes the entries the request's filter selects before
// retention would, for an admin who must remove entries early, and returns
// how many it deleted. The filter must have a query or a time bound, and
// the reason must say why. A dry run returns how many entries match and
// deletes nothing; a real purge needs that count as ExpectedCount, and
// returns a *CountChangedError when a different number matches now. It
// never deletes successful audit.purge entries, nor entries recorded after
// it starts.
//
// The count runs on the read pool. A transaction then records an
// audit.purge entry with the actor in ctx, the query, the range, the
// reason and the count, and deletes the first batch; later batches of
// Options.PurgeBatch each run in a transaction of their own, so other
// writes run between them, and go on when ctx ends so a purge isn't cut
// short by a client going away. When a later batch fails, it records a
// failed audit.purge entry with how many were deleted and returns a
// *PurgeError holding that count.
func (r *Recorder) PurgeMatching(ctx context.Context, p PurgeRequest) (int64, error) {
	f := p.Filter
	reason := strings.TrimSpace(p.Reason)
	switch {
	case reason == "":
		return 0, badFilter("a purge needs a reason")
	case len(reason) > MaxReasonBytes:
		return 0, badFilter("the reason is longer than %d bytes", MaxReasonBytes)
	case strings.TrimSpace(f.Query) == "" && f.From.IsZero() && f.To.IsZero():
		return 0, badFilter("a purge needs a query or a time range; it never deletes the whole log at once")
	case !p.DryRun && p.ExpectedCount == nil:
		return 0, badFilter("a purge needs expected_count, the count of a dry run")
	}
	where, args, err := f.where(0)
	if err != nil {
		return 0, err
	}
	where = "(" + where + ") AND NOT (action = '" + PurgeAction + "' AND outcome = '" + OutcomeSuccess + "')"
	var matched, maxID int64
	// #nosec G202 -- where is compiled SQL with placeholders; every value is bound.
	if err := r.store.ReadDB().QueryRowContext(ctx, `SELECT COUNT(*), COALESCE(MAX(id), 0) FROM audit_events WHERE `+where, args...).
		Scan(&matched, &maxID); err != nil {
		return 0, fmt.Errorf("audit: counting entries to purge: %w", err)
	}
	if p.DryRun {
		return matched, nil
	}
	if *p.ExpectedCount != matched {
		return 0, &CountChangedError{Expected: *p.ExpectedCount, Matched: matched}
	}
	details := map[string]any{"query": f.Query, "reason": reason, "count": matched}
	if !f.From.IsZero() {
		details["from"] = f.From.UTC().Format(time.RFC3339Nano)
	}
	if !f.To.IsZero() {
		details["to"] = f.To.UTC().Format(time.RFC3339Nano)
	}
	wctx := context.WithoutCancel(ctx)
	var deleted, last int64
	var n int64
	err = r.store.Tx(wctx, func(tx *sql.Tx) error {
		if err := r.RecordTx(ctx, tx, Entry{Action: PurgeAction, Target: Target{Type: "audit_log"}, Details: details}); err != nil {
			return err
		}
		var err error
		n, last, err = r.deleteBatch(wctx, tx, where, args, last, maxID)
		return err
	})
	if err != nil {
		return 0, err
	}
	deleted = n
	for n == int64(r.purgeBatch) {
		err := r.store.Tx(wctx, func(tx *sql.Tx) error {
			var err error
			n, last, err = r.deleteBatch(wctx, tx, where, args, last, maxID)
			return err
		})
		if err != nil {
			failed := map[string]any{"query": f.Query, "reason": reason, "count": matched, "deleted": deleted, "error": err.Error()}
			// The failure entry carries the request; the request's own
			// entry would repeat it.
			_ = r.Record(ctx, Entry{Action: PurgeAction, Outcome: OutcomeFailure, Target: Target{Type: "audit_log"}, Details: failed, Status: 500, Code: "internal"})
			Skip(ctx)
			return deleted, &PurgeError{Deleted: deleted, Err: err}
		}
		deleted += n
	}
	return deleted, nil
}

// deleteBatch deletes up to Options.PurgeBatch entries matching where with
// an id above after and up to maxID, lowest first, and returns how many it
// deleted and the highest id among them, or after when none.
func (r *Recorder) deleteBatch(ctx context.Context, tx *sql.Tx, where string, args []any, after, maxID int64) (int64, int64, error) {
	a := append(append([]any{}, args...), after, maxID, r.purgeBatch)
	// #nosec G202 -- where is compiled SQL with placeholders; every value is bound.
	rows, err := tx.QueryContext(ctx, `DELETE FROM audit_events WHERE id IN
		(SELECT id FROM audit_events WHERE `+where+` AND id > ? AND id <= ? ORDER BY id LIMIT ?) RETURNING id`, a...)
	if err != nil {
		return 0, after, fmt.Errorf("audit: purging: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var n int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return 0, after, fmt.Errorf("audit: purging: %w", err)
		}
		n++
		after = max(after, id)
	}
	if err := rows.Err(); err != nil {
		return 0, after, fmt.Errorf("audit: purging: %w", err)
	}
	return n, after, nil
}
