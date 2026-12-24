package audit

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"
)

// RelatedQuery selects the entries about one thing, as a recording's
// export bundle lists the entries about its session (PRD §7.30.3).
type RelatedQuery struct {
	Target Target
	// Since is the earliest entry's time.
	Since time.Time
	// Details selects the entries whose details have any of the keys
	// with its value. The keys are the caller's own, never a user's:
	// they are written into the SQL.
	Details map[string]string
	// Actions, when set, are the only actions selected; Except are
	// actions never selected.
	Actions, Except []string
	// Through, when set, is the last entry id selected, so a second
	// reading sees the same entries as the first.
	Through int64
	// Limit is the most entries read.
	Limit int
}

// relatedBatch is how many entries Related holds in memory at once.
const relatedBatch = 500

// Related calls each with the entries q selects, oldest first, a batch
// at a time, so they are never all in memory and no read stays open
// while each runs. It returns the last entry's id, and more when there
// were more than q.Limit.
func (r *Recorder) Related(ctx context.Context, q RelatedQuery, each func(Event) error) (last int64, more bool, err error) {
	keys := make([]string, 0, len(q.Details))
	for k := range q.Details {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	args := []any{q.Target.Type, q.Target.ID, q.Since.UTC()}
	conds := make([]string, len(keys))
	for i, k := range keys {
		conds[i] = "json_extract(details, '$." + k + "') = ?"
		args = append(args, q.Details[k])
	}
	where := "target_type = ? AND target_id = ? AND at >= ?"
	if len(conds) > 0 {
		where += " AND (" + strings.Join(conds, " OR ") + ")"
	}
	if len(q.Actions) > 0 {
		where += " AND action IN (?" + strings.Repeat(", ?", len(q.Actions)-1) + ")"
		for _, a := range q.Actions {
			args = append(args, a)
		}
	}
	if len(q.Except) > 0 {
		where += " AND action NOT IN (?" + strings.Repeat(", ?", len(q.Except)-1) + ")"
		for _, a := range q.Except {
			args = append(args, a)
		}
	}
	if q.Through > 0 {
		where += " AND id <= ?"
		args = append(args, q.Through)
	}
	read := 0
	for {
		n := min(relatedBatch, q.Limit+1-read)
		batch, err := r.relatedBatch(ctx, where, append(slices.Clip(args), last, n))
		if err != nil {
			return 0, false, err
		}
		for _, ev := range batch {
			if read == q.Limit {
				return last, true, nil
			}
			if err := each(ev); err != nil {
				return 0, false, err
			}
			read++
			last = ev.ID
		}
		if len(batch) < n {
			return last, false, nil
		}
	}
}

// relatedBatch reads up to n entries after an id.
func (r *Recorder) relatedBatch(ctx context.Context, where string, args []any) ([]Event, error) {
	rows, err := r.store.ReadDB().QueryContext(ctx,
		`SELECT `+eventColumns+` FROM audit_events WHERE `+where+` AND id > ? ORDER BY id LIMIT ?`, args...)
	if err != nil {
		return nil, fmt.Errorf("audit: reading related entries: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []Event
	for rows.Next() {
		ev, err := scanEvent(rows)
		if err != nil {
			return nil, fmt.Errorf("audit: reading related entries: %w", err)
		}
		out = append(out, ev)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("audit: reading related entries: %w", err)
	}
	return out, nil
}
