package quotas

import (
	"context"
	"database/sql"
	"fmt"
	"time"
)

// Paused time (§7.8, §7.21.1): the hours a server spent paused don't
// count toward the server-hours quota, while its cost still accrues. The
// ledger keeps instance hours, so the quota subtracts from each period
// the time the server's pauses overlap it. A server's pauses never
// overlap each other: a new one ends the one in force.

// interval is a span of time, from start up to end.
type interval struct{ start, end time.Time }

// pausesOf returns the user's servers' pauses that end after since, by
// server id.
func pausesOf(ctx context.Context, q Querier, userID string, since time.Time) (map[string][]interval, error) {
	rows, err := q.QueryContext(ctx, `SELECT p.vm_id, p.created_at, p.expires_at, p.removed_at FROM pauses p
		JOIN vms v ON v.id = p.vm_id WHERE v.owner_id = ? AND min(coalesce(p.removed_at, p.expires_at), p.expires_at) > ?`,
		userID, since)
	if err != nil {
		return nil, fmt.Errorf("quotas: reading pauses: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := map[string][]interval{}
	for rows.Next() {
		var id string
		var from, expires time.Time
		var removed sql.NullTime
		if err := rows.Scan(&id, &from, &expires, &removed); err != nil {
			return nil, err
		}
		end := expires
		if removed.Valid && removed.Time.Before(expires) {
			end = removed.Time
		}
		if end.After(since) {
			out[id] = append(out[id], interval{from, end})
		}
	}
	return out, rows.Err()
}

// pausedIn is how much of from to to the pauses cover.
func pausedIn(pauses []interval, from, to time.Time) time.Duration {
	var d time.Duration
	for _, p := range pauses {
		start, end := p.start, p.end
		if start.Before(from) {
			start = from
		}
		if end.After(to) {
			end = to
		}
		if end.After(start) {
			d += end.Sub(start)
		}
	}
	return d
}
