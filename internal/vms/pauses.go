package vms

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/josegonzalez/tidepool/internal/activity"
	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/config"
)

// Pausing auto-termination (§7.8) and extending lifetimes (§7.7.2).
//
// A pause holds the server's idle timer, and its lifetime timer when
// its template's pause.holds_lifetime says so, from when it is set until
// it expires or is removed. The timers count none of the time a pause
// held them, so they resume where they were: timers adds the held time
// to each timer, counting the pause in force up to its expiry, so a
// timer's time is when its action runs if nothing changes. Pauses are
// kept as rows, since the time they held each timer depends on when the
// timer began. An extension adds to the server's current lifetime, up
// to the template's extend.max_total in all. Admins acting as admins
// may pass the template's limits, and pause where pausing is off; each
// such override is audited with the limit it passed.

var (
	// ErrPauseOff means the server's template doesn't allow pausing.
	ErrPauseOff = errors.New("vms: the template doesn't allow pausing")
	// ErrExtendOff means the server's template doesn't allow extending.
	ErrExtendOff = errors.New("vms: the template doesn't allow extending")
	// ErrNotPaused means the server has no pause in force.
	ErrNotPaused = errors.New("vms: the server isn't paused")
	// ErrNoLifetime means the server's lifetime hasn't begun: it hasn't
	// run since it was made or since its lifetime action stopped it.
	ErrNoLifetime = errors.New("vms: the server's lifetime hasn't begun")
)

// Pause is a hold on a server's timers.
type Pause struct {
	ID string
	// SetBy is the id of the user who set it, and SetByName their
	// username.
	SetBy, SetByName string
	// HoldsLifetime is set when it holds the lifetime timer too, as the
	// template said when it was set.
	HoldsLifetime bool
	// Override is set when an admin set it past the template's limits.
	Override  bool
	CreatedAt time.Time
	ExpiresAt time.Time
	// RemovedAt is when it was removed or replaced before it expired,
	// zero otherwise, and RemovedBy who removed it.
	RemovedAt time.Time
	RemovedBy string
}

// End is when the pause stops holding the timers.
func (p Pause) End() time.Time {
	if !p.RemovedAt.IsZero() && p.RemovedAt.Before(p.ExpiresAt) {
		return p.RemovedAt
	}
	return p.ExpiresAt
}

// activeAt reports whether the pause holds the timers at now.
func (p Pause) activeAt(now time.Time) bool {
	return !now.Before(p.CreatedAt) && now.Before(p.End())
}

// PauseAt returns the server's pause in force at now, and whether it
// has one.
func (v VM) PauseAt(now time.Time) (Pause, bool) {
	for _, p := range v.Pauses {
		if p.activeAt(now) {
			return p, true
		}
	}
	return Pause{}, false
}

// held is how long the pauses hold a timer that began at from, counting
// a pause in force up to its expiry; lifetime counts only the pauses
// that hold the lifetime timer.
func held(pauses []Pause, from time.Time, lifetime bool) time.Duration {
	var d time.Duration
	for _, p := range pauses {
		if lifetime && !p.HoldsLifetime {
			continue
		}
		if start, end := latest(p.CreatedAt, from), p.End(); end.After(start) {
			d += end.Sub(start)
		}
	}
	return d
}

// pauseColumns are what scanPause reads, in order.
const pauseColumns = `p.vm_id, p.id, p.set_by, coalesce(u.username, ''), p.holds_lifetime, p.override, p.created_at,
	p.expires_at, p.removed_at, coalesce(p.removed_by, '')`

type querier interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

// pauseChunk is the most servers one query reads the pauses of.
const pauseChunk = 500

// withPauses reads the pauses of the servers in vs into them.
func withPauses(ctx context.Context, q querier, vs []VM) error {
	at := map[string][]int{}
	ids := make([]any, 0, len(vs))
	for i, v := range vs {
		if _, ok := at[v.ID]; !ok {
			ids = append(ids, v.ID)
		}
		at[v.ID] = append(at[v.ID], i)
	}
	for start := 0; start < len(ids); start += pauseChunk {
		chunk := ids[start:min(start+pauseChunk, len(ids))]
		rows, err := q.QueryContext(ctx, `SELECT `+pauseColumns+` FROM pauses p LEFT JOIN users u ON u.id = p.set_by
			WHERE p.vm_id IN (?`+strings.Repeat(", ?", len(chunk)-1)+`) ORDER BY p.created_at, p.rowid`, chunk...)
		if err != nil {
			return fmt.Errorf("vms: reading pauses: %w", err)
		}
		for rows.Next() {
			var vmID string
			var p Pause
			var removed sql.NullTime
			// The columns are the table's, so Scan can't fail.
			_ = rows.Scan(&vmID, &p.ID, &p.SetBy, &p.SetByName, &p.HoldsLifetime, &p.Override, &p.CreatedAt, &p.ExpiresAt,
				&removed, &p.RemovedBy)
			p.RemovedAt = removed.Time
			for _, i := range at[vmID] {
				vs[i].Pauses = append(vs[i].Pauses, p)
			}
		}
		if err := rows.Close(); err != nil {
			return fmt.Errorf("vms: reading pauses: %w", err)
		}
	}
	return nil
}

// PauseRequest is what a pause asks for: an expiry, or a duration from
// now, or neither for the template's longest pause.
type PauseRequest struct {
	ExpiresAt time.Time
	Duration  time.Duration
	// By is the id of the user who sets it.
	By string
	// Admin lets the pause pass the template's limits, as an override.
	Admin bool
}

// Override says that an admin passed a template's limit, and which: the
// limit's key and its value, such as pause.max and 1d, or pause.allowed
// and false.
type Override struct {
	Key   string
	Limit string
}

func (o *Override) details(d map[string]any) {
	if o != nil {
		d["override"], d["limit"] = true, o.Key+"="+o.Limit
	}
}

// pausable are the states a server can't be paused or extended in.
var unpausable = []State{StateTerminating, StateTerminated, StateFailed}

// Pause pauses the server's timers until the request's expiry, in place
// of any pause in force (§7.8). Audited as vm.pause, with the override
// when an admin passed the template's limits.
func (s *Service) Pause(ctx context.Context, id string, req PauseRequest) (VM, *Override, error) {
	var (
		v  VM
		ov *Override
	)
	err := s.feed.Tx(ctx, func(tx *sql.Tx, record activity.RecordFunc) error {
		var err error
		if v, err = get(ctx, tx, id); err != nil {
			return err
		}
		if slices.Contains(unpausable, v.State) {
			return ErrState
		}
		set, err := s.settings(ctx, versions{}, v)
		if err != nil {
			return fmt.Errorf("vms: reading the template of %s: %w", v.ID, err)
		}
		if v, ov, err = s.pauseTx(ctx, tx, record, v, set.Pause, req); err != nil {
			return err
		}
		s.publishTx(tx, StreamState, v)
		return nil
	})
	if err != nil {
		return VM{}, nil, err
	}
	return v, ov, nil
}

// pauseTx checks req against the template's pause rules and records the
// pause in tx, ending any in force. It returns v with its pauses.
func (s *Service) pauseTx(ctx context.Context, tx *sql.Tx, record activity.RecordFunc, v VM, rules config.Pause,
	req PauseRequest) (VM, *Override, error) {
	now := s.clock.Now().UTC()
	field, expires := "duration", now.Add(req.Duration)
	switch {
	case !req.ExpiresAt.IsZero():
		field, expires = "expires_at", req.ExpiresAt.UTC()
	case req.Duration == 0:
		expires = now.Add(rules.Max.Std())
	}
	if !expires.After(now) {
		return VM{}, nil, &InvalidError{Field: field, Problem: "must end in the future"}
	}
	var ov *Override
	switch {
	case !rules.Allowed && !req.Admin:
		return VM{}, nil, ErrPauseOff
	case !rules.Allowed:
		ov = &Override{Key: "pause.allowed", Limit: "false"}
	case expires.Sub(now) > rules.Max.Std() && !req.Admin:
		return VM{}, nil, &InvalidError{Field: field, Problem: "is longer than the template's longest pause of " + config.FormatDuration(rules.Max.Std())}
	case expires.Sub(now) > rules.Max.Std():
		ov = &Override{Key: "pause.max", Limit: config.FormatDuration(rules.Max.Std())}
	}
	res, err := tx.ExecContext(ctx, `UPDATE pauses SET removed_at = ?, removed_by = ? WHERE vm_id = ? AND removed_at IS NULL
		AND expires_at > ?`, now, req.By, v.ID, now)
	if err != nil {
		return VM{}, nil, err
	}
	// SQLite always has the count.
	replaced, _ := res.RowsAffected()
	p := Pause{ID: newID(), SetBy: req.By, HoldsLifetime: rules.HoldsLifetime, Override: ov != nil, CreatedAt: now, ExpiresAt: expires}
	if _, err := tx.ExecContext(ctx, `INSERT INTO pauses (id, vm_id, set_by, holds_lifetime, override, created_at, expires_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)`, p.ID, v.ID, p.SetBy, p.HoldsLifetime, p.Override, p.CreatedAt, p.ExpiresAt); err != nil {
		return VM{}, nil, err
	}
	d := expires.Sub(now).Round(time.Second)
	details := map[string]any{"expires_at": expires.Format(time.RFC3339), "duration": config.FormatDuration(d),
		"holds_lifetime": p.HoldsLifetime, "replaced": replaced > 0}
	ov.details(details)
	if err := s.rec.RecordTx(ctx, tx, audit.Entry{Action: "vm.pause", Target: target(v), Details: details}); err != nil {
		return VM{}, nil, err
	}
	summary := "paused for " + config.FormatDuration(d)
	if ov != nil {
		summary += " (admin override)"
	}
	if err := record(s.entry(ctx, v, "vm.pause", summary)); err != nil {
		return VM{}, nil, err
	}
	if err := s.eventTx(ctx, tx, v.ID, "pause", "paused until "+expires.Format(time.RFC3339)); err != nil {
		return VM{}, nil, err
	}
	v, err = get(ctx, tx, v.ID)
	return v, ov, err
}

// Unpause removes the server's pause in force, so its timers resume
// where they were. Audited as vm.unpause.
func (s *Service) Unpause(ctx context.Context, id, by string) (VM, error) {
	var v VM
	err := s.feed.Tx(ctx, func(tx *sql.Tx, record activity.RecordFunc) error {
		var err error
		if v, err = get(ctx, tx, id); err != nil {
			return err
		}
		now := s.clock.Now().UTC()
		p, ok := v.PauseAt(now)
		if !ok {
			return ErrNotPaused
		}
		if _, err := tx.ExecContext(ctx, `UPDATE pauses SET removed_at = ?, removed_by = ? WHERE id = ?`, now, by, p.ID); err != nil {
			return err
		}
		if err := s.rec.RecordTx(ctx, tx, audit.Entry{Action: "vm.unpause", Target: target(v), Details: map[string]any{
			"expires_at": p.ExpiresAt.Format(time.RFC3339), "set_by": p.SetByName}}); err != nil {
			return err
		}
		if err := record(s.entry(ctx, v, "vm.unpause", "unpaused")); err != nil {
			return err
		}
		if err := s.eventTx(ctx, tx, v.ID, "pause", "unpaused"); err != nil {
			return err
		}
		if v, err = get(ctx, tx, v.ID); err != nil {
			return err
		}
		s.publishTx(tx, StreamState, v)
		return nil
	})
	return v, err
}

// ExtendRequest is what an extension asks for.
type ExtendRequest struct {
	// Duration is how much to add to the lifetime; it must be positive.
	Duration time.Duration
	// By is the id of the user who extends it.
	By string
	// Admin lets the extension pass the template's limits, as an
	// override.
	Admin bool
}

// Extend adds req.Duration to the server's current lifetime, within its
// template's extend rules: extending must be allowed, and the lifetime's
// extensions add up to at most extend.max_total. Audited as vm.extend,
// with the override when an admin passed them.
func (s *Service) Extend(ctx context.Context, id string, req ExtendRequest) (VM, *Override, error) {
	var (
		v  VM
		ov *Override
	)
	if req.Duration < time.Second {
		return VM{}, nil, &InvalidError{Field: "duration", Problem: "must be at least 1s"}
	}
	req.Duration = req.Duration.Truncate(time.Second)
	err := s.feed.Tx(ctx, func(tx *sql.Tx, record activity.RecordFunc) error {
		var err error
		if v, err = get(ctx, tx, id); err != nil {
			return err
		}
		if slices.Contains(unpausable, v.State) {
			return ErrState
		}
		if v.LifetimeStartedAt.IsZero() {
			return ErrNoLifetime
		}
		set, err := s.settings(ctx, versions{}, v)
		if err != nil {
			return fmt.Errorf("vms: reading the template of %s: %w", v.ID, err)
		}
		rules := set.Extend
		total := v.LifetimeExtension + req.Duration
		switch {
		case !rules.Allowed && !req.Admin:
			return ErrExtendOff
		case !rules.Allowed:
			ov = &Override{Key: "extend.allowed", Limit: "false"}
		case total > rules.MaxTotal.Std() && !req.Admin:
			left := max(rules.MaxTotal.Std()-v.LifetimeExtension, 0)
			return &InvalidError{Field: "duration", Problem: fmt.Sprintf("is more than the %s the template's extend.max_total of %s leaves",
				config.FormatDuration(left), config.FormatDuration(rules.MaxTotal.Std()))}
		case total > rules.MaxTotal.Std():
			ov = &Override{Key: "extend.max_total", Limit: config.FormatDuration(rules.MaxTotal.Std())}
		}
		if _, err := tx.ExecContext(ctx, `UPDATE vms SET lifetime_extension_seconds = ? WHERE id = ?`,
			int64(total/time.Second), v.ID); err != nil {
			return err
		}
		v.LifetimeExtension = total
		ends := lifetimeEnd(v, set)
		details := map[string]any{"duration": config.FormatDuration(req.Duration), "total": config.FormatDuration(total),
			"lifetime_ends_at": ends.Format(time.RFC3339)}
		ov.details(details)
		if err := s.rec.RecordTx(ctx, tx, audit.Entry{Action: "vm.extend", Target: target(v), Details: details}); err != nil {
			return err
		}
		summary := "lifetime extended by " + config.FormatDuration(req.Duration)
		if ov != nil {
			summary += " (admin override)"
		}
		if err := record(s.entry(ctx, v, "vm.extend", summary)); err != nil {
			return err
		}
		if err := s.eventTx(ctx, tx, v.ID, "extend", "lifetime extended by "+config.FormatDuration(req.Duration)+
			", to end at "+ends.Format(time.RFC3339)); err != nil {
			return err
		}
		s.publishTx(tx, StreamState, v)
		return nil
	})
	if err != nil {
		return VM{}, nil, err
	}
	return v, ov, nil
}

// lifetimeEnd is when the server's current lifetime ends, with its
// extensions and the time pauses held it, counting a pause in force up
// to its expiry; zero when its lifetime hasn't begun.
func lifetimeEnd(v VM, set config.TemplateSettings) time.Time {
	if v.LifetimeStartedAt.IsZero() {
		return time.Time{}
	}
	return v.LifetimeStartedAt.Add(set.MaxLifetime.Std() + v.LifetimeExtension + held(v.Pauses, v.LifetimeStartedAt, true))
}
