package vms

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math"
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
// timer began; replacing a pause updates its row, and CheckTimers prunes
// the rows no timer or quota reads any more. The time a server spends
// paused in one lifetime, and in one calendar month (UTC), is at most
// the template's pause.max_total, which bounds renewing pauses. An
// extension adds to the server's current lifetime, up to the template's
// extend.max_total in all. Admins acting as admins may pass the
// template's limits, and pause where pausing is off; each such override
// is audited with the limits it passed.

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

const (
	// MaxAhead is the furthest ahead a pause may expire, and the most a
	// lifetime's extensions may add up to, even for an admin: it keeps
	// every deadline a sum of durations well within time.Duration.
	MaxAhead = 100 * config.Year
)

// addSat adds the durations, saturating at the longest time.Duration
// rather than wrapping, so that no deadline wraps into the past.
func addSat(ds ...time.Duration) time.Duration {
	var t time.Duration
	for _, d := range ds {
		if d > 0 && t > math.MaxInt64-d {
			return math.MaxInt64
		}
		t += d
	}
	return t
}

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

// heldIn is how much of from to to the pauses cover, counting a pause in
// force up to its expiry; a zero to is no end. lifetime counts only the
// pauses that hold the lifetime timer.
func heldIn(pauses []Pause, from, to time.Time, lifetime bool) time.Duration {
	var d time.Duration
	for _, p := range pauses {
		if lifetime && !p.HoldsLifetime {
			continue
		}
		start, end := latest(p.CreatedAt, from), p.End()
		if !to.IsZero() && end.After(to) {
			end = to
		}
		if end.After(start) {
			d = addSat(d, end.Sub(start))
		}
	}
	return d
}

// heldUntil is when the last of the pauses that hold a timer and end
// after from ends, in force or not, zero when none does: a timer that
// passed while a pause held it is due when the pause ends, and stays so
// after, so the warnings sent for that time stand (§7.22).
func heldUntil(pauses []Pause, from time.Time, lifetime bool) time.Time {
	var out time.Time
	for _, p := range pauses {
		if (!lifetime || p.HoldsLifetime) && p.End().After(from) {
			out = latest(out, p.End())
		}
	}
	return out
}

// held is how long the pauses hold a timer that began at from.
func held(pauses []Pause, from time.Time, lifetime bool) time.Duration {
	return heldIn(pauses, from, time.Time{}, lifetime)
}

// pauseEnd is the SQL for when the pause in the table or alias t ends.
func pauseEnd(t string) string {
	return "min(coalesce(" + t + ".removed_at, " + t + ".expires_at), " + t + ".expires_at)"
}

// pauseColumns are what scanPauses reads, in order.
const pauseColumns = `p.vm_id, p.id, p.set_by, coalesce(u.username, ''), p.holds_lifetime, p.override, p.created_at,
	p.expires_at, p.removed_at, coalesce(p.removed_by, '')`

type querier interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

// pauseChunk is the most servers one query reads the pauses of.
const pauseChunk = 500

// scanPauses reads the rows of pauseColumns, calling add with each.
func scanPauses(rows *sql.Rows, add func(vmID string, p Pause)) error {
	for rows.Next() {
		var vmID string
		var p Pause
		var removed sql.NullTime
		// The columns are the table's, so Scan can't fail.
		_ = rows.Scan(&vmID, &p.ID, &p.SetBy, &p.SetByName, &p.HoldsLifetime, &p.Override, &p.CreatedAt, &p.ExpiresAt,
			&removed, &p.RemovedBy)
		p.RemovedAt = removed.Time
		add(vmID, p)
	}
	if err := rows.Close(); err != nil {
		return fmt.Errorf("vms: reading pauses: %w", err)
	}
	return nil
}

// withPauses reads into the servers in vs the pauses their timers read:
// those that end after the server's lifetime began or it last reached
// running, whichever is earlier, and all of them when neither happened.
func withPauses(ctx context.Context, q querier, vs []VM) error {
	at := map[string][]int{}
	ids := make([]any, 0, len(vs))
	for i, v := range vs {
		if _, ok := at[v.ID]; !ok {
			ids = append(ids, v.ID)
		}
		at[v.ID] = append(at[v.ID], i)
	}
	const since = `CASE WHEN v.lifetime_started_at IS NULL THEN v.running_since WHEN v.running_since IS NULL
		THEN v.lifetime_started_at ELSE min(v.lifetime_started_at, v.running_since) END`
	for start := 0; start < len(ids); start += pauseChunk {
		chunk := ids[start:min(start+pauseChunk, len(ids))]
		rows, err := q.QueryContext(ctx, `SELECT `+pauseColumns+` FROM pauses p JOIN vms v ON v.id = p.vm_id
			LEFT JOIN users u ON u.id = p.set_by
			WHERE p.vm_id IN (?`+strings.Repeat(", ?", len(chunk)-1)+`) AND (`+since+` IS NULL OR `+pauseEnd("p")+` > `+since+`)
			ORDER BY p.created_at, p.rowid`, chunk...)
		if err != nil {
			return fmt.Errorf("vms: reading pauses: %w", err)
		}
		if err := scanPauses(rows, func(vmID string, p Pause) {
			for _, i := range at[vmID] {
				vs[i].Pauses = append(vs[i].Pauses, p)
			}
		}); err != nil {
			return err
		}
	}
	return nil
}

// pausesSince returns the server's pauses that end after since.
func pausesSince(ctx context.Context, q querier, id string, since time.Time) ([]Pause, error) {
	rows, err := q.QueryContext(ctx, `SELECT `+pauseColumns+` FROM pauses p LEFT JOIN users u ON u.id = p.set_by
		WHERE p.vm_id = ? AND `+pauseEnd("p")+` > ? ORDER BY p.created_at, p.rowid`, id, since)
	if err != nil {
		return nil, fmt.Errorf("vms: reading pauses: %w", err)
	}
	var out []Pause
	err = scanPauses(rows, func(_ string, p Pause) { out = append(out, p) })
	return out, err
}

// prunePauses deletes the pauses that ended before the current calendar
// month and before their server's lifetime began and it last reached
// running, or whose server is terminated: no timer or quota reads them.
func (s *Service) prunePauses(ctx context.Context, now time.Time) error {
	end := pauseEnd("pauses")
	_, err := s.st.DB().ExecContext(ctx, `DELETE FROM pauses WHERE `+end+` < ? AND NOT EXISTS (SELECT 1 FROM vms v
		WHERE v.id = pauses.vm_id AND v.state != ? AND (v.lifetime_started_at < `+end+` OR v.running_since < `+end+`))`,
		monthStart(now), StateTerminated)
	if err != nil {
		return fmt.Errorf("vms: pruning pauses: %w", err)
	}
	return nil
}

// monthStart is the start of t's calendar month in UTC.
func monthStart(t time.Time) time.Time {
	t = t.UTC()
	return time.Date(t.Year(), t.Month(), 1, 0, 0, 0, 0, time.UTC)
}

// PauseRequest is what a pause asks for: an expiry, or a duration from
// now, or neither for as long as is allowed: the template's longest
// pause, or what its pause.max_total leaves when that is less (the full
// longest pause for an admin).
type PauseRequest struct {
	ExpiresAt time.Time
	Duration  time.Duration
	// By is the id of the user who sets it.
	By string
	// Admin lets the pause pass the template's limits, as an override.
	Admin bool
}

// Override says that an admin passed some of a template's limits, and
// which: each limit's key and value, such as pause.max=1d or
// pause.allowed=false.
type Override struct {
	Limits []string
}

// pass adds the limit key, of value, to the override o, making it when
// nil, and returns it.
func (o *Override) pass(key, value string) *Override {
	if o == nil {
		o = &Override{}
	}
	o.Limits = append(o.Limits, key+"="+value)
	return o
}

// Limit is the limits the override passed, as one text.
func (o *Override) Limit() string {
	return strings.Join(o.Limits, ", ")
}

func (o *Override) details(d map[string]any) {
	if o != nil {
		d["override"], d["limit"] = true, o.Limit()
	}
}

// unpausable are the states a server can't be paused, unpaused or
// extended in.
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
// pause in tx, in place of any in force. It returns v with its pauses.
func (s *Service) pauseTx(ctx context.Context, tx *sql.Tx, record activity.RecordFunc, v VM, rules config.Pause,
	req PauseRequest) (VM, *Override, error) {
	now := s.clock.Now().UTC()
	if !rules.Allowed && !req.Admin {
		return VM{}, nil, ErrPauseOff
	}
	// The pauses the totals count, read only when the template allows
	// pausing, since only then do its limits apply.
	var ps []Pause
	if rules.Allowed {
		since := monthStart(now)
		if !v.LifetimeStartedAt.IsZero() && v.LifetimeStartedAt.Before(since) {
			since = v.LifetimeStartedAt
		}
		var err error
		if ps, err = pausesSince(ctx, tx, v.ID, since); err != nil {
			return VM{}, nil, err
		}
	}
	field, expires := "duration", now.Add(req.Duration)
	switch {
	case !req.ExpiresAt.IsZero():
		field, expires = "expires_at", req.ExpiresAt.UTC()
	case req.Duration == 0 && rules.Max <= 0:
		return VM{}, nil, &InvalidError{Field: field, Problem: "is needed, since the template turns pausing off and sets no longest pause"}
	case req.Duration == 0 && rules.Allowed && !req.Admin:
		// No duration asks for as long as is allowed: the longest pause,
		// or less when the totals leave less. When they leave nothing, a
		// second is asked for, which the totals refuse below, saying
		// whether the lifetime or the month has nothing left.
		left := max(pauseLeft(ps, v.LifetimeStartedAt, now, rules.MaxTotal.Std()), time.Second)
		expires = now.Add(min(rules.Max.Std(), left))
	case req.Duration == 0:
		expires = now.Add(rules.Max.Std())
	}
	if !expires.After(now) {
		return VM{}, nil, &InvalidError{Field: field, Problem: "must end in the future"}
	}
	d := expires.Sub(now)
	if d > MaxAhead {
		return VM{}, nil, &InvalidError{Field: field, Problem: "must end within " + config.FormatDuration(MaxAhead)}
	}
	var ov *Override
	if !rules.Allowed {
		ov = ov.pass("pause.allowed", "false")
	} else {
		if d > rules.Max.Std() {
			if !req.Admin {
				return VM{}, nil, &InvalidError{Field: field, Problem: "is longer than the template's longest pause of " + config.FormatDuration(rules.Max.Std())}
			}
			ov = ov.pass("pause.max", config.FormatDuration(rules.Max.Std()))
		}
		if problem := totalProblem(ps, v.LifetimeStartedAt, now, expires, rules.MaxTotal.Std()); problem != "" {
			if !req.Admin {
				return VM{}, nil, &InvalidError{Field: field, Problem: problem}
			}
			ov = ov.pass("pause.max_total", config.FormatDuration(rules.MaxTotal.Std()))
		}
	}
	in, replacing := v.PauseAt(now)
	if replacing && in.HoldsLifetime == rules.HoldsLifetime {
		// The pause in force goes on to the new expiry, so a server's
		// pauses stay few however often it is paused again.
		if _, err := tx.ExecContext(ctx, `UPDATE pauses SET expires_at = ?, set_by = ?, override = ? WHERE id = ?`,
			expires, req.By, ov != nil, in.ID); err != nil {
			return VM{}, nil, err
		}
	} else {
		if replacing {
			if _, err := tx.ExecContext(ctx, `UPDATE pauses SET removed_at = ?, removed_by = ? WHERE id = ?`, now, req.By, in.ID); err != nil {
				return VM{}, nil, err
			}
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO pauses (id, vm_id, set_by, holds_lifetime, override, created_at, expires_at)
			VALUES (?, ?, ?, ?, ?, ?, ?)`, newID(), v.ID, req.By, rules.HoldsLifetime, ov != nil, now, expires); err != nil {
			return VM{}, nil, err
		}
	}
	d = d.Round(time.Second)
	details := map[string]any{"expires_at": expires.Format(time.RFC3339), "duration": config.FormatDuration(d),
		"holds_lifetime": rules.HoldsLifetime, "replaced": replacing}
	if replacing {
		details["replaced_set_by"], details["replaced_expires_at"], details["replaced_override"] =
			in.SetByName, in.ExpiresAt.UTC().Format(time.RFC3339), in.Override
	}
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
	v, err := get(ctx, tx, v.ID)
	return v, ov, err
}

// totalProblem checks the time the server would spend paused, with a new
// pause from now to expires in place of the pause in force among ps,
// against the template's pause.max_total: in the lifetime that began at
// lifetime (only the new pause when it hasn't begun), and in the current
// calendar month (UTC). A later month holds no other pause yet, so the
// new pause's part of it is within the lifetime's total. It returns why
// the pause would pass the total, "" when it wouldn't.
func totalProblem(ps []Pause, lifetime, now, expires time.Time, maxTotal time.Duration) string {
	plan := append(replaced(ps, now), Pause{CreatedAt: now, ExpiresAt: expires})
	added := plan[len(plan)-1:]
	limit := config.FormatDuration(maxTotal)
	left := func(total, part time.Duration) string {
		if l := maxTotal - (total - part); l > 0 {
			return config.FormatDuration(l)
		}
		// FormatDuration says "off" for 0.
		return "0s"
	}
	from := now
	if !lifetime.IsZero() {
		from = lifetime
	}
	if total := held(plan, from, false); total > maxTotal {
		return fmt.Sprintf("is more than the %s the template's pause.max_total of %s leaves this lifetime",
			left(total, held(added, from, false)), limit)
	}
	m := monthStart(now)
	next := m.AddDate(0, 1, 0)
	if total := heldIn(plan, m, next, false); total > maxTotal {
		return fmt.Sprintf("is more than the %s the template's pause.max_total of %s leaves this month",
			left(total, heldIn(added, m, next, false)), limit)
	}
	return ""
}

// replaced returns a copy of ps, with room for one more, in which the
// pause in force at now is removed at now, as a new pause replaces it.
func replaced(ps []Pause, now time.Time) []Pause {
	out := make([]Pause, 0, len(ps)+1)
	for _, p := range ps {
		if p.activeAt(now) {
			p.RemovedAt = now
		}
		out = append(out, p)
	}
	return out
}

// pauseLeft is the longest pause from now, in whole seconds, that
// totalProblem allows: what pause.max_total leaves of the lifetime that
// began at lifetime and, when the pause would end within the current
// calendar month, of that month. It is 0 or less when nothing is left.
func pauseLeft(ps []Pause, lifetime, now time.Time, maxTotal time.Duration) time.Duration {
	plan := replaced(ps, now)
	from := now
	if !lifetime.IsZero() {
		from = lifetime
	}
	left := maxTotal - held(plan, from, false)
	m := monthStart(now)
	next := m.AddDate(0, 1, 0)
	// Only the part of the pause before next counts toward this month,
	// so what the month leaves limits the pause only when it would end
	// before next.
	if month := maxTotal - heldIn(plan, m, next, false); now.Add(month).Before(next) {
		left = min(left, month)
	}
	return left.Truncate(time.Second)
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
		if slices.Contains(unpausable, v.State) {
			return ErrState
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
			"expires_at": p.ExpiresAt.UTC().Format(time.RFC3339), "set_by": p.SetByName, "override": p.Override}}); err != nil {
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
// extensions add up to at most extend.max_total, and never past
// MaxAhead. Audited as vm.extend, with the override when an admin passed
// them.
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
		if total < v.LifetimeExtension || total > MaxAhead {
			return &InvalidError{Field: "duration", Problem: "would bring the lifetime's extensions past " + config.FormatDuration(MaxAhead)}
		}
		switch {
		case !rules.Allowed && !req.Admin:
			return ErrExtendOff
		case !rules.Allowed:
			ov = ov.pass("extend.allowed", "false")
		case total > rules.MaxTotal.Std() && !req.Admin:
			left := max(rules.MaxTotal.Std()-v.LifetimeExtension, 0)
			return &InvalidError{Field: "duration", Problem: fmt.Sprintf("is more than the %s the template's extend.max_total of %s leaves",
				config.FormatDuration(left), config.FormatDuration(rules.MaxTotal.Std()))}
		case total > rules.MaxTotal.Std():
			ov = ov.pass("extend.max_total", config.FormatDuration(rules.MaxTotal.Std()))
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
// to its expiry. Its lifetime must have begun.
func lifetimeEnd(v VM, set config.TemplateSettings) time.Time {
	return v.LifetimeStartedAt.Add(addSat(set.MaxLifetime.Std(), v.LifetimeExtension, held(v.Pauses, v.LifetimeStartedAt, true)))
}
