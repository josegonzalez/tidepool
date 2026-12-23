package vms

import (
	"context"
	"database/sql"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/josegonzalez/tidepool/internal/activity"
	"github.com/josegonzalez/tidepool/internal/config"
)

// Warnings before a server's idle and lifetime actions and before its
// pause ends (§7.22, §7.7.2), at the template's warning times. A sent
// warning is kept per server, reason, deadline and lead (vm_warnings),
// so a restart neither sends one again nor skips one. A warning stands
// for its timer while the deadline moves later by less than its lead, or
// moves earlier, so a short extension or pause doesn't arm it again; a
// deadline that moves later by the lead or more has it sent again. An
// action never runs before a warning that stands, sent for its deadline
// or an earlier one, has had its lead (a deadline brought forward, as by
// removing a pause, runs as it is now), and a
// timer none of whose warnings stands, as after a control server that
// was down past the deadline or a pause that ended past it, has its
// longest due warning sent at once and its action put back by that lead.

// ReasonPause is a warning before a server's pause ends.
const ReasonPause = "pause"

// StreamWarning is a server whose pending warning changed: a warning
// was sent, or the deadline one warned of moved. Its data is a
// WarningEvent.
const StreamWarning = "warning"

// WarningEvent is a StreamWarning's data.
type WarningEvent struct {
	VMID    string
	OwnerID string
	// Warning is the server's pending warning, nil when it has none.
	Warning *Warning
}

// Warning is a warning a server was sent before an action or the end of
// its pause.
type Warning struct {
	// Reason is ReasonIdle, ReasonLifetime or ReasonPause.
	Reason string
	// Action is what runs at At, ActionStop or ActionTerminate; "" for a
	// pause, which only ends.
	Action string
	// At is when the action runs or the pause ends, if nothing changes.
	At time.Time
	// WarnedAt is when the latest warning for At was sent.
	WarnedAt time.Time
}

// Phrase is what the warning says at now, without the server's name:
// "stops for being idle in 15 minutes", "terminates for reaching its
// lifetime in 1 minute" or "pause ends in 15 minutes".
func (w Warning) Phrase(now time.Time) string {
	// A warning never says "in 0 seconds".
	left := Humanize(max(w.At.Sub(now), time.Second))
	verb := "stops"
	if w.Action == ActionTerminate {
		verb = "terminates"
	}
	switch w.Reason {
	case ReasonPause:
		return "pause ends in " + left
	case ReasonLifetime:
		return verb + " for reaching its lifetime in " + left
	}
	return verb + " for being idle in " + left
}

// Message is the warning as sessions on the server read it at now:
// "brave-otter stops for being idle in 15 minutes", or "brave-otter's
// pause ends in 15 minutes".
func (w Warning) Message(name string, now time.Time) string {
	if w.Reason == ReasonPause {
		return name + "'s " + w.Phrase(now)
	}
	return name + " " + w.Phrase(now)
}

// Humanize writes a duration for people: "45 seconds", "15 minutes",
// "1 hour", "2 hours 30 minutes".
func Humanize(d time.Duration) string {
	d = max(d, 0).Round(time.Second)
	if d < time.Minute {
		return plural(int(d/time.Second), "second")
	}
	d = d.Round(time.Minute)
	if d < time.Hour {
		return plural(int(d/time.Minute), "minute")
	}
	out := plural(int(d/time.Hour), "hour")
	if m := int(d % time.Hour / time.Minute); m > 0 {
		out += " " + plural(m, "minute")
	}
	return out
}

func plural(n int, unit string) string {
	if n == 1 {
		return "1 " + unit
	}
	return strconv.Itoa(n) + " " + unit + "s"
}

// sentWarning is a warning that was sent: a vm_warnings row.
type sentWarning struct {
	reason   string
	deadline int64
	lead     time.Duration
	sentAt   time.Time
	// held is a warning that put its action back, sent when none of the
	// timer's stood: the action waits until it has had its lead.
	held bool
}

// deadlineKey is a deadline as vm_warnings keeps it.
func deadlineKey(t time.Time) int64 { return t.Unix() }

// counts reports whether the sent warning r stands for the timer of its
// reason whose deadline is now key: the deadline it warned of moved later
// by less than its lead, or moved earlier. A deadline that moved later by
// its lead or more arms it again.
func (r sentWarning) counts(key int64) bool {
	return r.deadline > key-int64(r.lead/time.Second)
}

// leadsOf are a template's warning times, longest first, each once.
func leadsOf(set config.TemplateSettings) []time.Duration {
	var out []time.Duration
	for _, w := range set.Warnings {
		if d := w.Std(); d > 0 && !slices.Contains(out, d) {
			out = append(out, d)
		}
	}
	slices.Sort(out)
	slices.Reverse(out)
	return out
}

// warnPlan is what a timer check does about a server's warnings.
type warnPlan struct {
	// t are the server's timers with each action put back as its
	// warnings need, and its pending warning.
	t Timers
	// record are the warnings to record as sent now, and send those to
	// send: at most one for each reason.
	record []sentWarning
	send   []Warning
	// stale are sent warnings that stand for no timer any more and whose
	// deadlines passed, to delete.
	stale []sentWarning
	// next is when the next warning is due, zero when none is.
	next time.Time
}

// timerPlan is what a timer check does about the warnings of one timer.
type timerPlan struct {
	reason, action string
	// at is when the action runs or the pause ends.
	at time.Time
	// rows are the timer's warnings that stand: those sent before and
	// those recorded now.
	rows, record []sentWarning
	send         bool
	next         time.Time
}

// warning is the timer's warning sent now.
func (tp timerPlan) warning(now time.Time) Warning {
	return Warning{Reason: tp.reason, Action: tp.action, At: tp.at, WarnedAt: now}
}

// planTimer works out the warnings of the timer of reason, whose deadline
// is d, at the warning times leads (longest first), given the warnings
// sent. With hold, the timer's action never runs before a warning that
// stands, sent for its deadline or an earlier one, has had its lead, and
// a timer none of whose warnings stands has
// its longest due warning sent now and its action put back by that lead;
// the shorter ones follow. Without hold, as for a pause's end, the
// warnings due are recorded and one is sent. removed reports whether a
// pause of this timer was removed early after a time, which releases the
// hold of a warning sent before then for a later deadline. A warning
// whose deadline has passed isn't sent: the action runs.
func planTimer(reason, action string, d time.Time, leads []time.Duration, sent []sentWarning, now time.Time, hold bool,
	removed func(after time.Time) bool) timerPlan {
	key := deadlineKey(d)
	tp := timerPlan{reason: reason, action: action, at: d}
	for _, r := range sent {
		if r.reason == reason && r.counts(key) {
			tp.rows = append(tp.rows, r)
			// A warning of this deadline or an earlier one holds the
			// action only when it put the action back. One of a later
			// deadline, one that moved earlier, holds it to its lead,
			// as when an offline agent came back, unless a pause removed
			// since it was sent brought the deadline forward: then the
			// user brought it forward.
			switch {
			case !hold:
			case r.deadline <= key && r.held, r.deadline > key && !removed(r.sentAt):
				tp.at = latest(tp.at, r.sentAt.Add(r.lead))
			}
		}
	}
	warned := len(tp.rows) > 0
	var due []time.Duration
	for _, lead := range leads {
		if !hasLead(tp.rows, lead) && !now.Before(tp.at.Add(-lead)) {
			due = append(due, lead)
		}
	}
	held := hold && !warned && len(due) > 0
	if held {
		// Never warned, as after a restart past the deadline or a pause
		// that ended past it: the longest due warning gets its full
		// lead, and the shorter ones aren't due yet.
		tp.at = latest(tp.at, now.Add(due[0]))
		due = due[:1]
	}
	for _, lead := range due {
		r := sentWarning{reason: reason, deadline: key, lead: lead, sentAt: now, held: held}
		tp.rows = append(tp.rows, r)
		tp.record = append(tp.record, r)
	}
	tp.send = len(due) > 0 && tp.at.Sub(now) >= time.Second
	for _, lead := range leads {
		if !hasLead(tp.rows, lead) && now.Before(tp.at.Add(-lead)) {
			tp.next = earliest(tp.next, tp.at.Add(-lead))
		}
	}
	return tp
}

// planWarnings works out the warnings of a server whose timers at now
// are t, made from a template with the warning times leads (longest
// first), given the warnings it was sent. Warnings before a pause ends
// are sent only to a running server, and only for times shorter than
// the pause, as when it was set.
func planWarnings(t Timers, pauses []Pause, leads []time.Duration, running bool, sent []sentWarning, now time.Time) warnPlan {
	p := warnPlan{t: t}
	var plans []timerPlan
	if len(leads) > 0 {
		var life *timerPlan
		if !t.LifetimeAt.IsZero() {
			lp := planTimer(ReasonLifetime, t.LifetimeAction, t.LifetimeAt, leads, sent, now, true, removedAfter(pauses, true))
			p.t.LifetimeAt, life = lp.at, &lp
			plans = append(plans, lp)
		}
		if !t.IdleAt.IsZero() {
			// An idle action due no earlier than the lifetime's never runs:
			// the lifetime's runs first, and only it is warned of. Its time
			// stays no earlier than the lifetime's, so it doesn't run.
			ip := planTimer(ReasonIdle, t.IdleAction, t.IdleAt, leads, sent, now, true, removedAfter(pauses, false))
			if life == nil || ip.at.Before(life.at) {
				plans = append(plans, ip)
				p.t.IdleAt = ip.at
			} else {
				p.t.IdleAt = latest(t.IdleAt, life.at)
			}
		}
		if pa := t.Pause; running && pa != nil && pa.End().After(now) && !sameTime(pa.End(), p.t.IdleAt) && !sameTime(pa.End(), p.t.LifetimeAt) {
			// The end of a pause that an action follows at once is that
			// action's warning's to say.
			var short []time.Duration
			for _, lead := range leads {
				if lead < pa.End().Sub(pa.CreatedAt) {
					short = append(short, lead)
				}
			}
			plans = append(plans, planTimer(ReasonPause, "", pa.End(), short, sent, now, false, nil))
		}
	}
	// pending is the earliest deadline to come one of whose warnings
	// stands.
	var pending *Warning
	standing := map[sentWarning]bool{}
	for _, tp := range plans {
		p.record = append(p.record, tp.record...)
		p.next = earliest(p.next, tp.next)
		if tp.send {
			p.send = append(p.send, tp.warning(now))
		}
		var warned time.Time
		for _, r := range tp.rows {
			standing[r] = true
			warned = latest(warned, r.sentAt)
		}
		if !warned.IsZero() && tp.at.After(now) && (pending == nil || tp.at.Before(pending.At)) {
			pending = &Warning{Reason: tp.reason, Action: tp.action, At: tp.at, WarnedAt: warned}
		}
	}
	// A warning that stands for no timer is kept while its deadline is to
	// come, so a deadline that moves back, as when a pause is removed,
	// finds it again.
	for _, r := range sent {
		if !standing[r] && r.deadline < now.Unix() {
			p.stale = append(p.stale, r)
		}
	}
	p.t.Warning = pending
	return p
}

// removedAfter reports whether one of the pauses that hold the lifetime
// (with lifetime) or the idle timer was removed or replaced before it
// expired, at or after a time.
func removedAfter(pauses []Pause, lifetime bool) func(after time.Time) bool {
	return func(after time.Time) bool {
		return slices.ContainsFunc(pauses, func(p Pause) bool {
			return (!lifetime || p.HoldsLifetime) && !p.RemovedAt.IsZero() && p.RemovedAt.Before(p.ExpiresAt) && !p.RemovedAt.Before(after)
		})
	}
}

// sameTime reports whether a and b are the same second, a not zero.
func sameTime(a, b time.Time) bool {
	return !a.IsZero() && !b.IsZero() && deadlineKey(a) == deadlineKey(b)
}

func hasLead(rows []sentWarning, lead time.Duration) bool {
	return slices.ContainsFunc(rows, func(r sentWarning) bool { return r.lead == lead })
}

// earliest is the earlier of a and b, ignoring zero.
func earliest(a, b time.Time) time.Time {
	if a.IsZero() || (!b.IsZero() && b.Before(a)) {
		return b
	}
	return a
}

// warningChunk is the most servers one query reads the warnings of.
const warningChunk = 500

// sentWarnings reads the warnings sent to the servers ids, all of them
// when ids is nil.
func sentWarnings(ctx context.Context, q querier, ids []string) (map[string][]sentWarning, error) {
	out := map[string][]sentWarning{}
	read := func(where string, args ...any) error {
		rows, err := q.QueryContext(ctx, `SELECT vm_id, reason, deadline, lead_seconds, sent_at, held FROM vm_warnings`+where, args...)
		if err != nil {
			return fmt.Errorf("vms: reading sent warnings: %w", err)
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var id string
			var r sentWarning
			var lead int64
			if err := rows.Scan(&id, &r.reason, &r.deadline, &lead, &r.sentAt, &r.held); err != nil {
				return fmt.Errorf("vms: reading sent warnings: %w", err)
			}
			r.lead = time.Duration(lead) * time.Second
			out[id] = append(out[id], r)
		}
		return rows.Err()
	}
	if ids == nil {
		return out, read("")
	}
	for start := 0; start < len(ids); start += warningChunk {
		chunk := ids[start:min(start+warningChunk, len(ids))]
		args := make([]any, len(chunk))
		for i, id := range chunk {
			args[i] = id
		}
		if err := read(` WHERE vm_id IN (?`+strings.Repeat(", ?", len(chunk)-1)+`)`, args...); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// pruneWarnings deletes the sent warnings of servers that are neither
// running nor stopped, which have no timers, and those of the idle timer
// and pauses of servers that aren't running: a start begins a new idle
// timer.
func (s *Service) pruneWarnings(ctx context.Context) error {
	_, err := s.st.DB().ExecContext(ctx, `DELETE FROM vm_warnings WHERE NOT EXISTS (SELECT 1 FROM vms v
		WHERE v.id = vm_warnings.vm_id AND (v.state = ? OR (v.state = ? AND vm_warnings.reason = ?)))`,
		StateRunning, StateStopped, ReasonLifetime)
	if err != nil {
		return fmt.Errorf("vms: pruning sent warnings: %w", err)
	}
	return nil
}

// applyWarnings records what p says for the server v: the warnings sent
// now, with a lifecycle entry in the activity feed for the one sent, and
// the deletion of those that went stale. It publishes the server's
// pending warning when it changed, and tells the OnWarning functions of
// the warning sent.
func (s *Service) applyWarnings(ctx context.Context, v VM, p warnPlan) error {
	changed := s.pending.changed(v.ID, p.t.Warning)
	if len(p.record) == 0 && len(p.stale) == 0 && !changed {
		return nil
	}
	now := s.clock.Now().UTC()
	err := s.feed.Tx(ctx, func(tx *sql.Tx, record activity.RecordFunc) error {
		for _, r := range p.stale {
			if _, err := tx.ExecContext(ctx, `DELETE FROM vm_warnings WHERE vm_id = ? AND reason = ? AND deadline = ? AND lead_seconds = ?`,
				v.ID, r.reason, r.deadline, int64(r.lead/time.Second)); err != nil {
				return err
			}
		}
		for _, r := range p.record {
			if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO vm_warnings (vm_id, reason, deadline, lead_seconds, sent_at, held)
				VALUES (?, ?, ?, ?, ?, ?)`, v.ID, r.reason, r.deadline, int64(r.lead/time.Second), r.sentAt, r.held); err != nil {
				return err
			}
		}
		for _, w := range p.send {
			if err := record(s.entry(ctx, v, "vm.warning", "warning  "+w.Phrase(now))); err != nil {
				return err
			}
		}
		if changed || len(p.send) > 0 {
			s.publishTx(tx, StreamWarning, WarningEvent{VMID: v.ID, OwnerID: v.OwnerID, Warning: p.t.Warning})
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("vms: recording the warnings of %s: %w", v.ID, err)
	}
	s.pending.set(v.ID, p.t.Warning)
	for _, w := range p.send {
		s.warned.call(context.WithoutCancel(ctx), v, w)
	}
	return nil
}

// pendingWarnings are the pending warnings last published, by server, so
// a check publishes one that changed, as when the deadline it warned of
// moved, once.
type pendingWarnings struct {
	mu sync.Mutex
	m  map[string]Warning
}

// changed reports whether w differs from the server's warning last
// published.
func (p *pendingWarnings) changed(id string, w *Warning) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	last, ok := p.m[id]
	if w == nil {
		return ok
	}
	return !ok || last.Reason != w.Reason || !last.At.Equal(w.At) || !last.WarnedAt.Equal(w.WarnedAt)
}

func (p *pendingWarnings) set(id string, w *Warning) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if w == nil {
		delete(p.m, id)
		return
	}
	if p.m == nil {
		p.m = map[string]Warning{}
	}
	p.m[id] = *w
}

// prune forgets the servers not in keep.
func (p *pendingWarnings) prune(keep map[string]bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for id := range p.m {
		if !keep[id] {
			delete(p.m, id)
		}
	}
}

// warnHooks are the functions told of each warning sent.
type warnHooks struct {
	mu  sync.Mutex
	fns []func(ctx context.Context, v VM, w Warning)
}

func (h *warnHooks) add(fn func(ctx context.Context, v VM, w Warning)) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.fns = append(h.fns, fn)
}

// call runs each function in turn.
func (h *warnHooks) call(ctx context.Context, v VM, w Warning) {
	h.mu.Lock()
	fns := slices.Clone(h.fns)
	h.mu.Unlock()
	for _, fn := range fns {
		fn(ctx, v, w)
	}
}

// OnWarning adds a function told of each warning a server is sent, once
// it is recorded: the gateway and the server's agent write it into the
// server's sessions (§7.22), and integrations (§7.32) will send it on.
// Each is called in turn from the timer check, so one that may block, as
// on a session or an agent slow to take the notice, must hand the work
// to a goroutine of its own.
func (s *Service) OnWarning(fn func(ctx context.Context, v VM, w Warning)) { s.warned.add(fn) }
