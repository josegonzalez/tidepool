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
// so a restart neither sends one again nor skips one. An action never
// runs before its warnings: when a deadline comes, or already passed,
// before a warning was sent (a pause that ended past the idle timeout,
// a control server that was down, timers that changed), the warning goes
// out at once and the action waits its full lead, so the timers' times
// already count it. A deadline that moves, as with activity, a pause or
// an extension, has none of its warnings sent, so they are sent again
// for the new one.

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
	left := Humanize(w.At.Sub(now))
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
}

// deadlineKey is a deadline as vm_warnings keeps it.
func deadlineKey(t time.Time) int64 { return t.Unix() }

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
	// stale are sent warnings of deadlines that moved, to delete.
	stale []sentWarning
	// next is when the next warning is due, zero when none is.
	next time.Time
}

// planWarnings works out the warnings of a server whose timers at now
// are t, made from a template with the warning times leads (longest
// first), given the warnings it was sent. Warnings before a pause ends
// are sent only to a running server, and only for times shorter than
// the pause, as when it was set.
func planWarnings(t Timers, leads []time.Duration, running bool, sent []sentWarning, now time.Time) warnPlan {
	p := warnPlan{t: t}
	if len(leads) == 0 {
		p.stale = sent
		return p
	}
	armed := map[string]int64{}
	// pending is the earliest deadline one of whose warnings was sent.
	var pending *Warning
	note := func(reason, action string, at time.Time, rows []sentWarning) {
		var warned time.Time
		for _, r := range rows {
			warned = latest(warned, r.sentAt)
		}
		if warned.IsZero() || !at.After(now) || (pending != nil && !at.Before(pending.At)) {
			return
		}
		pending = &Warning{Reason: reason, Action: action, At: at, WarnedAt: warned}
	}
	// action puts back the action of reason, whose timer says d, so each
	// of its warnings has its full lead, sending at most one now.
	action := func(reason, act string, d time.Time) time.Time {
		key := deadlineKey(d)
		armed[reason] = key
		rows := sentFor(sent, reason, key)
		at := d
		for _, r := range rows {
			at = latest(at, r.sentAt.Add(r.lead))
		}
		sentNow := false
		for _, lead := range leads {
			if hasLead(rows, lead) {
				continue
			}
			if now.Before(at.Add(-lead)) {
				p.next = earliest(p.next, at.Add(-lead))
				continue
			}
			// At most one is due: once sent, the rest are a lead away.
			r := sentWarning{reason: reason, deadline: key, lead: lead, sentAt: now}
			rows = append(rows, r)
			p.record = append(p.record, r)
			at = latest(at, now.Add(lead))
			sentNow = true
		}
		if sentNow {
			p.send = append(p.send, Warning{Reason: reason, Action: act, At: at, WarnedAt: now})
		}
		note(reason, act, at, rows)
		return at
	}
	if !t.LifetimeAt.IsZero() {
		p.t.LifetimeAt = action(ReasonLifetime, t.LifetimeAction, t.LifetimeAt)
	}
	// An idle action due no earlier than the lifetime's never runs: the
	// lifetime's runs first.
	if !t.IdleAt.IsZero() && (p.t.LifetimeAt.IsZero() || t.IdleAt.Before(p.t.LifetimeAt)) {
		p.t.IdleAt = action(ReasonIdle, t.IdleAction, t.IdleAt)
	}
	if pa := t.Pause; running && pa != nil && pa.End().After(now) && !sameTime(pa.End(), p.t.IdleAt) && !sameTime(pa.End(), p.t.LifetimeAt) {
		// The end of a pause that an action follows at once is that
		// action's warning's to say.
		end := pa.End()
		key := deadlineKey(end)
		armed[ReasonPause] = key
		rows := sentFor(sent, ReasonPause, key)
		var due []time.Duration
		for _, lead := range leads {
			switch {
			case hasLead(rows, lead) || lead >= end.Sub(pa.CreatedAt):
			case now.Before(end.Add(-lead)):
				p.next = earliest(p.next, end.Add(-lead))
			default:
				due = append(due, lead)
			}
		}
		// Of several due at once, as after a restart, the shortest is
		// sent, and the others count as sent.
		for _, lead := range due {
			r := sentWarning{reason: ReasonPause, deadline: key, lead: lead, sentAt: now}
			rows = append(rows, r)
			p.record = append(p.record, r)
		}
		if len(due) > 0 {
			p.send = append(p.send, Warning{Reason: ReasonPause, At: end, WarnedAt: now})
		}
		note(ReasonPause, "", end, rows)
	}
	for _, r := range sent {
		if key, ok := armed[r.reason]; !ok || key != r.deadline {
			p.stale = append(p.stale, r)
		}
	}
	p.t.Warning = pending
	return p
}

// sameTime reports whether a and b are the same second, a not zero.
func sameTime(a, b time.Time) bool {
	return !a.IsZero() && !b.IsZero() && deadlineKey(a) == deadlineKey(b)
}

func sentFor(sent []sentWarning, reason string, key int64) []sentWarning {
	var out []sentWarning
	for _, r := range sent {
		if r.reason == reason && r.deadline == key {
			out = append(out, r)
		}
	}
	return out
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
		rows, err := q.QueryContext(ctx, `SELECT vm_id, reason, deadline, lead_seconds, sent_at FROM vm_warnings`+where, args...)
		if err != nil {
			return fmt.Errorf("vms: reading sent warnings: %w", err)
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var id string
			var r sentWarning
			var lead int64
			if err := rows.Scan(&id, &r.reason, &r.deadline, &lead, &r.sentAt); err != nil {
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
// running nor stopped: they have no timers.
func (s *Service) pruneWarnings(ctx context.Context) error {
	_, err := s.st.DB().ExecContext(ctx, `DELETE FROM vm_warnings WHERE NOT EXISTS (SELECT 1 FROM vms v
		WHERE v.id = vm_warnings.vm_id AND v.state IN (?, ?))`, StateRunning, StateStopped)
	if err != nil {
		return fmt.Errorf("vms: pruning sent warnings: %w", err)
	}
	return nil
}

// applyWarnings records what p says for the server v: the warnings sent
// now, with a lifecycle entry in the activity feed for the one sent, and
// the deletion of those whose deadlines moved. It publishes the server's
// pending warning when it changed, and tells the OnWarning functions of
// the warning sent.
func (s *Service) applyWarnings(ctx context.Context, v VM, p warnPlan) error {
	if len(p.record) == 0 && len(p.stale) == 0 {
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
			if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO vm_warnings (vm_id, reason, deadline, lead_seconds, sent_at)
				VALUES (?, ?, ?, ?, ?)`, v.ID, r.reason, r.deadline, int64(r.lead/time.Second), r.sentAt); err != nil {
				return err
			}
		}
		for _, w := range p.send {
			if err := record(s.entry(ctx, v, "vm.warning", "warning  "+w.Phrase(now))); err != nil {
				return err
			}
		}
		s.publishTx(tx, StreamWarning, WarningEvent{VMID: v.ID, OwnerID: v.OwnerID, Warning: p.t.Warning})
		return nil
	})
	if err != nil {
		return fmt.Errorf("vms: recording the warnings of %s: %w", v.ID, err)
	}
	for _, w := range p.send {
		s.warned.call(context.WithoutCancel(ctx), v, w)
	}
	return nil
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

// call runs each function in a goroutine of its own, so a session or an
// agent slow to take the notice holds up no timer.
func (h *warnHooks) call(ctx context.Context, v VM, w Warning) {
	h.mu.Lock()
	fns := slices.Clone(h.fns)
	h.mu.Unlock()
	for _, fn := range fns {
		go fn(ctx, v, w)
	}
}

// OnWarning adds a function told of each warning a server is sent, once
// it is recorded: the gateway and the server's agent write it into the
// server's sessions (§7.22), and integrations (§7.32) will send it on.
// Each runs in a goroutine of its own.
func (s *Service) OnWarning(fn func(ctx context.Context, v VM, w Warning)) { s.warned.add(fn) }
