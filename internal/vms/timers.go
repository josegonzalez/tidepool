package vms

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/templates"
)

// The actions a template's idle and lifetime timers take (§7.7.2).
const (
	ActionStop      = "stop"
	ActionTerminate = "terminate"
)

// Why a timer's action ran, in its audit entry's details.
const (
	ReasonIdle     = "idle"
	ReasonLifetime = "lifetime"
)

const (
	// offlineAfter is how long after its agent was last seen a running
	// server counts as unreachable: three heartbeats (§7.6.6).
	offlineAfter = 3 * HeartbeatInterval
	// TimerWait is the longest RunTimers waits between two checks, and
	// minTimerWait the shortest.
	TimerWait    = 30 * time.Second
	minTimerWait = time.Second
)

// live is what the gateway saw of a server's sessions since the timers
// last flushed it: how many are open, when the last one closed and when
// one last had input or output.
type live struct {
	open     int
	closedAt time.Time
	inputAt  time.Time
	// previewAt is when a request last went through one of the
	// server's previews (§7.18).
	previewAt time.Time
}

// liveSessions is the gateway's view of each server's sessions (§7.7.1),
// kept in memory: a restart closes every gateway session.
type liveSessions struct {
	mu sync.Mutex
	m  map[string]*live
}

func (l *liveSessions) update(id string, fn func(*live)) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.m == nil {
		l.m = map[string]*live{}
	}
	e := l.m[id]
	if e == nil {
		e = &live{}
		l.m[id] = e
	}
	fn(e)
}

// get returns the server's entry, and whether it has one.
func (l *liveSessions) get(id string) (live, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	e, ok := l.m[id]
	if !ok {
		return live{}, false
	}
	return *e, true
}

// forget drops the server's entry once no session is open, after its
// times were flushed to the database.
func (l *liveSessions) forget(id string, flushed live) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if e, ok := l.m[id]; ok && e.open == 0 && !e.closedAt.After(flushed.closedAt) && !e.inputAt.After(flushed.inputAt) &&
		!e.previewAt.After(flushed.previewAt) {
		delete(l.m, id)
	}
}

// prune drops the entries of servers that aren't running once no
// session is open: nothing flushes them.
func (l *liveSessions) prune(running map[string]bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for id, e := range l.m {
		if e.open == 0 && !running[id] {
			delete(l.m, id)
		}
	}
}

// SessionOpened tells the timers a gateway session to the server opened:
// a shell, command, web terminal or mosh session. Each must be matched
// by a SessionClosed.
func (s *Service) SessionOpened(id string) {
	first := false
	s.live.update(id, func(e *live) {
		e.open++
		first = e.open == 1
	})
	if !first {
		return
	}
	// The first open session is recorded at once, not at the next check,
	// so the server's last activity shows it straight away; while one is
	// open the checks keep it current.
	ctx, cancel := context.WithTimeout(context.Background(), flushTimeout)
	defer cancel()
	v, err := s.Get(ctx, id)
	if err == nil && v.State == StateRunning {
		err = s.flushOne(ctx, v)
	}
	if err != nil && !errors.Is(err, ErrNotFound) {
		s.log.Error("vms: recording a gateway session's activity", "vm", id, "error", err.Error())
	}
}

// flushTimeout bounds recording a session's activity as it opens.
const flushTimeout = 5 * time.Second

// flushOne records what the gateway saw of the running server v's
// sessions in its last activity.
func (s *Service) flushOne(ctx context.Context, v VM) error {
	set, err := s.settings(ctx, versions{}, v)
	if err != nil {
		return fmt.Errorf("vms: reading the template of %s: %w", v.ID, err)
	}
	l, _ := s.live.get(v.ID)
	return s.flushLive(ctx, &v, set, l, s.clock.Now().UTC())
}

// FlushActivity records what the gateway saw of each running server's
// sessions in its last activity, as each timer check does: the server
// calls it as it stops, once the gateway's sessions closed, so a restart
// loses none of it.
func (s *Service) FlushActivity(ctx context.Context) error {
	list, err := s.List(ctx, Filter{State: StateRunning})
	if err != nil {
		return err
	}
	var errs []error
	for _, v := range list {
		if _, ok := s.live.get(v.ID); ok {
			errs = append(errs, s.flushOne(ctx, v))
		}
	}
	return errors.Join(errs...)
}

// SessionClosed tells the timers a gateway session to the server closed.
func (s *Service) SessionClosed(id string) {
	now := s.clock.Now().UTC()
	s.live.update(id, func(e *live) {
		e.open = max(e.open-1, 0)
		e.closedAt = now
	})
}

// SessionInput tells the timers a gateway session to the server had input
// or output.
func (s *Service) SessionInput(id string) {
	now := s.clock.Now().UTC()
	s.live.update(id, func(e *live) { e.inputAt = now })
}

// PreviewTraffic tells the timers a request went through one of the
// server's previews (§7.18), which counts as activity when its template
// has the previews signal (§7.7.1).
func (s *Service) PreviewTraffic(id string) {
	now := s.clock.Now().UTC()
	s.live.update(id, func(e *live) { e.previewAt = now })
}

// Timers are a server's idle and lifetime timers (§7.7.2) at one moment.
// A pause (§7.8) holds them: IdleAt and LifetimeAt already count the
// time pauses held them, the pause in force up to its expiry, so they
// are when the actions run if nothing changes, and warnings (§7.22)
// come before them.
type Timers struct {
	// ActiveAt is when the server was last active by one of its
	// template's signals, or when it last reached running when later:
	// the idle timer counts from it.
	ActiveAt time.Time
	// IdleAt is when the idle action runs, zero when the idle timer
	// doesn't run (the server isn't running).
	IdleAt     time.Time
	IdleAction string
	// Offline is set when the server's agent can't be reached: IdleAt
	// then waits for the template's offline grace (§7.6.6).
	Offline bool
	// LifetimeAt is when the lifetime action runs, zero when it won't
	// (the server never ran, or is stopped and the action is stop).
	LifetimeAt     time.Time
	LifetimeAction string
	// LifetimeExtension is how far users extended the lifetime.
	LifetimeExtension time.Duration
	// Pause is the pause in force, nil when there is none.
	Pause *Pause
	// Warning is the server's pending warning (§7.22): the earliest
	// deadline still ahead that a warning was sent for, nil when there
	// is none. IdleAt and LifetimeAt already count the time an action
	// waits for its warnings (warnings.go).
	Warning *Warning
}

// Due returns the action a timer runs at now and why, ReasonIdle or
// ReasonLifetime, or "" when neither is due. A lifetime that passed wins
// over idle.
func (t Timers) Due(now time.Time) (action, reason string) {
	if !t.LifetimeAt.IsZero() && !now.Before(t.LifetimeAt) {
		return t.LifetimeAction, ReasonLifetime
	}
	if !t.IdleAt.IsZero() && !now.Before(t.IdleAt) {
		return t.IdleAction, ReasonIdle
	}
	return "", ""
}

// next is the earlier of the timers' times, zero when neither runs.
func (t Timers) next() time.Time {
	switch {
	case t.IdleAt.IsZero():
		return t.LifetimeAt
	case t.LifetimeAt.IsZero() || t.IdleAt.Before(t.LifetimeAt):
		return t.IdleAt
	}
	return t.LifetimeAt
}

// timers are the timers of v, made from set, its template version's
// settings, at now, with what the gateway saw of its sessions.
func timers(v VM, set config.TemplateSettings, l live, now time.Time) Timers {
	t := Timers{IdleAction: set.IdleAction, LifetimeAction: set.LifetimeAction, LifetimeExtension: v.LifetimeExtension}
	if p, ok := v.PauseAt(now); ok {
		t.Pause = &p
	}
	if !v.LifetimeStartedAt.IsZero() && (v.State == StateRunning || (v.State == StateStopped && set.LifetimeAction == ActionTerminate)) {
		// A pause holds a timer that was already due, as one that
		// waited for a degraded provider (§7.34.4), until it ends.
		t.LifetimeAt = latest(lifetimeEnd(v, set), heldUntil(v.Pauses, v.LifetimeStartedAt, true))
	}
	if v.State != StateRunning {
		return t
	}
	t.ActiveAt = latest(v.RunningSince, v.LastActivityAt, liveActive(set.ActivitySignals, l, now))
	idle := set.IdleTimeout.Std()
	t.IdleAt = latest(t.ActiveAt.Add(addSat(idle, held(v.Pauses, t.ActiveAt, false))), heldUntil(v.Pauses, t.ActiveAt, false))
	if seen := latest(v.AgentLastSeenAt, v.RunningSince); now.Sub(seen) > offlineAfter {
		t.Offline = true
		t.IdleAt = latest(t.IdleAt, seen.Add(set.Agent.OfflineGrace.Std()))
	}
	return t
}

// liveActive is when the gateway's sessions last showed activity by the
// enabled signals: now while one is open, when the last one closed, and
// when one last had input or output.
func liveActive(signals []string, l live, now time.Time) time.Time {
	var at time.Time
	if slices.Contains(signals, "sessions") {
		at = l.closedAt
		if l.open > 0 {
			at = now
		}
	}
	if slices.Contains(signals, "input") {
		at = latest(at, l.inputAt)
	}
	if slices.Contains(signals, "previews") {
		at = latest(at, l.previewAt)
	}
	return at
}

func latest(ts ...time.Time) time.Time {
	var out time.Time
	for _, t := range ts {
		if t.After(out) {
			out = t
		}
	}
	return out
}

// versions caches template versions' settings for one check.
type versions map[string]config.TemplateSettings

func (s *Service) settings(ctx context.Context, cache versions, v VM) (config.TemplateSettings, error) {
	key := fmt.Sprintf("%s@%d", v.TemplateID, v.TemplateVersion)
	set, ok := cache[key]
	if !ok {
		ver, err := s.tpls.Version(ctx, v.TemplateID, v.TemplateVersion)
		if err != nil {
			return config.TemplateSettings{}, err
		}
		set = ver.Settings
		cache[key] = set
	}
	if v.Bare {
		set = bareSettings(set)
	}
	return set, nil
}

// bareSettings are a template's settings for a job server that gets no
// volumes (§7.31): its home is its own disk's, as a block home's is on a
// provider without volumes, so nothing of a sync or network home, or of
// the owner's stored home, applies to it.
func bareSettings(set config.TemplateSettings) config.TemplateSettings {
	set.Home.Mode = "block"
	return set
}

// TimersOf returns the server's timers now.
func (s *Service) TimersOf(ctx context.Context, v VM) (Timers, error) {
	ts, err := s.TimersOfAll(ctx, []VM{v})
	if err != nil {
		return Timers{}, err
	}
	return ts[0], nil
}

// TimersOfAll returns the timers of each server now, in order, reading
// each template version once, with the time each action waits for its
// warnings and the pending warning. A terminated server has none, and
// nor has a server whose template is gone.
func (s *Service) TimersOfAll(ctx context.Context, vs []VM) ([]Timers, error) {
	cache := versions{}
	ids := make([]string, len(vs))
	for i, v := range vs {
		ids[i] = v.ID
	}
	sent, err := sentWarnings(ctx, s.st.ReadDB(), ids)
	if err != nil {
		return nil, err
	}
	now := s.clock.Now().UTC()
	out := make([]Timers, len(vs))
	for i, v := range vs {
		if v.State == StateTerminated {
			continue
		}
		set, err := s.settings(ctx, cache, v)
		if errors.Is(err, templates.ErrNotFound) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("vms: reading the template of %s: %w", v.ID, err)
		}
		l, _ := s.live.get(v.ID)
		out[i] = planWarnings(timers(v, set, l, now), v.Pauses, leadsOf(set), v.State == StateRunning, sent[v.ID], now).t
	}
	return out, nil
}

// Rules are the pause and extend rules of the server's template version.
func (s *Service) Rules(ctx context.Context, v VM) (config.Pause, config.Extend, error) {
	set, err := s.settings(ctx, versions{}, v)
	if err != nil {
		return config.Pause{}, config.Extend{}, fmt.Errorf("vms: reading the template of %s: %w", v.ID, err)
	}
	return set.Pause, set.Extend, nil
}

// CheckTimers runs the idle and lifetime actions that are due (§7.7.2):
// it stops or terminates each running or stopped server whose timer
// passed, as its template says, through the stop and terminate jobs,
// audited with the system as actor. It first records in each running
// server's last activity what the gateway saw of its sessions, and sends
// the warnings that are due (§7.22), which put back an action whose
// warnings haven't all had their lead. It returns how many actions it
// ran and the earliest time a timer or warning of a server it left runs,
// zero when none does.
func (s *Service) CheckTimers(ctx context.Context) (int, time.Time, error) {
	list, err := s.List(ctx, Filter{State: StateRunning})
	if err != nil {
		return 0, time.Time{}, err
	}
	stopped, err := s.List(ctx, Filter{State: StateStopped})
	if err != nil {
		return 0, time.Time{}, err
	}
	running := map[string]bool{}
	for _, v := range list {
		running[v.ID] = true
	}
	s.live.prune(running)
	if err := s.prunePauses(ctx, s.clock.Now().UTC()); err != nil {
		s.log.Error("vms: pruning ended pauses", "error", err.Error())
	}
	if err := s.pruneWarnings(ctx); err != nil {
		s.log.Error("vms: pruning sent warnings", "error", err.Error())
	}
	sent, err := sentWarnings(ctx, s.st.ReadDB(), nil)
	if err != nil {
		return 0, time.Time{}, err
	}
	list = append(list, stopped...)
	listed := map[string]bool{}
	for _, v := range list {
		listed[v.ID] = true
	}
	s.pending.prune(listed)
	cache := versions{}
	ran := 0
	var next time.Time
	for _, v := range list {
		if ctx.Err() != nil {
			return ran, next, ctx.Err()
		}
		set, err := s.settings(ctx, cache, v)
		if err != nil {
			s.log.Error("vms: reading a server's template for its timers", "vm", v.ID, "error", err.Error())
			continue
		}
		now := s.clock.Now().UTC()
		l, _ := s.live.get(v.ID)
		if v.State == StateRunning {
			if err := s.flushLive(ctx, &v, set, l, now); err != nil {
				return ran, next, err
			}
		}
		p := planWarnings(timers(v, set, l, now), v.Pauses, leadsOf(set), v.State == StateRunning, sent[v.ID], now)
		if err := s.applyWarnings(ctx, v, p); err != nil {
			// No action runs before its warnings are recorded.
			s.log.Error("vms: sending a server's warnings", "vm", v.ID, "error", err.Error())
			continue
		}
		next = earliest(next, p.next)
		t := p.t
		if action, reason := t.Due(now); action != "" {
			if s.providerDegraded(ctx, v) {
				// The action waits for the provider to recover
				// (§7.34.4), and is checked again then, so a pause set
				// meanwhile still holds it.
				continue
			}
			acted, err := s.timerAction(ctx, v.ID, set, reason)
			if err != nil {
				// One server's failure doesn't hold up the others'.
				s.log.Error("vms: running a server's timer action", "vm", v.ID, "error", err.Error())
				continue
			}
			if acted {
				ran++
			}
			continue
		}
		next = earliest(next, t.next())
	}
	return ran, next, nil
}

// flushLive records in the server's last activity when the gateway's
// sessions last showed activity by the template's signals, when that is
// later, and forgets what it flushed once no session is open.
func (s *Service) flushLive(ctx context.Context, v *VM, set config.TemplateSettings, l live, now time.Time) error {
	at := liveActive(set.ActivitySignals, l, now)
	if at.After(v.LastActivityAt) {
		// A heartbeat may have recorded a later time since v was read.
		if _, err := s.st.DB().ExecContext(ctx, `UPDATE vms SET last_activity_at = ? WHERE id = ?
			AND (last_activity_at IS NULL OR last_activity_at < ?)`, at, v.ID, at); err != nil {
			return fmt.Errorf("vms: recording the activity of %s: %w", v.ID, err)
		}
		v.LastActivityAt = at
	}
	s.live.forget(v.ID, l)
	return nil
}

// timerAction runs the action of the server's timer that reason names,
// when it is still due in the transaction that runs it: a session that
// opened since the check holds it.
func (s *Service) timerAction(ctx context.Context, id string, set config.TemplateSettings, reason string) (bool, error) {
	action, d := set.IdleAction, set.IdleTimeout.Std()
	summary, key := "idle for ", "idle_timeout"
	if reason == ReasonLifetime {
		action, d = set.LifetimeAction, set.MaxLifetime.Std()
		summary, key = "reached its lifetime of ", "max_lifetime"
	}
	to := StateStopping
	if action == ActionTerminate {
		to = StateTerminating
	}
	a := sysAction{reason: reason, details: map[string]any{key: config.FormatDuration(d)},
		summary: string(to) + "  " + summary + config.FormatDuration(d),
		due: func(v VM) bool {
			now := s.clock.Now().UTC()
			l, _ := s.live.get(id)
			_, why := timers(v, set, l, now).Due(now)
			return why == reason
		}}
	if reason == ReasonLifetime && to == StateStopping {
		// A lifetime that stopped the server is over, with its
		// extensions: its next start begins a new one.
		a.then = func(tx *sql.Tx, v VM) error {
			_, err := tx.ExecContext(ctx, `UPDATE vms SET lifetime_started_at = NULL, lifetime_extension_seconds = 0 WHERE id = ?`, v.ID)
			return err
		}
	}
	_, _, ran, err := s.actFor(ctx, id, to, a)
	if err != nil {
		return false, fmt.Errorf("vms: running the %s action of %s: %w", reason, id, err)
	}
	return ran, nil
}

// RunTimers checks the timers (CheckTimers) until ctx ends: at once, then
// when the earliest timer runs, and at least every TimerWait, which also
// picks up servers that started and templates that changed.
func (s *Service) RunTimers(ctx context.Context) {
	for {
		_, next, err := s.CheckTimers(ctx)
		if err != nil && ctx.Err() == nil {
			s.log.Error("vms: checking the idle and lifetime timers", "error", err.Error())
		}
		wait := TimerWait
		if !next.IsZero() {
			wait = min(wait, max(s.clock.Until(next), minTimerWait))
		}
		t := s.clock.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C():
		}
	}
}
