package gateway

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/pki"
	"github.com/josegonzalez/tidepool/internal/templates"
	"github.com/josegonzalez/tidepool/internal/vms"
)

// SessionPolicy is what limits the sessions to a target (PRD §7.11.6):
// its template's sessions block and warnings, or its host profile's.
type SessionPolicy struct {
	// MaxPerUser is the most sessions a user may have open at once,
	// over every server, when opening one to this target.
	MaxPerUser int
	// MaxDuration is how long a session to this target may last; 0 is
	// no limit.
	MaxDuration time.Duration
	// IdleDisconnect closes a session with a terminal that had no input
	// for this long; 0 keeps idle sessions.
	IdleDisconnect time.Duration
	// Warnings are how long before MaxDuration the session is warned.
	Warnings []time.Duration
}

// The default session policy, as config.Default's defaults block.
const (
	DefaultMaxSessionsPerUser = 20
	DefaultMaxSessionDuration = 24 * time.Hour
)

// DefaultSessionPolicy is the policy of a target nothing else sets:
// the global defaults (§7.25.1).
func DefaultSessionPolicy() SessionPolicy {
	return SessionPolicy{MaxPerUser: DefaultMaxSessionsPerUser, MaxDuration: DefaultMaxSessionDuration,
		Warnings: []time.Duration{15 * time.Minute, time.Minute}}
}

// PolicyFromSettings is the session policy of a template's settings.
func PolicyFromSettings(t config.TemplateSettings) SessionPolicy {
	p := SessionPolicy{MaxPerUser: t.Sessions.MaxPerUser, MaxDuration: t.Sessions.MaxDuration.Std(),
		IdleDisconnect: t.Sessions.IdleDisconnect.Std()}
	for _, w := range t.Warnings {
		p.Warnings = append(p.Warnings, w.Std())
	}
	return p
}

// ServerGetter reads servers (vms.Service).
type ServerGetter interface {
	Get(ctx context.Context, id string) (vms.VM, error)
}

// Versions reads template versions (templates.Service).
type Versions interface {
	Version(ctx context.Context, id string, version int) (templates.Version, error)
}

// ServerPolicy is Options.Policy for servers: the session limits of the
// template version a server was made from (§7.28), as its recording
// policy is.
func ServerPolicy(servers ServerGetter, versions Versions) func(ctx context.Context, t Target) (SessionPolicy, error) {
	return func(ctx context.Context, t Target) (SessionPolicy, error) {
		if t.Agent.Kind != pki.KindVM {
			return SessionPolicy{}, fmt.Errorf("gateway: no session policy for %s targets", t.Agent.Kind)
		}
		v, err := servers.Get(ctx, t.Agent.ID)
		if err != nil {
			return SessionPolicy{}, err
		}
		ver, err := versions.Version(ctx, v.TemplateID, v.TemplateVersion)
		if err != nil {
			return SessionPolicy{}, err
		}
		return PolicyFromSettings(ver.Settings), nil
	}
}

// Why a session the gateway ended ended, for SessionTap.Close.
const (
	EndMaxDuration = "max_duration"
	EndIdle        = "idle_disconnect"
)

// CodeTooManySessions is a session refused because its user had the
// most sessions open (§7.11.6).
const CodeTooManySessions = "too_many_sessions"

// Activity is told of the sessions to servers, for their idle timers
// (§7.7.1): every session that holds a SessionSlot, gateway, web terminal
// and mosh alike. Each SessionOpened is matched by one SessionClosed.
type Activity interface {
	SessionOpened(vmID string)
	SessionClosed(vmID string)
	// SessionInput is a session's input or output.
	SessionInput(vmID string)
}

// activityEvery is how often a slot passes its session's input and
// output on to Activity at most.
const activityEvery = time.Second

// SessionSlot is one session counted against its user's session limit,
// with the timers that end it at its target's longest session and after
// it was idle too long. Every gateway session holds one, and so must
// every other path that opens a session to a target, such as the web
// terminal or mosh, so the limits count them all.
type SessionSlot struct {
	s      *Server
	userID string
	p      SessionPolicy
	// uncounted is set for a forwarded channel's slot, which has only
	// the duration timer and doesn't count against the user's sessions.
	uncounted bool
	// kind is what messages call the session's target.
	kind string
	// vm is the server whose idle timer the session counts for, when
	// the gateway has an Activity.
	vm string

	mu      sync.Mutex
	closed  bool
	started bool
	pty     bool
	reason  string
	warn    func(msg string)
	end     func(r *Refusal)
	opened  time.Time
	last    time.Time
	timers  []clock.Timer
	idle    clock.Timer
	// told is when the slot last passed input or output to Activity.
	told time.Time
}

// OpenSession counts a session of u's to t against the per-user session
// limit of t's template, or refuses it with a *Refusal, audited as
// gateway.refuse within the user's refusal budget, whose message the
// user should see. clientIP is the address the session comes from, for
// the audit log. The slot must be closed when the session ends; Start
// starts its timers.
func (s *Server) OpenSession(ctx context.Context, u auth.User, t Target, clientIP string) (*SessionSlot, error) {
	return s.openSession(ctx, u, t, func(code string, details map[string]any) {
		s.auditFrom(ctx, clientIP, "", &u, auditRefuse, t, code, details)
	})
}

// openSession is OpenSession, with refused auditing a refusal: a
// connection's sessions are audited as the connection's are (a web
// terminal's, a ProxyJump's).
func (s *Server) openSession(ctx context.Context, u auth.User, t Target,
	refused func(code string, details map[string]any)) (*SessionSlot, error) {
	p, err := s.sessionPolicy(ctx, t)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		s.log.Error("gateway: reading a server's session limits", slog.String("server", t.Agent.String()),
			slog.String("error", err.Error()))
		r := &Refusal{Code: CodeHopFailed,
			Message: fmt.Sprintf("the gateway couldn't read the session limits of %s %q; try again in a moment", t.kind(), t.Name)}
		refused(r.Code, map[string]any{"error": "session limits unreadable"})
		return nil, r
	}
	s.mu.Lock()
	if n := s.userSessions[u.ID]; n >= p.MaxPerUser {
		s.mu.Unlock()
		r := &Refusal{Code: CodeTooManySessions, Message: fmt.Sprintf(
			"you have %d sessions open through Tidepool, and at most %d are allowed; close one and try again", n, p.MaxPerUser)}
		refused(r.Code, map[string]any{"sessions": n, "max_sessions": p.MaxPerUser})
		return nil, r
	}
	s.userSessions[u.ID]++
	s.mu.Unlock()
	slot := &SessionSlot{s: s, userID: u.ID, p: p, opened: s.clock.Now(), kind: t.kind()}
	if s.activityOpened(t) {
		slot.vm = t.Agent.ID
	}
	return slot, nil
}

// activityOpened tells Activity a session or forward to t opened, and
// reports whether it did: t is a server and the gateway has an
// Activity.
func (s *Server) activityOpened(t Target) bool {
	if s.o.Activity == nil || t.Agent.Kind != pki.KindVM {
		return false
	}
	s.o.Activity.SessionOpened(t.Agent.ID)
	return true
}

// activityClosed tells Activity a session or forward to t closed.
func (s *Server) activityClosed(t Target) {
	if s.o.Activity != nil && t.Agent.Kind == pki.KindVM {
		s.o.Activity.SessionClosed(t.Agent.ID)
	}
}

// sessionPolicy is t's session policy, with the defaults for what it
// leaves unset.
func (s *Server) sessionPolicy(ctx context.Context, t Target) (SessionPolicy, error) {
	if s.o.Policy == nil {
		return DefaultSessionPolicy(), nil
	}
	p, err := s.o.Policy(ctx, t)
	if err != nil {
		return SessionPolicy{}, err
	}
	if p.MaxPerUser <= 0 {
		p.MaxPerUser = DefaultMaxSessionsPerUser
	}
	return p, nil
}

// Sessions returns how many sessions the user has open.
func (s *Server) Sessions(userID string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.userSessions[userID]
}

// Policy is the slot's session policy.
func (l *SessionSlot) Policy() SessionPolicy { return l.p }

// Start starts the slot's timers: warn is told, at each of the policy's
// warnings, how long the session has left, and end ends the session with
// the refusal it is given, whose message the user should see, at the
// longest a session may last or once it was idle too long. The longest
// time counts from when the slot opened, and the idle time from Start.
// Neither is called after Close.
func (l *SessionSlot) Start(warn func(msg string), end func(r *Refusal)) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed || l.started {
		return
	}
	l.started, l.warn, l.end = true, warn, end
	clk := l.s.clock
	now := clk.Now()
	if l.opened.IsZero() {
		l.opened = now
	}
	l.last = now
	if d := l.p.MaxDuration; d > 0 {
		gone := now.Sub(l.opened)
		warnings := slices.Clone(l.p.Warnings)
		slices.Sort(warnings)
		for _, w := range slices.Compact(warnings) {
			if w <= 0 || w >= d || d-w <= gone {
				continue
			}
			l.timers = append(l.timers, clk.AfterFunc(d-w-gone, func() { l.warnLeft(w) }))
		}
		l.timers = append(l.timers, clk.AfterFunc(max(d-gone, 0), l.expire))
	}
	l.armIdleLocked()
}

// SetPTY tells the slot the session has a terminal: only such a session
// is closed for being idle, since a command or a transfer often reads no
// input at all.
func (l *SessionSlot) SetPTY() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.pty = true
	l.armIdleLocked()
}

// Input tells the slot the user typed something.
func (l *SessionSlot) Input() {
	now := l.s.clock.Now()
	l.mu.Lock()
	l.last = now
	l.mu.Unlock()
	l.tell(now)
}

// output notes the server's output for its idle timer.
func (l *SessionSlot) output() { l.tell(l.s.clock.Now()) }

// tell passes the session's input or output at now to Activity, at most
// once each activityEvery.
func (l *SessionSlot) tell(now time.Time) {
	if l.vm == "" {
		return
	}
	l.mu.Lock()
	if l.closed || (!l.told.IsZero() && now.Sub(l.told) < activityEvery) {
		l.mu.Unlock()
		return
	}
	l.told = now
	l.mu.Unlock()
	l.s.o.Activity.SessionInput(l.vm)
}

// armIdleLocked starts the idle timer of a started session with a
// terminal, once. l.mu is held.
func (l *SessionSlot) armIdleLocked() {
	if !l.started || !l.pty || l.closed || l.idle != nil || l.p.IdleDisconnect <= 0 {
		return
	}
	l.idle = l.s.clock.AfterFunc(l.p.IdleDisconnect, l.idleCheck)
}

// idleCheck ends the session when it had no input for IdleDisconnect,
// or waits for the rest of that time from its last input.
func (l *SessionSlot) idleCheck() {
	now := l.s.clock.Now()
	l.mu.Lock()
	if l.closed || l.reason != "" {
		l.mu.Unlock()
		return
	}
	if left := l.p.IdleDisconnect - now.Sub(l.last); left > 0 {
		l.idle = l.s.clock.AfterFunc(left, l.idleCheck)
		l.mu.Unlock()
		return
	}
	l.reason = EndIdle
	end := l.end
	l.mu.Unlock()
	end(&Refusal{Code: EndIdle, Message: fmt.Sprintf("this session had no input for %s, so it ended",
		config.FormatDuration(l.p.IdleDisconnect))})
}

// warnLeft warns the session that it has left to run.
func (l *SessionSlot) warnLeft(left time.Duration) {
	l.mu.Lock()
	if l.closed || l.reason != "" {
		l.mu.Unlock()
		return
	}
	warn := l.warn
	l.mu.Unlock()
	warn(fmt.Sprintf("this session ends in %s; sessions to this %s last at most %s",
		config.FormatDuration(left), l.kind, config.FormatDuration(l.p.MaxDuration)))
}

// expire ends the session at the longest a session may last.
func (l *SessionSlot) expire() {
	l.mu.Lock()
	if l.closed || l.reason != "" {
		l.mu.Unlock()
		return
	}
	l.reason = EndMaxDuration
	end := l.end
	l.mu.Unlock()
	end(&Refusal{Code: EndMaxDuration, Message: fmt.Sprintf("this session reached %s, the longest sessions to this %s may last, so it ended",
		config.FormatDuration(l.p.MaxDuration), l.kind)})
}

// handOff moves the slot's count to a new slot, for a mosh session that
// takes over its bootstrap's (mosh.go): this slot stops its timers and
// no longer counts, as if closed, and the new one, not started yet,
// counts from when this one opened. It returns nil for a slot that was
// closed or doesn't count.
func (l *SessionSlot) handOff() *SessionSlot {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed || l.uncounted {
		return nil
	}
	l.closed = true
	for _, t := range l.timers {
		t.Stop()
	}
	if l.idle != nil {
		l.idle.Stop()
	}
	return &SessionSlot{s: l.s, userID: l.userID, p: l.p, opened: l.opened, vm: l.vm, kind: l.kind}
}

// Reason is why the slot ended its session, EndMaxDuration or EndIdle,
// or "" when it didn't.
func (l *SessionSlot) Reason() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.reason
}

// Close stops the slot's timers and stops counting the session. It may
// be called more than once.
func (l *SessionSlot) Close() {
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return
	}
	l.closed = true
	for _, t := range l.timers {
		t.Stop()
	}
	if l.idle != nil {
		l.idle.Stop()
	}
	l.mu.Unlock()
	if l.vm != "" {
		l.s.o.Activity.SessionClosed(l.vm)
	}
	if l.uncounted {
		return
	}
	s := l.s
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.userSessions[l.userID]--; s.userSessions[l.userID] <= 0 {
		delete(s.userSessions, l.userID)
	}
}

// openSlot opens the slot of a session of ss's to t, whose channel
// opened at opened. A mosh session's first session takes the slot its
// bootstrap handed over instead, which counts from the bootstrap's
// channel.
func (ss *session) openSlot(ctx context.Context, t Target, opened time.Time) (*SessionSlot, error) {
	if slot := ss.c.takeSlot(); slot != nil {
		return slot, nil
	}
	slot, err := ss.srv.openSession(ctx, ss.user, t, func(code string, details map[string]any) {
		ss.srv.audit(ctx, ss.c, &ss.user, auditRefuse, t, code, details)
	})
	if err == nil {
		slot.opened = opened
	}
	return slot, err
}

// slotMessage is what the user is told when a session's slot couldn't
// be opened.
func slotMessage(err error) string {
	if r := (&Refusal{}); errors.As(err, &r) {
		return r.Message
	}
	return "the connection closed"
}

// ptyGranted starts the idle timer of tap's slot, for a terminal the
// server granted.
func ptyGranted(tap SessionTap) {
	if ct, ok := tap.(connTap); ok && ct.slot != nil {
		ct.slot.SetPTY()
	}
}

// Input notes the user's input for the slot's idle timer.
func (ct connTap) Input(p []byte) error {
	if ct.slot != nil {
		ct.slot.Input()
	}
	return ct.SessionTap.Input(p)
}

// Close stops the slot, and names it as why the session ended when it
// ended it.
func (ct connTap) Close(reason string) {
	if ct.slot != nil {
		if r := ct.slot.Reason(); r != "" {
			reason = r
		}
		ct.slot.Close()
		ct.ss.c.sessionEnded(ct.slot)
	}
	ct.SessionTap.Close(reason)
}

// bind starts the timers of the session's slot: its warnings go to the
// user's stderr, and its end ends the session as a refusal of the watch
// does, with the message on stderr and exit status 1, without waiting
// long on the server (endLimit).
func (t *tapped) bind() {
	ct, ok := t.tap.(connTap)
	if !ok || ct.slot == nil {
		return
	}
	ct.slot.Start(t.notice, func(r *Refusal) { t.endLimit(r, ct.ss.srv.clock) })
	t.bindNotices(ct)
}

// answered learns what the server answered a request from the user: a
// granted terminal starts the slot's idle timer, and a refused agent
// forward stops counting as asked for.
func (t *tapped) answered(req *ssh.Request, granted bool) {
	ct, ok := t.tap.(connTap)
	if !ok {
		return
	}
	switch {
	case req.Type == "pty-req" && granted:
		ptyGranted(ct)
		t.pty = true
	case req.Type == reqAgent && !granted:
		release(&ct.ss.agent)
	}
}

// agentAllowed reports whether a request from the user may go on: an
// agent forwarding request only when the user may forward their agent.
// A refused one is answered false and audited.
func (t *tapped) agentAllowed(req *ssh.Request) bool {
	if req.Type != reqAgent {
		return true
	}
	ct, ok := t.tap.(connTap)
	if ok && ct.ss.c.perms().agent {
		// It counts as asked for until the server refuses it: the
		// server may open its channel before its answer is read.
		ct.ss.agent.Add(1)
		return true
	}
	if req.WantReply {
		_ = req.Reply(false, nil)
	}
	if ok {
		ct.ss.refuseForward(ct.ss.ctx, ct.ss.target, reqAgent)
	}
	return false
}
