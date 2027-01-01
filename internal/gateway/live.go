package gateway

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/permissions"
	"github.com/josegonzalez/tidepool/internal/pki"
)

// Live sessions (PRD §7.17.2): a shell or a command with a terminal that
// the gateway carries, SSH, web terminal and mosh alike, can be watched
// and joined while it runs. Its output goes to each watcher through a
// bounded queue of the watcher's own, so a watcher that reads slowly is
// cut off and never slows the session; a read-write joiner's input goes
// to the server beside the session user's. Every join but an admin's
// silent watch, and the session user's own from another terminal, waits
// for the session user's answer, which they give in their terminal
// (Ctrl-] then y or n) or on the server's page (Server.Answer). Watches
// end when their user's access does: being disabled, unlinked, losing
// the key the join came with, or no longer being allowed (AccessChanged).

// LiveTap is a SessionTap that names the session it watches, for live
// view: the recorder's (internal/recording).
type LiveTap interface {
	// LiveSession returns the session's id and the id of its server's
	// owner once the session started, and "" before.
	LiveSession() (id, ownerID string)
	// Marker writes text into the session's recording as a marker
	// (§7.15.2); nothing when it isn't recorded.
	Marker(text string) error
	// LiveRecording returns the id of the session's recording, and ""
	// when it isn't recorded, for the live view's audit entries.
	LiveRecording() string
}

// The limits of live sessions.
const (
	// MaxWatchers is the most watchers and joiners a session has at
	// once, not counting silent watches, which have MaxSilentWatchers of
	// their own, so the session's user can neither see nor block them.
	MaxWatchers       = 8
	MaxSilentWatchers = 4
	// MaxJoinAsks is the most join requests waiting on one session, one
	// a requester; MaxAsksPerUser the most one requester makes of one
	// session in AskWindow.
	MaxJoinAsks    = 4
	MaxAsksPerUser = 4
	AskWindow      = 10 * time.Minute
	// JoinTimeout is how long a join request waits for the session
	// user's answer before it is declined.
	JoinTimeout = 60 * time.Second
	// JoinCooldown is how long a user whose request was declined, timed
	// out or was withdrawn waits before asking to join the same session
	// again.
	JoinCooldown = 30 * time.Second
	// accessCheckTimeout bounds the check of a user's watches as they
	// join, which goes on when they leave meanwhile.
	accessCheckTimeout = 10 * time.Second
	// watcherQueue is the most output bytes a watcher may fall behind
	// by before it is cut off, and replayBytes how much of the
	// session's latest output a new watcher sees first.
	watcherQueue = 1 << 20
	replayBytes  = 64 << 10
	// maxTermSize bounds a terminal's columns and rows, as the web
	// terminal's are (internal/terminal).
	maxTermSize = 500
)

// The keys of the live session prompts: the escape, then y or n to
// answer a join request (the session user) or q to leave (a joiner).
const (
	escKey = 0x1d // Ctrl-]
)

// Join modes, for the audit log and markers.
const (
	ModeView  = "view-only"
	ModeWrite = "read-write"
)

// Live session refusal codes.
const (
	CodeNoLiveSession    = "no_live_session"
	CodeJoinNotAllowed   = "join_not_allowed"
	CodeJoinDeclined     = "join_declined"
	CodeTooManyWatchers  = "too_many_watchers"
	CodeTooManyJoinAsks  = "too_many_join_requests"
	CodeJoinNeedsTerm    = "join_needs_terminal"
	CodeJoinCooldown     = "join_cooldown"
	auditJoinRequest     = "session.join_request"
	auditJoin            = "session.join"
	auditJoinDecline     = "session.join_decline"
	auditLeave           = "session.leave"
	auditWatch           = "session.watch"
	auditWatchEnd        = "session.watch_end"
	declineDeclined      = "declined"
	declineTimeout       = "timeout"
	declineCanceled      = "canceled"
	declineEnded         = "session_ended"
	declineAccess        = "access_changed"
	leaveReasonEnded     = "the session ended"
	leaveReasonBehind    = "you fell too far behind the session, so you were disconnected"
	leaveReasonGateway   = "Tidepool closed the connection"
	leaveReasonAccess    = "your access changed"
	leaveReasonInput     = "the session's input closed"
	leaveReasonDisabled  = "your account was disabled"
	leaveReasonKey       = "the key you joined with was deleted"
	leaveReasonUnlinked  = "your account was unlinked from its proxy identity"
	noLiveSessionMessage = "no live session has that id"
)

// LiveInfo describes a live session.
type LiveInfo struct {
	// ID is the session's id, UserID and Username its user's, and
	// OwnerID its server owner's.
	ID       string
	UserID   string
	Username string
	OwnerID  string
	Target   Target
	// Via is "web" for a web terminal's session, "mosh" for a mosh
	// session's, and "" for an SSH session's.
	Via       string
	StartedAt time.Time
	// Cols and Rows are the session's terminal size.
	Cols, Rows int
	// Watchers is how many watch or joined it now.
	Watchers int
}

// JoinAsk is a join request waiting for the session user's answer.
type JoinAsk struct {
	ID        string
	SessionID string
	Username  string
	Write     bool
	At        time.Time
}

// JoinRequest is a request to watch or join a live session.
type JoinRequest struct {
	User      auth.User
	SessionID string
	// Write asks to join read-write; otherwise view-only.
	Write bool
	// ClientIP and Via are where the request came from, for the audit
	// log ("web" for the server's page, "" for the gateway).
	ClientIP string
	Via      string
	// KeyID is the key a join through the gateway authenticated with,
	// whose deletion ends it; "" for the page's.
	KeyID string
	// Status, when set, is told what the join is waiting for.
	Status func(msg string)
}

// joinAsk is a join request in a session's queue.
type joinAsk struct {
	JoinAsk
	user   auth.User
	answer chan bool
	// revoked is set, under the session's lock, when the request was
	// dropped as its asker's access changed (revoke).
	revoked bool
}

// liveSession is one live session and its watchers.
type liveSession struct {
	srv     *Server
	info    LiveInfo
	t       *tapped
	user    auth.User
	marker  func(string) error
	started time.Time

	mu       sync.Mutex
	cols     int
	rows     int
	replay   []byte
	watchers map[*Watcher]struct{}
	// silent is how many of the watchers are silent watches.
	silent int
	asks   []*joinAsk
	// cooldown is when each user may ask again, and why they wait;
	// asked is when each asked in the last AskWindow.
	cooldown map[string]cooldown
	asked    map[string][]time.Time
	ended    bool
	// esc is set when the session user typed the escape while escFor was
	// being asked about; the next key answers it while it still is, and
	// goes on to the server after the escape otherwise.
	esc    bool
	escFor *joinAsk
}

// cooldown is when a user may ask to join a session again, and why not
// before.
type cooldown struct {
	until time.Time
	why   string
}

// lives are the gateway's live sessions by id, and their watchers by
// user id, for ending a user's watches when their access changes.
type lives struct {
	mu    sync.Mutex
	m     map[string]*liveSession
	users map[string]map[*Watcher]struct{}
}

func (l *lives) addWatcher(w *Watcher) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.users == nil {
		l.users = map[string]map[*Watcher]struct{}{}
	}
	id := w.req.User.ID
	if l.users[id] == nil {
		l.users[id] = map[*Watcher]struct{}{}
	}
	l.users[id][w] = struct{}{}
}

func (l *lives) removeWatcher(w *Watcher) {
	l.mu.Lock()
	defer l.mu.Unlock()
	id := w.req.User.ID
	delete(l.users[id], w)
	if len(l.users[id]) == 0 {
		delete(l.users, id)
	}
}

// watchersOf returns the user's watchers.
func (l *lives) watchersOf(userID string) []*Watcher {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]*Watcher, 0, len(l.users[userID]))
	for w := range l.users[userID] {
		out = append(out, w)
	}
	return out
}

func (l *lives) add(ls *liveSession) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.m == nil {
		l.m = map[string]*liveSession{}
	}
	l.m[ls.info.ID] = ls
}

func (l *lives) remove(ls *liveSession) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.m[ls.info.ID] == ls {
		delete(l.m, ls.info.ID)
	}
}

func (l *lives) get(id string) *liveSession {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.m[id]
}

func (l *lives) all() []*liveSession {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]*liveSession, 0, len(l.m))
	for _, ls := range l.m {
		out = append(out, ls)
	}
	return out
}

// liveStart is a session that started before bridge took it over (a
// connect flow's first session): whether it has a terminal, and its
// size.
type liveStart struct {
	cols, rows int
}

// goLive makes the session live, once it started a shell or a command
// with a terminal and its watch names it.
func (t *tapped) goLive(cols, rows int) {
	ct, ok := t.tap.(connTap)
	if !ok || t.quiet.Load() || t.live.Load() != nil {
		return
	}
	lt, ok := ct.SessionTap.(LiveTap)
	if !ok {
		return
	}
	id, owner := lt.LiveSession()
	if id == "" {
		return
	}
	s := ct.ss.srv
	now := s.clock.Now()
	ls := &liveSession{srv: s, t: t, user: ct.ss.user, marker: lt.Marker, started: now, cols: termSize(cols), rows: termSize(rows),
		watchers: map[*Watcher]struct{}{}, cooldown: map[string]cooldown{}, asked: map[string][]time.Time{},
		info: LiveInfo{ID: id, UserID: ct.ss.user.ID, Username: ct.ss.user.Username, OwnerID: owner, Target: ct.ss.target,
			Via: ct.ss.c.via, StartedAt: now}}
	t.endMu.Lock()
	over := t.over.Load()
	if !over {
		t.live.Store(ls)
		s.lives.add(ls)
	}
	t.endMu.Unlock()
	if !over {
		ls.changed()
	}
}

// termSize bounds a terminal's columns or rows to 1-maxTermSize.
func termSize(n int) int { return min(max(n, 1), maxTermSize) }

// changed tells Options.LiveChanged that the session's server's live
// sessions or join requests changed.
func (ls *liveSession) changed() {
	if f := ls.srv.o.LiveChanged; f != nil && ls.info.Target.Agent.Kind == pki.KindVM {
		f(ls.info.Target.Agent.ID)
	}
}

// endLive ends the session's live view as the session ends: watchers
// are told and leave, and waiting requests are declined.
func (t *tapped) endLive() {
	if ls := t.live.Load(); ls != nil {
		ls.end(leaveReasonEnded)
	}
}

// snapshot is the session's info now, silent watches left out. ls.mu is
// held.
func (ls *liveSession) snapshot() LiveInfo {
	info := ls.info
	info.Cols, info.Rows, info.Watchers = ls.cols, ls.rows, len(ls.watchers)-ls.silent
	return info
}

// Live returns the live session id, if any.
func (s *Server) Live(id string) (LiveInfo, bool) {
	ls := s.lives.get(id)
	if ls == nil {
		return LiveInfo{}, false
	}
	ls.mu.Lock()
	defer ls.mu.Unlock()
	return ls.snapshot(), true
}

// LiveOn returns the live sessions to the server id.
func (s *Server) LiveOn(serverID string) []LiveInfo {
	var out []LiveInfo
	for _, ls := range s.lives.all() {
		if ls.info.Target.Agent.ID != serverID {
			continue
		}
		ls.mu.Lock()
		out = append(out, ls.snapshot())
		ls.mu.Unlock()
	}
	slices.SortFunc(out, func(a, b LiveInfo) int { return a.StartedAt.Compare(b.StartedAt) })
	return out
}

// JoinAsks returns the join requests waiting for the user's answer, on
// the sessions to the server id ("" for any).
func (s *Server) JoinAsks(userID, serverID string) []JoinAsk {
	var out []JoinAsk
	for _, ls := range s.lives.all() {
		if ls.info.UserID != userID || serverID != "" && ls.info.Target.Agent.ID != serverID {
			continue
		}
		ls.mu.Lock()
		for _, a := range ls.asks {
			out = append(out, a.JoinAsk)
		}
		ls.mu.Unlock()
	}
	slices.SortFunc(out, func(a, b JoinAsk) int { return a.At.Compare(b.At) })
	return out
}

// ErrNoJoinAsk is Answer's error for a request that isn't waiting on one
// of the user's sessions.
var ErrNoJoinAsk = errors.New("gateway: no such join request")

// Answer accepts or declines the join request askID on the session
// sessionID, which must be the user's.
func (s *Server) Answer(userID, sessionID, askID string, accept bool) error {
	ls := s.lives.get(sessionID)
	if ls == nil || ls.info.UserID != userID {
		return ErrNoJoinAsk
	}
	ls.mu.Lock()
	defer ls.mu.Unlock()
	for _, a := range ls.asks {
		if a.ID == askID {
			ls.decide(a, accept)
			return nil
		}
	}
	return ErrNoJoinAsk
}

// isAdmin reports whether u is an admin.
func isAdmin(u auth.User) bool { return u.Role == auth.RoleAdmin }

// mayJoin checks that u may watch, or with write join, the session: the
// session's user and admins may; anyone else must see the session (its
// server's owner, or a user the server is shared with who holds
// view_sessions there, §7.17.1) and hold join_read or join_write, which
// a grant on the server gives too. A session u can't see is refused as
// no session.
func (s *Server) mayJoin(ctx context.Context, u auth.User, ls *liveSession, write bool) error {
	if isAdmin(u) || u.ID == ls.info.UserID {
		return nil
	}
	var p permissions.Permissions
	switch {
	case u.ID != ls.info.OwnerID:
		if s.o.Sharing == nil || ls.info.Target.Agent.Kind != pki.KindVM {
			return &Refusal{Code: CodeNoLiveSession, Message: noLiveSessionMessage}
		}
		acc, err := s.o.Sharing.ServerAccess(ctx, u.ID, ls.info.Target.Agent.ID)
		if err != nil {
			return err
		}
		if !acc.Can(permissions.ServerViewSessions) {
			return &Refusal{Code: CodeNoLiveSession, Message: noLiveSessionMessage}
		}
		p = acc.Permissions
	case s.o.Permissions != nil:
		var err error
		if p, err = s.o.Permissions(ctx, u.ID); err != nil {
			return err
		}
	}
	if slices.Contains(p.Server, permissions.ServerJoinWrite) ||
		!write && slices.Contains(p.Server, permissions.ServerJoinRead) {
		return nil
	}
	perm := permissions.ServerJoinRead
	if write {
		perm = permissions.ServerJoinWrite
	}
	return &Refusal{Code: CodeJoinNotAllowed, Message: "joining this session needs the " + perm + " permission"}
}

// mode is a join's mode, for the audit log and markers.
func mode(write bool) string {
	if write {
		return ModeWrite
	}
	return ModeView
}

// Join watches, or with r.Write joins, the live session r names, once
// the session user accepts: an admin's view-only watch is silent and
// asks no one, and the session user's own join from another terminal
// asks no one either. It returns a *Refusal when the session isn't
// live or can't be joined, or the request was declined or timed out,
// and ctx's error when ctx ends before r.User is let in. From then on it
// returns the watcher, also when ctx ends meanwhile, and the caller
// closes it.
func (s *Server) Join(ctx context.Context, r JoinRequest) (*Watcher, error) {
	ls := s.lives.get(r.SessionID)
	if ls == nil {
		return nil, &Refusal{Code: CodeNoLiveSession, Message: noLiveSessionMessage}
	}
	// The asker may have signed in a while ago, and an admin been
	// demoted since: only one who is an admin now watches silently.
	cur, ok := s.currentUser(ctx, r.User)
	if !ok {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		return nil, &Refusal{Code: CodeJoinNotAllowed, Message: leaveReasonAccess}
	}
	r.User = cur
	if err := s.mayJoin(ctx, r.User, ls, r.Write); err != nil {
		return nil, err
	}
	self := r.User.ID == ls.info.UserID
	silent := isAdmin(r.User) && !r.Write && !self
	if !silent && !self {
		if err := ls.ask(ctx, r); err != nil {
			return nil, err
		}
		// The asker's access may have changed while the request waited:
		// it is checked again, with the user read again, before they
		// join.
		cur, ok := s.currentUser(ctx, r.User)
		if !ok || !s.allowed(ctx, cur, ls, r.Write, false) {
			ls.tell(fmt.Sprintf("%s's request to join this session was withdrawn", r.User.Username))
			why, err := declineAccess, error(&Refusal{Code: CodeJoinNotAllowed, Message: leaveReasonAccess})
			if ctx.Err() != nil {
				why, err = declineCanceled, ctx.Err()
			}
			ls.audit(context.WithoutCancel(ctx), r, auditJoinDecline, why, nil)
			return nil, err
		}
		r.User = cur
	}
	w, err := ls.join(ctx, r, silent)
	if err != nil {
		return nil, err
	}
	// An access change from here on finds the watch; one that came
	// between the check and the join is checked now, also when the asker
	// leaves meanwhile: a read cut short would end their other watches.
	check, cancel := context.WithCancel(s.stopping)
	defer cancel()
	timer := s.clock.AfterFunc(accessCheckTimeout, cancel)
	defer timer.Stop()
	s.accessChanged(check, r.User.ID)
	return w, nil
}

// audit audits a join event of r on the session.
func (ls *liveSession) audit(ctx context.Context, r JoinRequest, action, code string, details map[string]any) {
	if details == nil {
		details = map[string]any{}
	}
	// The terminal session's id is "session": the audit log drops a
	// key named session_id as a secret (§7.27).
	details["session"] = ls.info.ID
	if id := ls.recordingID(); id != "" {
		details["recording_id"] = id
	}
	details["session_user"] = ls.info.Username
	details["mode"] = mode(r.Write)
	u := r.User
	ls.srv.auditFrom(ctx, r.ClientIP, r.Via, &u, action, ls.info.Target, code, details)
}

// recordingID returns the id of the session's recording, "" when it
// isn't recorded.
func (ls *liveSession) recordingID() string {
	if ct, ok := ls.t.tap.(connTap); ok {
		if lt, ok := ct.SessionTap.(LiveTap); ok {
			return lt.LiveRecording()
		}
	}
	return ""
}

// ask queues a join request and waits for the session user's answer.
func (ls *liveSession) ask(ctx context.Context, r JoinRequest) error {
	s := ls.srv
	a := &joinAsk{JoinAsk: JoinAsk{ID: strings.ToLower(rand.Text()), SessionID: ls.info.ID, Username: r.User.Username,
		Write: r.Write, At: s.clock.Now()}, user: r.User, answer: make(chan bool, 1)}
	// The wait starts before the request can be seen, so it ends
	// JoinTimeout after it was asked.
	timer := s.clock.NewTimer(JoinTimeout)
	defer timer.Stop()
	ls.mu.Lock()
	if err := ls.mayAsk(r.User.ID); err != nil {
		ls.mu.Unlock()
		return err
	}
	ls.asked[r.User.ID] = append(ls.asked[r.User.ID], a.At)
	ls.asks = append(ls.asks, a)
	if len(ls.asks) == 1 {
		ls.prompt(a)
	}
	ls.changed()
	ls.mu.Unlock()
	ls.audit(context.WithoutCancel(ctx), r, auditJoinRequest, "", nil)
	if r.Status != nil {
		r.Status(fmt.Sprintf("waiting for %s to accept your request to join %s (%s)", ls.info.Username, mode(r.Write),
			JoinTimeout))
	}
	var ok bool
	why := declineDeclined
	select {
	case ok = <-a.answer:
	case <-timer.C():
		why = declineTimeout
	case <-ctx.Done():
		why = declineCanceled
	}
	if why != declineDeclined {
		ls.mu.Lock()
		if ls.drop(a) {
			ls.tell(fmt.Sprintf("%s's request to join this session %s", r.User.Username, map[string]string{
				declineTimeout: "timed out", declineCanceled: "was withdrawn"}[why]))
			ls.cooldown[r.User.ID] = cooldown{until: s.clock.Now().Add(JoinCooldown), why: map[string]string{
				declineTimeout: "your last request timed out", declineCanceled: "you withdrew your last request"}[why]}
		} else {
			// It was answered as it timed out.
			ok = <-a.answer
			why = declineDeclined
		}
		ls.mu.Unlock()
	}
	if ok {
		return nil
	}
	ls.mu.Lock()
	switch {
	case a.revoked:
		why = declineAccess
	case ls.ended:
		why = declineEnded
	}
	ls.mu.Unlock()
	ls.audit(context.WithoutCancel(ctx), r, auditJoinDecline, why, nil)
	switch why {
	case declineAccess:
		return &Refusal{Code: CodeJoinNotAllowed, Message: leaveReasonAccess}
	case declineTimeout:
		return &Refusal{Code: CodeJoinDeclined, Message: ls.info.Username + " didn't answer your request to join"}
	case declineCanceled:
		return ctx.Err()
	case declineEnded:
		return &Refusal{Code: CodeNoLiveSession, Message: "the session ended"}
	}
	return &Refusal{Code: CodeJoinDeclined, Message: ls.info.Username + " declined your request to join"}
}

// mayAsk checks that the user may ask to join the session now: it is
// live and not full, and the user has no request waiting, isn't cooling
// down, and hasn't asked too often. ls.mu is held.
func (ls *liveSession) mayAsk(userID string) error {
	now := ls.srv.clock.Now()
	switch {
	case ls.ended:
		return &Refusal{Code: CodeNoLiveSession, Message: noLiveSessionMessage}
	case len(ls.watchers)-ls.silent >= MaxWatchers:
		return tooManyWatchers()
	case slices.ContainsFunc(ls.asks, func(a *joinAsk) bool { return a.user.ID == userID }):
		return &Refusal{Code: CodeTooManyJoinAsks, Message: "you already have a request waiting to join this session"}
	case len(ls.asks) >= MaxJoinAsks:
		return &Refusal{Code: CodeTooManyJoinAsks, Message: fmt.Sprintf(
			"%s already has %d join requests waiting; try again in a moment", ls.info.Username, MaxJoinAsks)}
	}
	if c, ok := ls.cooldown[userID]; ok && now.Before(c.until) {
		return &Refusal{Code: CodeJoinCooldown, Message: fmt.Sprintf("%s; try again in %s", c.why,
			c.until.Sub(now).Round(time.Second))}
	}
	asked := slices.DeleteFunc(ls.asked[userID], func(at time.Time) bool { return !now.Before(at.Add(AskWindow)) })
	ls.asked[userID] = asked
	if len(asked) >= MaxAsksPerUser {
		return &Refusal{Code: CodeJoinCooldown, Message: fmt.Sprintf(
			"you asked to join this session %d times in %s; try again in %s", MaxAsksPerUser, AskWindow,
			asked[0].Add(AskWindow).Sub(now).Round(time.Second))}
	}
	return nil
}

func tooManyWatchers() *Refusal {
	return &Refusal{Code: CodeTooManyWatchers, Message: fmt.Sprintf(
		"the session already has %d watchers, the most allowed", MaxWatchers)}
}

// prompt asks the session user about a. ls.mu is held.
func (ls *liveSession) prompt(a *joinAsk) {
	ls.tell(fmt.Sprintf("%s wants to join this session %s; press Ctrl-] then y to accept or n to decline (%s)",
		a.Username, mode(a.Write), JoinTimeout))
}

// drop removes a from the queue, prompting the next request when a was
// being asked, and reports whether it was there. ls.mu is held.
func (ls *liveSession) drop(a *joinAsk) bool {
	i := slices.Index(ls.asks, a)
	if i < 0 {
		return false
	}
	ls.asks = slices.Delete(ls.asks, i, i+1)
	// An escape typed for a goes on to the server with the next key
	// (filter).
	if i == 0 && len(ls.asks) > 0 {
		ls.prompt(ls.asks[0])
	}
	ls.changed()
	return true
}

// decide answers a. ls.mu is held.
func (ls *liveSession) decide(a *joinAsk, accept bool) {
	if !ls.drop(a) {
		return
	}
	if !accept {
		ls.cooldown[a.user.ID] = cooldown{until: ls.srv.clock.Now().Add(JoinCooldown),
			why: ls.info.Username + " declined your last request"}
		ls.tell(fmt.Sprintf("you declined %s's request to join", a.Username))
	}
	a.answer <- accept
}

// tell writes msg on the session user's stderr, as a notice is, in
// order with the session's other notices, holding up nothing.
func (ls *liveSession) tell(msg string) { ls.t.notice(msg) }

// join adds a watcher for r once it may join.
func (ls *liveSession) join(ctx context.Context, r JoinRequest, silent bool) (*Watcher, error) {
	s := ls.srv
	w := &Watcher{ls: ls, req: r, silent: silent, wake: make(chan struct{}, 1), gone: make(chan struct{}), started: s.clock.Now()}
	ls.mu.Lock()
	switch {
	case ls.ended:
		ls.mu.Unlock()
		return nil, &Refusal{Code: CodeNoLiveSession, Message: "the session ended"}
	case silent && ls.silent >= MaxSilentWatchers:
		ls.mu.Unlock()
		return nil, &Refusal{Code: CodeTooManyWatchers, Message: fmt.Sprintf(
			"the session already has %d silent watches, the most allowed", MaxSilentWatchers)}
	case !silent && len(ls.watchers)-ls.silent >= MaxWatchers:
		ls.mu.Unlock()
		return nil, tooManyWatchers()
	}
	w.info = ls.snapshot()
	w.push(LiveEvent{Cols: ls.cols, Rows: ls.rows})
	if len(ls.replay) > 0 {
		w.push(LiveEvent{Data: slices.Clone(ls.replay)})
	}
	ls.watchers[w] = struct{}{}
	s.lives.addWatcher(w)
	if silent {
		ls.silent++
	} else {
		ls.changed()
		ls.tell(fmt.Sprintf("%s joined this session (%s)", r.User.Username, mode(r.Write)))
		_ = ls.marker(fmt.Sprintf("%s joined (%s)", r.User.Username, mode(r.Write)))
	}
	ls.mu.Unlock()
	actx := context.WithoutCancel(ctx)
	if silent {
		ls.audit(actx, r, auditWatch, "", nil)
	} else {
		ls.audit(actx, r, auditJoin, "", nil)
	}
	return w, nil
}

// leave removes w, as it leaves or is cut off for why.
func (ls *liveSession) leave(w *Watcher, why string) {
	ls.mu.Lock()
	audit := ls.remove(w, why)
	ls.mu.Unlock()
	if audit != nil {
		audit()
	}
}

// remove removes w for why, and returns its audit, to run once ls.mu is
// let go; nil when w left already. ls.mu is held.
func (ls *liveSession) remove(w *Watcher, why string) func() {
	if _, ok := ls.watchers[w]; !ok {
		return nil
	}
	delete(ls.watchers, w)
	ls.srv.lives.removeWatcher(w)
	w.stop(why)
	r := w.req
	if w.silent {
		ls.silent--
	} else {
		ls.changed()
		ls.tell(fmt.Sprintf("%s left this session", r.User.Username))
		_ = ls.marker(r.User.Username + " left")
	}
	now := ls.srv.clock.Now()
	return func() {
		details := map[string]any{"started_at": w.started.UTC().Format(time.RFC3339), "ended_at": now.UTC().Format(time.RFC3339),
			"duration_seconds": int64(now.Sub(w.started) / time.Second)}
		if why != "" {
			details["reason"] = why
		}
		action := auditLeave
		if w.silent {
			action = auditWatchEnd
		}
		ls.audit(context.Background(), r, action, "", details)
	}
}

// end ends the live session for why: it leaves the registry, its
// watchers leave, and its waiting requests are declined.
func (ls *liveSession) end(why string) {
	ls.srv.lives.remove(ls)
	ls.mu.Lock()
	if ls.ended {
		ls.mu.Unlock()
		return
	}
	ls.ended = true
	asks := ls.asks
	ls.asks = nil
	ls.changed()
	ws := make([]*Watcher, 0, len(ls.watchers))
	for w := range ls.watchers {
		ws = append(ws, w)
	}
	ls.mu.Unlock()
	for _, a := range asks {
		a.answer <- false
	}
	for _, w := range ws {
		ls.leave(w, why)
	}
}

// output passes the session's output to its watchers and keeps the
// latest for new ones.
func (ls *liveSession) output(p []byte) {
	if len(p) == 0 {
		return
	}
	ls.mu.Lock()
	defer ls.mu.Unlock()
	if len(p) >= replayBytes {
		ls.replay = append(ls.replay[:0], p[len(p)-replayBytes:]...)
	} else {
		if over := len(ls.replay) + len(p) - replayBytes; over > 0 {
			ls.replay = append(ls.replay[:0], ls.replay[over:]...)
		}
		ls.replay = append(ls.replay, p...)
	}
	for w := range ls.watchers {
		if !w.push(LiveEvent{Data: slices.Clone(p)}) {
			// Cut off now, so it never sees output after a gap; the
			// audit log is written without holding up the output.
			audit := ls.remove(w, leaveReasonBehind)
			go audit()
		}
	}
}

// resize passes the session's new terminal size to its watchers.
func (ls *liveSession) resize(cols, rows int) {
	ls.mu.Lock()
	defer ls.mu.Unlock()
	ls.cols, ls.rows = termSize(cols), termSize(rows)
	for w := range ls.watchers {
		w.push(LiveEvent{Cols: ls.cols, Rows: ls.rows})
	}
}

// filter reads the session user's input for the answer to a waiting
// join request: Ctrl-] then y or n answers it, and is taken out; the
// escape and any other key go on as typed. With no request waiting the
// input goes on untouched. It returns the input to pass on.
func (ls *liveSession) filter(p []byte) []byte {
	ls.mu.Lock()
	defer ls.mu.Unlock()
	if len(ls.asks) == 0 && !ls.esc {
		return p
	}
	out := make([]byte, 0, len(p)+1)
	for _, b := range p {
		switch {
		case ls.esc:
			ls.esc = false
			if len(ls.asks) > 0 && ls.asks[0] == ls.escFor {
				switch b {
				case 'y', 'Y':
					ls.decide(ls.asks[0], true)
					continue
				case 'n', 'N':
					ls.decide(ls.asks[0], false)
					continue
				}
			}
			out = append(out, escKey, b)
		case b == escKey && len(ls.asks) > 0:
			ls.esc, ls.escFor = true, ls.asks[0]
		default:
			out = append(out, b)
		}
	}
	return out
}

// LiveEvent is what a watcher sees: output (Data), or the session's
// terminal size when Data is nil.
type LiveEvent struct {
	Data       []byte
	Cols, Rows int
}

// Watcher watches or joined a live session.
type Watcher struct {
	ls      *liveSession
	req     JoinRequest
	info    LiveInfo
	silent  bool
	started time.Time
	wake    chan struct{}
	// gone is closed once the watch ended.
	gone chan struct{}

	mu     sync.Mutex
	events []LiveEvent
	size   int
	done   bool
	why    string
}

// Info is the session as the watcher joined it.
func (w *Watcher) Info() LiveInfo { return w.info }

// Writable reports whether the watcher joined read-write.
func (w *Watcher) Writable() bool { return w.req.Write }

// Silent reports whether the watch is an admin's silent one.
func (w *Watcher) Silent() bool { return w.silent }

// push queues ev, and reports false when the watcher fell too far
// behind (it is then cut off).
func (w *Watcher) push(ev LiveEvent) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.done {
		return true
	}
	if w.size+len(ev.Data) > watcherQueue {
		return false
	}
	w.events = append(w.events, ev)
	w.size += len(ev.Data)
	select {
	case w.wake <- struct{}{}:
	default:
	}
	return true
}

// stop ends the watch for why; what is queued is still read first.
func (w *Watcher) stop(why string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.done {
		return
	}
	w.done, w.why = true, why
	close(w.gone)
	if why == leaveReasonBehind {
		w.events, w.size = nil, 0
	}
	select {
	case w.wake <- struct{}{}:
	default:
	}
}

// Next returns the next event, waiting for one; io.EOF once the watch
// ended (Reason says why), or ctx's error.
func (w *Watcher) Next(ctx context.Context) (LiveEvent, error) {
	for {
		w.mu.Lock()
		if len(w.events) > 0 {
			ev := w.events[0]
			w.events[0] = LiveEvent{}
			w.events = w.events[1:]
			w.size -= len(ev.Data)
			w.mu.Unlock()
			return ev, nil
		}
		if w.done {
			w.mu.Unlock()
			return LiveEvent{}, io.EOF
		}
		w.mu.Unlock()
		select {
		case <-w.wake:
		case <-ctx.Done():
			return LiveEvent{}, ctx.Err()
		}
	}
}

// Reason is why the watch ended: "" when the watcher left.
func (w *Watcher) Reason() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.why
}

// ErrReadOnly is Send's error for a view-only watcher.
var ErrReadOnly = errors.New("gateway: the watcher joined view-only")

// Send sends a read-write joiner's input to the server, seen by the
// session's watch as the session user's is; io.ErrClosedPipe once the
// joiner left, the session user's input ended, which ends the server's, the
// watch ended the session, or the gateway cut their connection off. ctx ends
// once the joiner is gone: input that waits then isn't sent.
func (w *Watcher) Send(ctx context.Context, p []byte) error {
	if !w.req.Write {
		return ErrReadOnly
	}
	err := w.ls.t.send(ctx, p, w)
	if errors.Is(err, io.ErrClosedPipe) && ctx.Err() == nil {
		w.ls.leave(w, leaveReasonInput)
	}
	return err
}

// left reports whether the watch ended.
func (w *Watcher) left() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.done
}

// Close leaves the session.
func (w *Watcher) Close() { w.ls.leave(w, "") }

// winchReq is a window-change request's payload (RFC 4254 §6.7).
type winchReq struct {
	Columns, Rows uint32
	Width, Height uint32
}

// sized notes the terminal size a request from the user asks for, and
// passes a live session's new size to its watchers.
func (t *tapped) sized(req *ssh.Request) {
	switch req.Type {
	case "pty-req":
		var p ptyReq
		if ssh.Unmarshal(req.Payload, &p) == nil && !t.started {
			t.cols, t.rows = termSize(int(p.Columns)), termSize(int(p.Rows))
		}
	case "window-change":
		var w winchReq
		if ssh.Unmarshal(req.Payload, &w) == nil {
			t.cols, t.rows = termSize(int(w.Columns)), termSize(int(w.Rows))
			if ls := t.live.Load(); ls != nil {
				ls.resize(t.cols, t.rows)
			}
		}
	}
}

// CanJoin reports whether u may watch the live session id, or with write
// join it read-write, once its user accepts: for the pages, which offer
// Watch and Join only as the viewer's permissions allow.
func (s *Server) CanJoin(ctx context.Context, u auth.User, id string, write bool) bool {
	ls := s.lives.get(id)
	return ls != nil && s.mayJoin(ctx, u, ls, write) == nil
}

// stopWatchers ends the user's watches for why: all of them, or only
// those through the gateway that the key keyID opened when it is set.
func (s *Server) stopWatchers(userID, keyID, why string) {
	for _, w := range s.lives.watchersOf(userID) {
		if keyID == "" || w.req.KeyID == keyID {
			w.ls.leave(w, why)
		}
	}
}

// accessChanged ends the user's watches they may no longer have, and
// drops their waiting join requests likewise, as their role, groups or
// permission sets changed: each is checked again as it was let in, with
// the user read again, and a silent watch also needs them to still be an
// admin.
func (s *Server) accessChanged(ctx context.Context, userID string) {
	ws := s.lives.watchersOf(userID)
	asks := s.asksOf(userID)
	if len(ws) == 0 && len(asks) == 0 {
		return
	}
	var u auth.User
	if len(ws) > 0 {
		u = ws[0].req.User
	} else {
		u = asks[0].a.user
	}
	cur, ok := s.currentUser(ctx, u)
	for _, w := range ws {
		if !ok || !s.allowed(ctx, cur, w.ls, w.req.Write, w.silent) {
			w.ls.leave(w, leaveReasonAccess)
		}
	}
	for _, p := range asks {
		if !ok || !s.allowed(ctx, cur, p.ls, p.a.Write, false) {
			p.ls.revoke(p.a)
		}
	}
}

// currentUser reads u again, as access changes are checked, and reports
// false when it can't be read; u as it is when the gateway can't read
// users.
func (s *Server) currentUser(ctx context.Context, u auth.User) (auth.User, bool) {
	g, ok := s.o.Users.(userGetter)
	if !ok {
		return u, true
	}
	cur, err := g.GetUser(ctx, u.ID)
	if err != nil {
		s.log.Error("gateway: reading a user again for live view; ending their watches and requests",
			slog.String("user", u.Username), slog.String("error", err.Error()))
		return u, false
	}
	return cur, true
}

// allowed reports whether u may still watch, or with write join, the
// session; a silent watch also needs u to be an admin.
func (s *Server) allowed(ctx context.Context, u auth.User, ls *liveSession, write, silent bool) bool {
	return (!silent || isAdmin(u)) && s.mayJoin(ctx, u, ls, write) == nil
}

// pendingAsk is a waiting join request and its session.
type pendingAsk struct {
	ls *liveSession
	a  *joinAsk
}

// asksOf returns the user's waiting join requests.
func (s *Server) asksOf(userID string) []pendingAsk {
	var out []pendingAsk
	for _, ls := range s.lives.all() {
		ls.mu.Lock()
		for _, a := range ls.asks {
			if a.user.ID == userID {
				out = append(out, pendingAsk{ls, a})
			}
		}
		ls.mu.Unlock()
	}
	return out
}

// revoke drops a waiting request whose asker's access changed: the
// session user is told it was withdrawn, and the asker is refused.
func (ls *liveSession) revoke(a *joinAsk) {
	ls.mu.Lock()
	defer ls.mu.Unlock()
	if !ls.drop(a) {
		return
	}
	a.revoked = true
	ls.tell(fmt.Sprintf("%s's request to join this session was withdrawn", a.Username))
	a.answer <- false
}
