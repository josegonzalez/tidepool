package gateway

import (
	"context"
	"sync"

	"github.com/josegonzalez/tidepool/internal/pki"
)

// Notices (PRD §7.22): a warning before a server's idle or lifetime
// action, or before its pause ends, is written into the sessions the
// gateway carries to that server, SSH, web terminal and mosh alike, as a
// line on stderr as the max-duration warning is, and not recorded. A
// file transfer's session (a subsystem) and a mosh bootstrap get none.

// notices are the sessions each server's notices go to, by server id.
type notices struct {
	mu sync.Mutex
	m  map[string]map[*tapped]struct{}
}

// add makes t one of the server id's sessions, until the function it
// returns is called.
func (n *notices) add(id string, t *tapped) func() {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.m == nil {
		n.m = map[string]map[*tapped]struct{}{}
	}
	if n.m[id] == nil {
		n.m[id] = map[*tapped]struct{}{}
	}
	n.m[id][t] = struct{}{}
	return func() {
		n.mu.Lock()
		defer n.mu.Unlock()
		delete(n.m[id], t)
		if len(n.m[id]) == 0 {
			delete(n.m, id)
		}
	}
}

// of returns the sessions of the server id that take notices.
func (n *notices) of(id string) []*tapped {
	n.mu.Lock()
	defer n.mu.Unlock()
	out := make([]*tapped, 0, len(n.m[id]))
	for t := range n.m[id] {
		if !t.quiet.Load() {
			out = append(out, t)
		}
	}
	return out
}

// bindNotices makes the session one the notices of its server go to.
func (t *tapped) bindNotices(ct connTap) {
	if ct.ss.target.registered() {
		t.unbind = ct.ss.c.addHostSession(t)
		return
	}
	t.unbind = ct.ss.srv.notices.add(ct.ss.target.Agent.ID, t)
}

// startNotice writes the line Options.Notice gives the session's server,
// if any, on the stderr of a session that starts a shell or a command,
// as a network home's temporary stand-in's warning (§7.9.6), or what a
// registered host's connection has to say. It runs in
// a goroutine of its own, as Notify's writes do, so neither the lookup
// nor a client that reads slowly holds up the session's requests; it
// returns a channel closed once it is done.
func (t *tapped) startNotice() <-chan struct{} {
	done := make(chan struct{})
	ct, ok := t.tap.(connTap)
	if !ok || ct.ss.srv.o.Notice == nil && !ct.ss.target.registered() {
		close(done)
		return done
	}
	ctx := ct.ss.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	go func() {
		defer close(done)
		var msg string
		if h, ok := ct.ss.c.hostOf(); ok {
			msg = h.notice
		} else {
			msg = ct.ss.srv.o.Notice(ctx, ct.ss.target)
		}
		if msg != "" {
			t.noticeWait(msg)
		}
	}()
	return done
}

// HomeNoticer finds the line written into each new session on a server
// (vms.Service).
type HomeNoticer interface {
	HomeNotice(ctx context.Context, vmID string) string
}

// ServerNotice returns the Options.Notice of servers: their home's
// warning, as a temporary local home's (§7.9.6). Hosts get none.
func ServerNotice(servers HomeNoticer) func(ctx context.Context, t Target) string {
	return func(ctx context.Context, t Target) string {
		if t.Agent.Kind != pki.KindVM {
			return ""
		}
		return servers.HomeNotice(ctx, t.Agent.ID)
	}
}

// Notify writes msg, as `tidepool: <msg>`, on the stderr of each session
// the gateway carries to the server vmID, and returns how many it wrote
// to. Each goes out in order with the session's other notices, so a
// session whose client reads slowly holds up no other (tapped.notice).
func (s *Server) Notify(vmID, msg string) int {
	ts := s.notices.of(vmID)
	for _, t := range ts {
		t.notice(msg)
	}
	return len(ts)
}
