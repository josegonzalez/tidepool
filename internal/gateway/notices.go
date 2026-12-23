package gateway

import (
	"io"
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
	if ct.ss.target.Agent.Kind != pki.KindVM {
		return
	}
	t.unbind = ct.ss.srv.notices.add(ct.ss.target.Agent.ID, t)
}

// Notify writes msg, as `tidepool: <msg>`, on the stderr of each session
// the gateway carries to the server vmID, and returns how many it wrote
// to. Each write runs in a goroutine of its own, so a session whose
// client reads slowly holds up no other.
func (s *Server) Notify(vmID, msg string) int {
	ts := s.notices.of(vmID)
	for _, t := range ts {
		go func() { _, _ = io.WriteString(t.down.Stderr(), "tidepool: "+msg+"\r\n") }()
	}
	return len(ts)
}
