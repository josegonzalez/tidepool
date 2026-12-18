package tunnel

import (
	"log/slog"
	"sync"
	"time"

	"github.com/josegonzalez/tidepool/internal/agentlimit"
	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/pki"
)

// Closer is an open tunnel as a Registry holds it.
type Closer interface {
	Close() error
}

// RegistryOptions configures a Registry.
type RegistryOptions struct {
	Clock  clock.Clock
	Logger *slog.Logger
	// OpenBurst and OpenEvery override the tunnels an agent may open,
	// openBurst and openEvery; MessageBurst and MessageEvery its control
	// messages, messageBurst and messageEvery; AuditBurst and AuditEvery
	// its tunnels' audits, auditBurst and auditEvery; and MaxLimited the
	// agents each limit holds, maxLimited. For tests.
	OpenBurst    int
	OpenEvery    time.Duration
	MessageBurst int
	MessageEvery time.Duration
	AuditBurst   int
	AuditEvery   time.Duration
	MaxLimited   int
}

// Registry holds the control server's open tunnels, one per agent. A tunnel
// is one long request, so the certificate check every agent request
// gets happens only when it opens: the hub closes a tunnel when the
// certificate it opened with is revoked (Revoked, which
// enroll.Options.Revoked calls) and when that certificate expires.
type Registry[S Closer] struct {
	clock clock.Clock
	log   *slog.Logger

	mu       sync.Mutex
	closed   bool
	byAgent  map[pki.Identity]*hubEntry[S]
	bySerial map[string]*hubEntry[S]
	// seen holds the certificate serials and addresses tunnels came
	// from, so each pair is audited once.
	seen map[[2]string]bool
	// failures holds the failed upgrades agents reported, by
	// certificate serial, target version and error, so each is audited
	// once.
	failures map[[3]string]bool

	// opens, messages and audits are each agent's budgets, kept across
	// its tunnels, so reconnecting doesn't refill them (§7.6.2).
	opens, messages, audits *agentlimit.Limits
	// held holds the audits left out of an agent's budget, for its
	// next tunnel with budget.
	held *heldAudits
}

type hubEntry[S Closer] struct {
	agent  pki.Identity
	serial string
	sess   S
	timer  clock.Timer
}

// NewRegistry returns an empty Registry.
func NewRegistry[S Closer](o RegistryOptions) *Registry[S] {
	h := &Registry[S]{clock: o.Clock, log: o.Logger, byAgent: map[pki.Identity]*hubEntry[S]{}, bySerial: map[string]*hubEntry[S]{},
		seen: map[[2]string]bool{}, failures: map[[3]string]bool{}}
	if h.clock == nil {
		h.clock = clock.New()
	}
	if h.log == nil {
		h.log = slog.Default()
	}
	maxAgents := orDefault(o.MaxLimited, maxLimited)
	h.opens = agentlimit.New(orDefault(o.OpenBurst, openBurst), orDefault(o.OpenEvery, openEvery), maxAgents)
	h.messages = agentlimit.New(orDefault(o.MessageBurst, messageBurst), orDefault(o.MessageEvery, messageEvery), maxAgents)
	h.audits = agentlimit.New(orDefault(o.AuditBurst, auditBurst), orDefault(o.AuditEvery, auditEvery), maxAgents)
	h.held = newHeldAudits(maxHeldEach, maxHeld)
	return h
}

// orDefault is v, or def when v isn't positive.
func orDefault[T int | time.Duration](v, def T) T {
	if v <= 0 {
		return def
	}
	return v
}

// allowOpen takes one of the tunnels agent may open, or reports how
// long until it may open one.
func (h *Registry[S]) allowOpen(agent pki.Identity) (bool, time.Duration) {
	return h.opens.Take(agent, h.clock.Now())
}

// allowMessage takes one of the control messages agent may send, across
// its tunnels.
func (h *Registry[S]) allowMessage(agent pki.Identity) bool {
	ok, _ := h.messages.Take(agent, h.clock.Now())
	return ok
}

// allowAudit takes one of the audits agent's tunnels may write.
func (h *Registry[S]) allowAudit(agent pki.Identity) bool {
	ok, _ := h.audits.Take(agent, h.clock.Now())
	return ok
}

// holdAudit holds e, named by key, for agent's next tunnel with budget,
// recorded at the time it happened, and reports whether it is held:
// false when as many are held as may be.
func (h *Registry[S]) holdAudit(agent pki.Identity, key [3]string, e audit.Entry) bool {
	if e.At.IsZero() {
		e.At = h.clock.Now()
	}
	return h.held.hold(agent, heldAudit{key: key, entry: e})
}

// nextHeld takes agent's oldest held audit when its budget allows one,
// and returns it with how many are still held.
func (h *Registry[S]) nextHeld(agent pki.Identity) (heldAudit, int, bool) {
	return h.held.next(agent, func() bool { return h.allowAudit(agent) })
}

// Register holds sess as agent's tunnel, opened with the certificate
// serial that expires at notAfter, and returns the function that lets
// it go when it ends. An agent has one tunnel: an earlier one is closed,
// as one left behind when the agent's network changed. The hub closes
// sess at notAfter, at once when that has passed or the hub is closed,
// and when the certificate is revoked.
func (h *Registry[S]) Register(agent pki.Identity, serial string, notAfter time.Time, sess S) (unregister func()) {
	unregister, _, _ = h.Replace(agent, serial, notAfter, sess)
	return unregister
}

// Replace is Register, and also returns the tunnel sess replaced, which
// it is closing, when there was one.
func (h *Registry[S]) Replace(agent pki.Identity, serial string, notAfter time.Time, sess S) (unregister func(), replaced S, ok bool) {
	e := &hubEntry[S]{agent: agent, serial: serial, sess: sess}
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		_ = sess.Close()
		return func() {}, replaced, false
	}
	old := h.byAgent[agent]
	if old != nil {
		h.removeLocked(old)
	}
	h.byAgent[agent] = e
	h.bySerial[serial] = e
	e.timer = h.clock.AfterFunc(h.clock.Until(notAfter), func() { h.end(e, "the certificate expired") })
	h.mu.Unlock()
	if old != nil {
		h.log.Info("tunnel: an agent's newer tunnel replaces its earlier one",
			slog.String("agent", agent.String()), slog.String("serial", serial))
		go closeQuietly(old.sess)
		replaced, ok = old.sess, true
	}
	return func() {
		h.mu.Lock()
		h.removeLocked(e)
		h.mu.Unlock()
	}, replaced, ok
}

// removeLocked forgets e, if it is still held. h.mu is held.
func (h *Registry[S]) removeLocked(e *hubEntry[S]) {
	if h.byAgent[e.agent] != e {
		return
	}
	delete(h.byAgent, e.agent)
	delete(h.bySerial, e.serial)
	e.timer.Stop()
}

// end closes e's tunnel, if it is still held, saying why.
func (h *Registry[S]) end(e *hubEntry[S], why string) {
	h.mu.Lock()
	held := h.byAgent[e.agent] == e
	h.removeLocked(e)
	h.mu.Unlock()
	if !held {
		return
	}
	h.log.Info("tunnel: closing a tunnel", slog.String("agent", e.agent.String()), slog.String("serial", e.serial),
		slog.String("reason", why))
	go closeQuietly(e.sess)
}

// Revoked closes the tunnels opened with any of the certificates, for
// enroll.Options.Revoked.
func (h *Registry[S]) Revoked(serials []string) {
	for _, s := range serials {
		h.mu.Lock()
		e := h.bySerial[s]
		h.mu.Unlock()
		if e != nil {
			h.end(e, "the certificate was revoked")
		}
	}
}

// maxSeen bounds Registry.seen; past it, the pairs are forgotten and may
// be audited again.
const maxSeen = 4096

// seenFrom reports whether a tunnel with serial from addr was audited
// before, so a tunnel's address is audited once per pair rather than at
// each reconnect.
func (h *Registry[S]) seenFrom(serial, addr string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.seen[[2]string{serial, addr}]
}

// markSeen records that the tunnel with serial from addr was audited.
func (h *Registry[S]) markSeen(serial, addr string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.seen) >= maxSeen {
		clear(h.seen)
	}
	h.seen[[2]string{serial, addr}] = true
}

// newFailure records a failed upgrade the agent with serial reported,
// and reports whether it is new; past maxSeen, they are forgotten and
// may be audited again.
func (h *Registry[S]) newFailure(serial, target, err string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	k := [3]string{serial, target, err}
	if h.failures[k] {
		return false
	}
	if len(h.failures) >= maxSeen {
		clear(h.failures)
	}
	h.failures[k] = true
	return true
}

// forgetFailure forgets a failed upgrade newFailure recorded, as when
// its audit was neither recorded nor held, so it is audited again.
func (h *Registry[S]) forgetFailure(serial, target, err string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	delete(h.failures, [3]string{serial, target, err})
}

// Get returns agent's tunnel, when it has one open.
func (h *Registry[S]) Get(agent pki.Identity) (S, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	e, ok := h.byAgent[agent]
	if !ok {
		var zero S
		return zero, false
	}
	return e.sess, true
}

// All returns the open tunnels.
func (h *Registry[S]) All() []S {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]S, 0, len(h.byAgent))
	for _, e := range h.byAgent {
		out = append(out, e.sess)
	}
	return out
}

// Len returns how many tunnels are open.
func (h *Registry[S]) Len() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.byAgent)
}

// Close closes every tunnel, as the server shuts down, and every one
// registered after.
func (h *Registry[S]) Close() {
	h.mu.Lock()
	h.closed = true
	all := make([]*hubEntry[S], 0, len(h.byAgent))
	for _, e := range h.byAgent {
		all = append(all, e)
	}
	for _, e := range all {
		h.removeLocked(e)
	}
	h.mu.Unlock()
	// A tunnel's close waits for the WebSocket's closing handshake:
	// all of them at once.
	var wg sync.WaitGroup
	for _, e := range all {
		wg.Go(func() { closeQuietly(e.sess) })
	}
	wg.Wait()
}

// closeQuietly closes a tunnel. The registry closes them in goroutines,
// since a close waits for the WebSocket's closing handshake, and the
// callers, such as a renewal's answer, shouldn't.
func closeQuietly[S Closer](s S) { _ = s.Close() }
