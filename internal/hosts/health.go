package hosts

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/josegonzalez/tidepool/internal/activity"
	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/hostkeys"
	"github.com/josegonzalez/tidepool/internal/pki"
)

// The values of Host.Health (§7.35.10).
const (
	// HealthUnknown is a host that wasn't checked yet.
	HealthUnknown = "unknown"
	HealthOK      = "ok"
	// HealthUnreachable is a host whose agent isn't connected, or whose
	// sshd the gateway can't reach.
	HealthUnreachable = "unreachable"
	// HealthKeyChanged is a host with an SSH host key that isn't among
	// those pinned, and HealthKeyPending one with a key and none pinned.
	HealthKeyChanged = "key_changed"
	HealthKeyPending = "key_pending"
)

const (
	// healthEvery is how often hosts are looked at for a change of their
	// health and for a check that is due.
	healthEvery = 15 * time.Second
	// checkRetry is how long after a check that failed the host is checked
	// again before it counts as unreachable.
	checkRetry = time.Minute
	// checkTimeout bounds one check, and maxChecks how many run at once.
	checkTimeout = 15 * time.Second
	maxChecks    = 64
	// checkBurst is how many checks an address and port gets in checkWindow
	// at most, whatever hosts are registered there.
	// fail2ban's stricter modes ban an address after five connections
	// without a login in ten minutes.
	checkBurst  = 4
	checkWindow = 10 * time.Minute
)

// KeyReader connects to an agentless host and returns the SSH host key its
// sshd presents and proves to have, without logging in. It offers the
// algorithms in their order.
type KeyReader func(ctx context.Context, h Host, algorithms []string) (ssh.PublicKey, error)

// prober is when each agentless host is checked.
type prober struct {
	mu    sync.Mutex
	hosts map[string]*probe
	// recent are the checks of each address and port within checkWindow,
	// oldest first.
	recent map[string][]time.Time
}

// probe is one agentless host's checks.
type probe struct {
	address string
	port    int
	// last is the last check or login that counted as one, or when the
	// host was first seen, and next when the next check is due.
	last    time.Time
	next    time.Time
	running bool
	fails   int
	// logins counts the logins that worked, so a check that began before
	// one doesn't say otherwise.
	logins int
}

// target is the address and port that the probe's host is checked at.
func (c *probe) target() string {
	return net.JoinHostPort(strings.ToLower(c.address), strconv.Itoa(c.port))
}

// showHealth sets what people see as the host's health from what was
// recorded and the state of its keys, which an admin's decision changes at
// once.
func (h *Host) showHealth() {
	h.recordedHealth = h.Health
	if h.Health != HealthUnreachable {
		switch {
		case h.KeyState == hostkeys.StateChanged:
			h.Health = HealthKeyChanged
		case h.KeyState == hostkeys.StatePending:
			h.Health = HealthKeyPending
		case h.Health != HealthUnknown:
			h.Health = HealthOK
		}
	}
	if h.Health != h.recordedHealth {
		h.HealthChangedAt = time.Time{}
	}
}

// lookTimes are the times RunHealth looked at the hosts.
type lookTimes struct{ started, last time.Time }

// at returns since when the agents could say that they are there, given that
// RunHealth looks now: since its first look, or its first after the machine
// slept or its clock was set. The monotonic clock may not count a sleep.
func (l *lookTimes) at(now time.Time) time.Time {
	now = now.Round(0)
	if gap := now.Sub(l.last); gap < 0 || gap > 2*healthEvery {
		l.started = now
	}
	l.last = now
	return l.started
}

// RunHealth keeps the hosts' health up to date until ctx ends, reading
// agentless hosts' keys with read, and returns when the checks it began
// have ended.
func (s *Service) RunHealth(ctx context.Context, read KeyReader) {
	var checks sync.WaitGroup
	defer checks.Wait()
	slots := make(chan struct{}, maxChecks)
	var looks lookTimes
	t := s.clock.NewTicker(healthEvery)
	defer t.Stop()
	for {
		due, err := s.lookAtHealth(ctx, looks.at(s.clock.Now()))
		if err != nil && ctx.Err() == nil {
			s.log.Error("hosts: looking at the health of hosts", slog.String("error", err.Error()))
		}
		for _, h := range due {
			checks.Go(func() {
				select {
				case slots <- struct{}{}:
					defer func() { <-slots }()
				case <-ctx.Done():
					return
				}
				if err := s.checkHost(ctx, h, read); err != nil && ctx.Err() == nil {
					s.log.Error("hosts: checking a host", slog.String("host", h.ID), slog.String("error", err.Error()))
				}
			})
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C():
		}
	}
}

// lookAtHealth records the health of hosts with an agent, by when it was
// last seen, and what an admin's decision on a host's keys changed. It
// returns the agentless hosts whose check is due, which count as running
// from then on. An agent has staleAfter from started, when this server
// began to listen for it (lookTimes).
func (s *Service) lookAtHealth(ctx context.Context, started time.Time) ([]Host, error) {
	all, err := s.liveHosts(ctx)
	if err != nil {
		return nil, err
	}
	every := s.cfg().Hosts.CheckInterval.Std()
	var errs []error
	for _, h := range all {
		now := s.clock.Now()
		seen := h.Mode == ModeAgent && !stale(h, now)
		switch {
		case h.Mode == ModeAgent && !seen:
			if now.Sub(started) > staleAfter && now.Sub(h.EnrolledAt) > staleAfter && h.recordedHealth != HealthUnreachable {
				errs = append(errs, s.setHealth(ctx, h, false, "its agent isn't connected"))
			}
		case h.Mode == ModeAgentless && every == 0:
			if h.recordedHealth != HealthUnknown {
				_, err := s.st.DB().ExecContext(ctx, `UPDATE hosts SET health = ?, health_error = '', health_changed_at = NULL WHERE id = ?`,
					HealthUnknown, h.ID)
				errs = append(errs, err)
			}
		case seen && (h.recordedHealth == HealthUnreachable || h.recordedHealth == HealthUnknown),
			h.recordedHealth != HealthUnreachable && h.recordedHealth != HealthUnknown && h.recordedHealth != h.Health:
			errs = append(errs, s.setHealth(ctx, h, true, ""))
		}
	}
	return s.probes.due(all, every, s.clock.Now()), errors.Join(errs...)
}

// due returns the agentless hosts to check now, each a while after the last
// check, and forgets the hosts that are gone. No host is checked when every
// is 0.
func (p *prober) due(all []Host, every time.Duration, now time.Time) []Host {
	p.mu.Lock()
	defer p.mu.Unlock()
	was := p.hosts
	p.hosts = map[string]*probe{}
	if every == 0 {
		return nil
	}
	recent := map[string][]time.Time{}
	var due []Host
	for _, h := range all {
		if h.Mode != ModeAgentless {
			continue
		}
		c := was[h.ID]
		switch {
		case c == nil:
			// After a restart the checks are spread out.
			c = &probe{address: h.Address, port: h.Port, last: now, next: now}
			if h.recordedHealth != HealthUnknown {
				c.next = now.Add(rand.N(every)) //nolint:gosec // G404: only spreads the checks
			}
		case c.address != h.Address || c.port != h.Port:
			c = &probe{address: h.Address, port: h.Port, last: now, next: now}
		}
		p.hosts[h.ID] = c
		if end := c.last.Add(every); c.next.After(end) {
			c.next = end
		}
		to := c.target()
		if _, ok := recent[to]; !ok {
			recent[to] = slices.DeleteFunc(p.recent[to], func(at time.Time) bool { return now.Sub(at) >= checkWindow })
		}
		if !c.running && !c.next.After(now) {
			due = append(due, h)
		}
	}
	p.recent = recent
	// Of several hosts at one address, those that wait longest come first.
	slices.SortStableFunc(due, func(a, b Host) int { return p.hosts[a.ID].next.Compare(p.hosts[b.ID].next) })
	return slices.DeleteFunc(due, func(h Host) bool {
		c := p.hosts[h.ID]
		to := c.target()
		if len(recent[to]) >= checkBurst {
			return true
		}
		c.running, c.last, c.next = true, now, now.Add(every)
		recent[to] = append(recent[to], now)
		return false
	})
}

// checkHost checks an agentless host by the SSH host key it presents, which
// is compared with those pinned for it as at a login.
func (s *Service) checkHost(ctx context.Context, h Host, read KeyReader) error {
	s.probes.mu.Lock()
	c := s.probes.hosts[h.ID]
	if c == nil || c.address != h.Address || c.port != h.Port {
		s.probes.mu.Unlock()
		return nil
	}
	logins := c.logins
	s.probes.mu.Unlock()

	id := pki.Identity{Kind: pki.KindHost, ID: h.ID}
	algorithms, err := s.keys.Algorithms(ctx, id)
	var key ssh.PublicKey
	var failure error
	if err == nil {
		key, failure = s.readKey(ctx, h, algorithms, read)
	}
	if err == nil && failure == nil {
		// The address may have been changed while the check ran, and what
		// listens at the old one is no longer this host.
		var now Host
		if now, err = getHost(ctx, s.st.ReadDB(), h.ID); err == nil && now.sameAddress(h) {
			if err = s.keys.Check(ctx, id, key); errors.As(err, new(*hostkeys.Mismatch)) {
				err = nil
			}
		}
	}

	s.probes.mu.Lock()
	c.running = false
	stopped := err != nil || ctx.Err() != nil
	beaten := failure != nil && c.logins != logins
	first := false
	if !stopped && !beaten {
		if failure == nil {
			c.fails = 0
		} else if c.fails++; c.fails == 1 {
			first = true
			if again := s.clock.Now().Add(checkRetry); again.Before(c.next) {
				c.next = again
			}
		}
	}
	s.probes.mu.Unlock()
	switch {
	case stopped:
		return err
	case beaten, first && h.recordedHealth != HealthUnreachable:
		return nil
	case failure != nil:
		return s.setHealth(ctx, h, false, failed(failure))
	}
	return s.setHealth(ctx, h, true, "")
}

// readKey is read within checkTimeout.
func (s *Service) readKey(ctx context.Context, h Host, algorithms []string, read KeyReader) (ssh.PublicKey, error) {
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	late := fmt.Errorf("no answer within %s", checkTimeout)
	defer s.clock.AfterFunc(checkTimeout, func() { cancel(late) }).Stop()
	key, err := read(ctx, h, algorithms)
	if err != nil && errors.Is(context.Cause(ctx), late) {
		err = late
	}
	return key, err
}

// failed is what a check failed with, without the gateway's own port, which
// is another one each time.
func failed(err error) string {
	var op *net.OpError
	if errors.As(err, &op) && op.Op != "dial" {
		return op.Op + ": " + op.Err.Error()
	}
	return err.Error()
}

// HostReached hears of a login to an agentless host whose sshd answered,
// which counts as a check.
func (s *Service) HostReached(ctx context.Context, h Host) error {
	every := s.cfg().Hosts.CheckInterval.Std()
	if h.Mode != ModeAgentless || every == 0 {
		return nil
	}
	// A check that failed since the login began may have been recorded.
	missed := false
	s.probes.mu.Lock()
	if c := s.probes.hosts[h.ID]; c != nil && c.address == h.Address && c.port == h.Port {
		c.logins++
		missed = c.fails > 0
		c.fails, c.last = 0, s.clock.Now()
		c.next = c.last.Add(every)
	}
	s.probes.mu.Unlock()
	if !missed && h.recordedHealth != HealthUnreachable && h.recordedHealth != HealthUnknown {
		return nil
	}
	return s.setHealth(context.WithoutCancel(ctx), h, true, "")
}

// HostUnreached hears of a login that couldn't connect to an agentless
// host, which is then checked soon.
func (s *Service) HostUnreached(h Host) {
	s.probes.mu.Lock()
	defer s.probes.mu.Unlock()
	c := s.probes.hosts[h.ID]
	if c == nil || c.address != h.Address || c.port != h.Port {
		return
	}
	next := s.clock.Now()
	if recent := s.probes.recent[c.target()]; len(recent) > 0 {
		if again := recent[len(recent)-1].Add(checkRetry); again.After(next) {
			next = again
		}
	}
	if next.Before(c.next) {
		c.next = next
	}
}

// sameAddress reports whether h is live and listens where o does.
func (h Host) sameAddress(o Host) bool {
	return h.State == StateActive && h.Address == o.Address && h.Port == o.Port
}

// setHealth records that the host as was read was reached, or wasn't
// because of problem. One that becomes unreachable is audited as
// host.unreachable, and one that no longer is as host.reachable, and both
// are shown in the admins' feed. A host that changed since is left alone.
func (s *Service) setHealth(ctx context.Context, was Host, reached bool, problem string) error {
	problem = reported(problem)
	err := s.st.Tx(ctx, func(tx *sql.Tx) error {
		h, err := getHost(ctx, tx, was.ID)
		if err != nil {
			return err
		}
		now := s.clock.Now().UTC()
		if !h.sameAddress(was) || (h.Mode == ModeAgent && stale(h, now) == reached) {
			return nil
		}
		old := h.recordedHealth
		h.Health = HealthUnreachable
		if reached {
			h.Health = HealthOK
			h.showHealth()
		}
		if h.Health == old {
			if problem != h.HealthError {
				_, err = tx.ExecContext(ctx, `UPDATE hosts SET health_error = ? WHERE id = ?`, problem, h.ID)
			}
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE hosts SET health = ?, health_error = ?, health_changed_at = ? WHERE id = ?`,
			h.Health, problem, now, h.ID); err != nil {
			return err
		}
		e := audit.Entry{Action: "host.reachable", Actor: &audit.System, Target: hostTarget(h)}
		summary := "can be reached again"
		switch {
		case !reached:
			e.Action, e.Details = "host.unreachable", map[string]any{"error": problem}
			summary = "can't be reached: " + problem
		case old != HealthUnreachable:
			return nil
		}
		if err := s.rec.RecordTx(ctx, tx, e); err != nil || s.feed == nil {
			return err
		}
		a, err := s.feed.RecordTx(ctx, tx, activity.Entry{Kind: activity.KindLifecycle, Action: e.Action, ActorName: audit.System.Name,
			TargetType: "host", TargetID: h.ID, TargetName: h.Name, Summary: summary})
		if err == nil {
			s.st.AfterCommit(tx, func() { s.feed.Publish(a) })
		}
		return err
	})
	if err != nil {
		return fmt.Errorf("hosts: recording the health of %s: %w", was.ID, err)
	}
	return nil
}
