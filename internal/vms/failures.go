package vms

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/josegonzalez/tidepool/internal/activity"
	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/jobs"
	"github.com/josegonzalez/tidepool/internal/providers"
)

// Failure handling (§7.34): a failed server's instance is destroyed
// (runCleanup); a server stuck in bootstrapping fails at its deadline; a
// running server whose agent stopped sending heartbeats is flagged as
// missing (§7.6.5); and one whose agent stayed offline past its grace is
// checked with its provider and marked stopped once the provider says its
// instance is (§7.6.6), as the agent powers it off.

const (
	// JoinWindow is how long a bootstrapping server waits for its agent
	// to connect: a join token's 15 minutes and a minute more.
	JoinWindow = 16 * time.Minute
	// bootstrapMargin is added to a run's worst case.
	bootstrapMargin = time.Minute
	// Agent step timeouts (§7.4.1): the setup script's, the sshd step's
	// when it installs sshd, and every other step's.
	setupScriptStepTimeout = 30 * time.Minute
	syncRestoreStepTimeout = 30 * time.Minute
	homeSeedStepTimeout    = 10 * time.Minute
	sshdStepTimeout        = 12 * time.Minute
	stepTimeout            = 2 * time.Minute
	// shellInstallTimeout bounds installing the owner's login shell in
	// the account step (§7.9.2), which an agent tries once.
	shellInstallTimeout = 5 * time.Minute
	// maxStepWait is the longest wait between a step's attempts.
	maxStepWait = 10 * time.Minute
	// OfflineMargin is how long past its offline grace a server whose
	// agent is offline waits before its provider is asked whether the
	// agent powered it off (§7.6.6), and how long apart those checks are.
	OfflineMargin = 5 * time.Minute
	// FailureWait is how often RunFailureChecks checks.
	FailureWait = 30 * time.Second
)

// Reasons a failure check gives in audit entries.
const (
	ReasonFailed       = "failed"
	ReasonAgentOffline = "agent_offline"
	// ReasonBootstrapDeadline is a server failed as its bootstrap didn't
	// finish by its deadline.
	ReasonBootstrapDeadline = "bootstrap_deadline"
)

// Messages of a server failed by its bootstrap deadline.
const (
	errNoAgent       = "the agent didn't connect in time"
	errBootstrapLate = "the bootstrap didn't finish in time"
)

// stepWorst is the longest a bootstrap step can take: every attempt
// running out of time, with the waits between them.
func stepWorst(timeout time.Duration, attempts int, backoff time.Duration) time.Duration {
	attempts = min(max(attempts, 1), config.MaxRetryAttempts)
	d := time.Duration(attempts) * timeout
	wait := backoff
	for i := 1; i < attempts; i++ {
		d += min(wait, maxStepWait)
		wait *= 2
	}
	return d
}

// BootstrapDeadline is how long after a server became bootstrapping, or
// the start job that put it there finished, it fails (§7.4.1): JoinWindow
// while its agent hasn't connected, and once it has, the worst case of
// the template's steps on top, with a minute's margin.
func BootstrapDeadline(set config.TemplateSettings, agentSeen bool) time.Duration {
	if !agentSeen {
		return JoinWindow
	}
	attempts, backoff := set.Retries.Attempts, set.Retries.InitialBackoff.Std()
	d := JoinWindow + bootstrapMargin + stepWorst(sshdStepTimeout, attempts, backoff) + stepWorst(stepTimeout, attempts, backoff) +
		shellInstallTimeout
	if set.SetupScript != "" {
		d += stepWorst(setupScriptStepTimeout, attempts, backoff)
	}
	if set.Home.Mode == "sync" {
		d += stepWorst(syncRestoreStepTimeout, attempts, backoff)
	}
	if set.HomeSeed.Mode == "files" {
		d += stepWorst(homeSeedStepTimeout, attempts, backoff)
	}
	return d
}

// offlineChecks remembers when each server's offline check was last
// enqueued.
type offlineChecks struct {
	mu sync.Mutex
	m  map[string]time.Time
}

// due reports whether the server's offline check may be enqueued at now,
// recording it when it is.
func (o *offlineChecks) due(id string, now time.Time) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.m == nil {
		o.m = map[string]time.Time{}
	}
	if last, ok := o.m[id]; ok && now.Sub(last) < OfflineMargin {
		return false
	}
	o.m[id] = now
	return true
}

// prune forgets the servers not in keep.
func (o *offlineChecks) prune(keep map[string]bool) {
	o.mu.Lock()
	defer o.mu.Unlock()
	for id := range o.m {
		if !keep[id] {
			delete(o.m, id)
		}
	}
}

// RunFailureChecks runs CheckFailures at once and every FailureWait until
// ctx ends.
func (s *Service) RunFailureChecks(ctx context.Context) {
	for {
		if err := s.CheckFailures(ctx); err != nil && ctx.Err() == nil {
			s.log.Error("vms: checking for failed servers", "error", err.Error())
		}
		t := s.clock.NewTimer(FailureWait)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C():
		}
	}
}

// CheckFailures fails the bootstrapping servers past their deadline,
// flags running servers whose agent is missing, and enqueues the offline
// checks of those whose agent has been offline past its grace.
func (s *Service) CheckFailures(ctx context.Context) error {
	booting, err := s.List(ctx, Filter{State: StateBootstrapping, Pool: PoolInclude})
	if err != nil {
		return err
	}
	running, err := s.List(ctx, Filter{State: StateRunning, Pool: PoolInclude})
	if err != nil {
		return err
	}
	cache := versions{}
	var errs []error
	for _, v := range booting {
		errs = append(errs, s.checkDeadline(ctx, cache, v))
	}
	keep := map[string]bool{}
	for _, v := range running {
		keep[v.ID] = true
		errs = append(errs, s.checkAgent(ctx, cache, v))
	}
	s.offlineChecked.prune(keep)
	return errors.Join(errs...)
}

// checkDeadline fails a bootstrapping server past its deadline. One with
// a job still to run, as a start held for its provider, has none yet: the
// deadline counts from the later of when it became bootstrapping and when
// its last job finished.
func (s *Service) checkDeadline(ctx context.Context, cache versions, v VM) error {
	active, err := s.queue.ActiveForVM(ctx, v.ID)
	if err != nil || len(active) > 0 {
		return err
	}
	set, err := s.settings(ctx, cache, v)
	if err != nil {
		return fmt.Errorf("vms: reading the template of %s: %w", v.ID, err)
	}
	var since, finished sql.NullTime
	var runSteps string
	if err := s.st.ReadDB().QueryRowContext(ctx, `SELECT state_since, (SELECT max(finished_at) FROM jobs WHERE vm_id = ?),
		coalesce(bootstrap_steps, '') FROM vms WHERE id = ?`, v.ID, v.ID).Scan(&since, &finished, &runSteps); err != nil {
		return fmt.Errorf("vms: reading %s: %w", v.ID, err)
	}
	from := latest(since.Time, finished.Time)
	seen := !v.AgentLastSeenAt.IsZero() && !v.AgentLastSeenAt.Before(from)
	// The owner's own steps of the run under way count on top (§7.20).
	if s.clock.Now().Before(from.Add(BootstrapDeadline(set, seen) + ownerStepsTime(splitSteps(runSteps)))) {
		return nil
	}
	msg := errNoAgent
	if seen {
		msg = errBootstrapLate
	}
	return s.failLate(audit.WithActor(ctx, audit.System), v, msg)
}

// failLate marks the bootstrapping server failed by its deadline,
// audited as vm.fail.
func (s *Service) failLate(ctx context.Context, v VM, msg string) error {
	return s.feed.Tx(ctx, func(tx *sql.Tx, record activity.RecordFunc) error {
		cur, err := get(ctx, tx, v.ID)
		if err != nil || cur.State != StateBootstrapping {
			return err
		}
		if cur, err = s.setStateTx(ctx, tx, cur, StateFailed, msg); err != nil {
			return err
		}
		if err := s.rec.RecordTx(ctx, tx, audit.Entry{Action: "vm.fail", Target: target(cur),
			Details: map[string]any{"reason": ReasonBootstrapDeadline, "error": msg}}); err != nil {
			return err
		}
		return record(s.entry(ctx, cur, "vm.failed", "failed: "+msg))
	})
}

// checkAgent flags a running server whose agent hasn't been seen for
// three heartbeats as missing, audited once as vm.agent_missing (§7.6.5),
// and enqueues its offline check once it has been offline past the
// template's grace and OfflineMargin, when its offline action is stop.
// The 90 seconds count from the service's start when that is later, so
// a restart doesn't flag every running server; the grace counts from
// when the agent was last seen, so a server its agent powered off while
// the control server was down is checked soon after a restart.
func (s *Service) checkAgent(ctx context.Context, cache versions, v VM) error {
	now := s.clock.Now().UTC()
	seen := latest(v.AgentLastSeenAt, v.RunningSince)
	since := latest(seen, s.started)
	if now.Sub(since) <= offlineAfter {
		return nil
	}
	if !v.AgentMissing {
		if err := s.flagMissing(ctx, v, seen); err != nil {
			return err
		}
	}
	set, err := s.settings(ctx, cache, v)
	if err != nil {
		return fmt.Errorf("vms: reading the template of %s: %w", v.ID, err)
	}
	if set.Agent.OfflineAction != ActionStop || now.Sub(seen) < set.Agent.OfflineGrace.Std()+OfflineMargin ||
		!s.offlineChecked.due(v.ID, now) {
		return nil
	}
	_, _, err = s.queue.Enqueue(ctx, KindOfflineCheck, jobPayload{VMID: v.ID}, jobs.ForVM(v.ID), jobs.DedupePendingForVM(),
		jobs.MaxAttempts(1))
	return err
}

// flagMissing marks the running server's agent missing, once, unless it
// moved on, or its agent was seen, since the check read it: seen is the
// later of its agent's last heartbeat and its running since, as read.
func (s *Service) flagMissing(ctx context.Context, v VM, seen time.Time) error {
	ctx = audit.WithActor(ctx, audit.System)
	return s.st.Tx(ctx, func(tx *sql.Tx) error {
		cur, err := get(ctx, tx, v.ID)
		if err != nil {
			return err
		}
		if cur.State != StateRunning || cur.AgentMissing || !latest(cur.AgentLastSeenAt, cur.RunningSince).Equal(seen) {
			return nil
		}
		if _, err := tx.ExecContext(ctx, `UPDATE vms SET agent_missing_at = ? WHERE id = ?`, s.clock.Now().UTC(), v.ID); err != nil {
			return err
		}
		if err := s.eventTx(ctx, tx, v.ID, "agent", "the agent is missing: no heartbeat since "+seen.Format(time.RFC3339)); err != nil {
			return err
		}
		return s.rec.RecordTx(ctx, tx, audit.Entry{Action: "vm.agent_missing", Target: target(v),
			Details: map[string]any{"agent_last_seen_at": seen.Format(time.RFC3339)}})
	})
}

// agentSeen clears the server's agent missing flag in tx, auditing
// vm.agent_returned, when it was set: its agent was seen again.
func (s *Service) agentSeenTx(ctx context.Context, tx *sql.Tx, id string) error {
	var name string
	err := tx.QueryRowContext(ctx, `UPDATE vms SET agent_missing_at = NULL WHERE id = ? AND agent_missing_at IS NOT NULL
		RETURNING name`, id).Scan(&name)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	ctx = audit.WithActor(ctx, audit.System)
	if err := s.eventTx(ctx, tx, id, "agent", "the agent is back"); err != nil {
		return err
	}
	return s.rec.RecordTx(ctx, tx, audit.Entry{Action: "vm.agent_returned", Target: audit.Target{Type: "vm", ID: id, Name: name}})
}

// runOfflineCheck asks the provider for the status of a running server
// whose agent has been offline past its grace: one the provider reports
// stopped was powered off by its agent (§7.6.6), and is marked stopped,
// audited as vm.stop by the system with the reason agent_offline.
func (s *Service) runOfflineCheck(ctx context.Context, v VM, _ jobs.Job) error {
	if v.State != StateRunning || !v.AgentMissing || v.InstanceID == "" {
		return nil
	}
	resp, err := s.call(ctx, v, providers.Request{Mode: providers.ModeStatus, InstanceID: v.InstanceID, Region: v.Region}, "")
	if err != nil {
		return err
	}
	var st providers.StatusResult
	_ = resp.Decode(&st)
	if st.State != providers.StateStopped {
		return nil
	}
	wctx := context.WithoutCancel(ctx)
	set, _ := s.settings(wctx, versions{}, v)
	grace := config.FormatDuration(set.Agent.OfflineGrace.Std())
	return s.feed.Tx(wctx, func(tx *sql.Tx, record activity.RecordFunc) error {
		cur, err := get(wctx, tx, v.ID)
		if err != nil || cur.State != StateRunning || cur.AgentLastSeenAt.After(v.AgentLastSeenAt) {
			return err
		}
		if cur, err = s.setStateTx(wctx, tx, cur, StateStopped, ""); err != nil {
			return err
		}
		if err := s.eventTx(wctx, tx, v.ID, "agent", "the provider reports the instance stopped: its agent powered it off "+
			"after being offline for "+grace); err != nil {
			return err
		}
		// Its sync home wasn't pushed before it went.
		if err := s.stoppedUnpushedTx(wctx, tx, cur, "the server stopped while its agent was offline, so its home wasn't "+
			"pushed"); err != nil {
			return err
		}
		if err := s.rec.RecordTx(wctx, tx, audit.Entry{Action: "vm.stop", Target: target(cur),
			Details: map[string]any{"reason": ReasonAgentOffline, "offline_grace": grace}}); err != nil {
			return err
		}
		return record(s.entry(wctx, cur, "vm.stopped", "stopped  its agent was offline for "+grace))
	})
}

// cleanupJobTx enqueues the job that destroys the failed server's
// instance (§7.34.2), retrying until it succeeds.
func (s *Service) cleanupJobTx(ctx context.Context, tx *sql.Tx, id string) error {
	_, _, err := s.queue.EnqueueTx(ctx, tx, KindCleanup, jobPayload{VMID: id}, jobs.ForVM(id), jobs.DedupePendingForVM(),
		jobs.RetryForever())
	return err
}

// destroyAll destroys every instance of the server: the one it records
// and each live one list finds with its labels, as a create that failed
// may have made one all the same, or have left something without an id. It
// returns the ids it destroyed. With detach, the server's volumes are
// detached from all of them first, where the provider can, and kept.
func (s *Service) destroyAll(ctx context.Context, v VM, detach bool) ([]string, error) {
	found, _, err := s.findInstances(ctx, v)
	if err != nil {
		return nil, err
	}
	// What list shows isn't gone, whatever status says.
	for _, id := range found {
		s.goneDetach.Delete(goneKey(v, id))
	}
	if detach {
		if err := s.detachVolumes(ctx, v, found); err != nil {
			return nil, err
		}
	}
	var ids []string
	if v.InstanceID != "" {
		ids = append(ids, v.InstanceID)
	}
	for _, id := range found {
		if !slices.Contains(ids, id) {
			ids = append(ids, id)
		}
	}
	for _, id := range ids {
		if err := s.destroy(ctx, v, id); err != nil {
			return nil, err
		}
		s.goneDetach.Delete(goneKey(v, id))
	}
	return slices.DeleteFunc(ids, func(id string) bool { return id == "" }), nil
}

// runCleanup destroys a failed server's instance (§7.34.2), never its
// volumes or snapshots: the row stays failed with its error, its
// instance is forgotten, and the destroy is audited as vm.cleanup by the
// system with the reason failed. A server that is no longer failed, as
// one being terminated, is left to its own job.
func (s *Service) runCleanup(ctx context.Context, v VM, job jobs.Job) error {
	if v.State != StateFailed {
		return nil
	}
	if active, err := s.queue.ActiveForVM(ctx, v.ID); err != nil {
		return err
	} else if len(active) > 1 {
		return jobs.Defer("waiting for the server's other jobs to finish")
	}
	// A sync home's holder with unpushed changes holds their only copy.
	if kept, err := s.keepUnpushed(ctx, v); kept || err != nil {
		return err
	}
	ids, err := s.destroyAll(ctx, v, true)
	if err != nil {
		return err
	}
	drop, unlock, err := s.holdState(ctx, v)
	if err != nil {
		return err
	}
	defer unlock()
	if _, _, err := s.enroll.RevokeServer(ctx, v.ID); err != nil {
		return err
	}
	wctx := context.WithoutCancel(ctx)
	return s.feed.Tx(wctx, func(tx *sql.Tx, record activity.RecordFunc) error {
		cur, err := get(wctx, tx, v.ID)
		if err != nil || cur.State != StateFailed {
			return err
		}
		if err := drop(wctx, tx); err != nil {
			return err
		}
		if _, err := tx.ExecContext(wctx, `UPDATE vms SET instance_id = NULL, addresses = NULL, updated_at = ? WHERE id = ?`,
			s.clock.Now().UTC(), v.ID); err != nil {
			return err
		}
		// With the instance gone its volumes are free for the next
		// create (§7.9).
		if err := s.releaseVolumesTx(wctx, tx, cur, "cleanup"); err != nil {
			return err
		}
		if err := s.releaseLeaseTx(wctx, tx, cur, "home.lease_release", "cleanup"); err != nil {
			return err
		}
		if len(ids) == 0 {
			if err := s.eventTx(wctx, tx, v.ID, "cleanup", "the server failed before it had an instance; no instance to destroy"); err != nil {
				return err
			}
			return s.rec.RecordTx(wctx, tx, audit.Entry{Action: "vm.cleanup", Target: target(cur),
				Details: map[string]any{"reason": ReasonFailed, "instances": []string{}, "error": cur.Error}})
		}
		detail := "instance " + strings.Join(ids, ", ") + " destroyed because the server failed"
		if err := s.eventTx(wctx, tx, v.ID, "cleanup", detail); err != nil {
			return err
		}
		if err := s.rec.RecordTx(wctx, tx, audit.Entry{Action: "vm.cleanup", Target: target(cur),
			Details: map[string]any{"reason": ReasonFailed, "instances": ids, "error": cur.Error}}); err != nil {
			return err
		}
		return record(s.entry(wctx, cur, "vm.cleanup", "instance destroyed  the server failed"))
	})
}
