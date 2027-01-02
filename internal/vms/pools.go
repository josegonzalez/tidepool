package vms

import (
	"cmp"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/josegonzalez/tidepool/internal/activity"
	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/jobs"
	"github.com/josegonzalez/tidepool/internal/providers"
	"github.com/josegonzalez/tidepool/internal/templates"
)

// Warm pools (§7.5). A template whose pool isn't off keeps servers that
// are booted, have a joined agent and have run the setup script, but
// have no owner: vms rows with owner_id '' and pool_state unclaimed,
// left out of users' lists and quotas, whose cost the ledger bills to
// the pool. Their bootstrap runs every step but the account, and they
// run no idle or lifetime timer: the pool's max age replaces those.
//
// A create that matches a pool (its template's current version, the
// pool's region) claims the oldest ready server in the create's
// transaction: it checks the user's quotas as for a new server, gives
// the server its owner and a fresh name, and moves it to bootstrapping,
// as a start does, so the agent's next run makes the owner's account.
// The claim job then tells the agent to read its plan. The server's
// lifetime and cost count from the claim.
//
// The refill job (KindPoolRefill), run every PoolInterval and after each
// claim, keeps each pool at its target: it terminates pool servers that
// are failed or stopped, older than the max age, from a template version
// a claim wouldn't take, in another region, or past the target, and
// creates servers up to the target while the pool budget allows, the
// provider isn't degraded and fewer than PoolCreatesAtOnce pool creates
// are under way.

// Job kinds of the pools.
const (
	// KindPoolRefill keeps every pool at its target.
	KindPoolRefill = "pool.refill"
	// KindClaim tells a claimed server's agent to read its plan.
	KindClaim = "vm.claim"
)

const (
	// PoolInterval is how often RunPools refills the pools.
	PoolInterval = time.Minute
	// PoolFailing is how many pool servers in a row must fail before a
	// pool can't fill: it shows on "Needs attention" and boots one
	// server at a time until one becomes ready.
	PoolFailing = 3
	// PoolCreatesAtOnce is the most pool servers being created (pending
	// or provisioning) at once across every pool, so a large pool, or a
	// template's new version, doesn't flood its provider.
	PoolCreatesAtOnce = 5
	// refillKey dedupes refill jobs: one is pending or running.
	refillKey = "pools"
	// poolNamePrefix starts a pool server's name until it is claimed.
	poolNamePrefix = "pool-"
	// ClaimCooldown is how long after a user terminated a server claimed
	// from a pool their creates provision fresh instead of claiming, so
	// claiming and terminating in a loop doesn't drain the pool budget
	// with replacements: those boots count against the user.
	ClaimCooldown = 10 * time.Minute
	// claimSeen is how recently a pool server's agent must have been
	// seen for a create to claim it.
	claimSeen = offlineAfter
)

// installNeedsHTTPS is why a template that installs the agent with
// cloud_init can't make servers without an https server.public_url.
const installNeedsHTTPS = "the template downloads the agent with cloud_init, which needs an https server.public_url"

// installProblem returns why the template can't make servers now, or "".
func (s *Service) installProblem(t templates.Template) string {
	if u, err := url.Parse(s.cfg().Server.PublicURL); t.Settings.AgentInstall == InstallCloudInit && (err != nil || u.Scheme != "https") {
		return installNeedsHTTPS
	}
	return ""
}

// Why the refill job terminated a pool server, in its audit entry.
const (
	ReasonPoolOff     = "pool_off"
	ReasonPoolFailed  = "pool_failed"
	ReasonPoolMaxAge  = "pool_max_age"
	ReasonPoolVersion = "pool_version"
	ReasonPoolRegion  = "pool_region"
	ReasonPoolShrink  = "pool_shrink"
	// ReasonPoolAgentMissing is a pool server whose agent stopped
	// sending heartbeats.
	ReasonPoolAgentMissing = "pool_agent_missing"
)

// poolSummaries are the feed's lines for each reason.
var poolSummaries = map[string]string{
	ReasonPoolOff:          "the template's warm pool is off",
	ReasonPoolFailed:       "the pool server failed or stopped",
	ReasonPoolMaxAge:       "the pool server reached the pool's max age",
	ReasonPoolVersion:      "the template has a new version",
	ReasonPoolRegion:       "the pool runs in another region",
	ReasonPoolShrink:       "the pool's target is smaller",
	ReasonPoolAgentMissing: "the pool server's agent is missing",
}

// registerPools registers the pools' jobs on the queue.
func (s *Service) registerPools() {
	s.queue.Register(KindPoolRefill, s.runRefill, jobs.AttemptTimeout(AttemptTimeout), jobs.Concurrency(1))
	s.queue.Register(KindClaim, s.runClaim, jobs.AttemptTimeout(AttemptTimeout))
}

// runRefill runs the refill job as the system.
func (s *Service) runRefill(ctx context.Context, _ jobs.Job) error {
	return s.Refill(audit.WithActor(ctx, audit.System))
}

// enqueueRefillTx enqueues a refill unless one is pending or running.
func (s *Service) enqueueRefillTx(ctx context.Context, tx *sql.Tx) error {
	_, _, err := s.queue.EnqueueTx(ctx, tx, KindPoolRefill, struct{}{}, jobs.DedupeKey(refillKey), jobs.MaxAttempts(1))
	return err
}

// RunPools enqueues a refill at once and every PoolInterval, until ctx
// ends.
func (s *Service) RunPools(ctx context.Context) {
	for {
		if err := s.st.Tx(ctx, func(tx *sql.Tx) error { return s.enqueueRefillTx(ctx, tx) }); err != nil && ctx.Err() == nil {
			s.log.Error("vms: enqueueing a pool refill", "error", err.Error())
		}
		select {
		case <-ctx.Done():
			return
		case <-s.clock.After(PoolInterval):
		}
	}
}

// runClaim attaches the claimed server's volumes to its instance and
// tells its agent to read its plan, so its run mounts them and makes the
// owner's account at once rather than at its next periodic read. An
// agent without a tunnel reads it when its tunnel opens. A provider that
// can't attach volumes to a running instance (the Docker example) gets
// a new instance for the server instead, made with them (reprovision).
func (s *Service) runClaim(ctx context.Context, job jobs.Job) error {
	var p jobPayload
	if err := job.Decode(&p); err != nil {
		return jobs.Permanent(err)
	}
	v, err := s.Get(ctx, p.VMID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil
		}
		return err
	}
	// A server stopped meanwhile keeps its claim pending for its start.
	if v.State != StateBootstrapping {
		return nil
	}
	ctx = audit.WithActor(ctx, audit.System)
	// Once the volumes are attached, the agent's next plan read starts
	// the run that mounts them.
	if ok, err := s.finishClaim(ctx, v); err != nil || !ok {
		return err
	}
	if s.refresh == nil {
		return nil
	}
	return s.refresh(ctx, p.VMID)
}

// poolCompatible reports whether a pool server made from the template's
// version is one a create of the template's current version takes: the
// same version, or one whose settings differ only in the pool's.
func (s *Service) poolCompatible(ctx context.Context, cache map[string]bool, t templates.Template, version int) bool {
	if version == t.Version {
		return true
	}
	key := fmt.Sprintf("%s@%d", t.ID, version)
	if ok, found := cache[key]; found {
		return ok
	}
	ok := false
	if ver, err := s.tpls.Version(ctx, t.ID, version); err == nil {
		ok = !slices.ContainsFunc(config.ChangedKeys(ver.Settings, t.Settings), func(k string) bool {
			return !strings.HasPrefix(k, "pool.")
		})
	}
	cache[key] = ok
	return ok
}

// poolOn reports whether the template keeps a pool now.
func poolOn(t templates.Template) bool {
	return t.Settings.Pool.Mode != "off" && t.Settings.Pool.Mode != "" && len(t.Problems) == 0 && !t.HiddenByConfig
}

// claimTx claims the oldest ready server of the template's pool in
// region for the creator, named name, when the create matches the pool,
// in the create's transaction, and returns it and whether it did. The
// server keeps its id; it gets the owner, the name, the template's
// current version and a new place in the list, and moves to
// bootstrapping, its pool cost period closed so its cost and lifetime
// count from now.
func (s *Service) claimTx(ctx context.Context, tx *sql.Tx, c Creator, tpl templates.Template, region, name string) (VM, bool, error) {
	if !poolOn(tpl) || region != tpl.Settings.PoolRegion() {
		return VM{}, false, nil
	}
	now := s.clock.Now().UTC()
	// A user who terminated a server claimed from a pool a moment ago
	// provisions fresh.
	var cooling int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM audit_events a JOIN vms v ON v.id = a.target_id
		WHERE a.action = 'vm.terminate' AND a.actor_kind IN ('user', 'token') AND a.actor_id = ? AND a.at >= ?
		AND a.target_type = 'vm' AND v.pool_state = 'claimed' AND v.owner_id = a.actor_id`, c.UserID, now.Add(-ClaimCooldown)).Scan(&cooling); err != nil {
		return VM{}, false, err
	}
	if cooling > 0 {
		return VM{}, false, nil
	}
	// Only a server whose agent was seen a moment ago is claimed: one
	// whose agent is gone would fail at its bootstrap deadline.
	rows, err := tx.QueryContext(ctx, `SELECT id, template_version, created_at FROM vms WHERE pool_state = 'unclaimed'
		AND state = 'running' AND template_id = ? AND region = ? AND agent_missing_at IS NULL
		AND coalesce(agent_last_seen_at, running_since) >= ? ORDER BY created_at, seq`, tpl.ID, region, now.Add(-claimSeen))
	if err != nil {
		return VM{}, false, err
	}
	type cand struct {
		id      string
		version int
		created time.Time
	}
	var cands []cand
	for rows.Next() {
		var cd cand
		if err := rows.Scan(&cd.id, &cd.version, &cd.created); err != nil {
			_ = rows.Close()
			return VM{}, false, err
		}
		cands = append(cands, cd)
	}
	if err := rows.Close(); err != nil {
		return VM{}, false, err
	}
	cache := map[string]bool{}
	maxAge := tpl.Settings.Pool.MaxAge.Std()
	for _, cd := range cands {
		if now.Sub(cd.created) >= maxAge || !s.poolCompatible(ctx, cache, tpl, cd.version) {
			continue
		}
		// The pool's period ends here: from now the server is the
		// owner's.
		if err := s.closePeriodTx(ctx, tx, cd.id, now); err != nil {
			return VM{}, false, err
		}
		res, err := tx.ExecContext(ctx, `UPDATE vms SET owner_id = ?, name = ?, pool_state = 'claimed', template_version = ?,
			seq = (SELECT coalesce(max(seq), 0) + 1 FROM vms), created_at = ?, updated_at = ?, accrued_at = ?,
			lifetime_started_at = NULL, lifetime_extension_seconds = 0, last_activity_at = NULL, running_since = NULL
			WHERE id = ? AND pool_state = 'unclaimed' AND state = 'running'`,
			c.UserID, name, tpl.Version, now, now, now, cd.id)
		if err != nil {
			return VM{}, false, err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			continue
		}
		// Nothing set on the pool server carries over to the owner.
		for _, q := range []string{`DELETE FROM pauses WHERE vm_id = ?`, `DELETE FROM vm_warnings WHERE vm_id = ?`} {
			if _, err := tx.ExecContext(ctx, q, cd.id); err != nil {
				return VM{}, false, err
			}
		}
		v, err := get(ctx, tx, cd.id)
		if err != nil {
			return VM{}, false, err
		}
		if err := s.eventTx(ctx, tx, v.ID, "pool", "claimed from the warm pool by "+c.Username); err != nil {
			return VM{}, false, err
		}
		if v, err = s.setStateTx(ctx, tx, v, StateBootstrapping, ""); err != nil {
			return VM{}, false, err
		}
		return v, true, nil
	}
	return VM{}, false, nil
}

// poolCreateTx records a new pool server of the template in region and
// enqueues its create job.
func (s *Service) poolCreateTx(ctx context.Context, tx *sql.Tx, record activity.RecordFunc, t templates.Template, region,
	providerID string) error {
	now := s.clock.Now().UTC()
	id := newID()
	v := VM{ID: id, Name: poolNamePrefix + id[:12], TemplateID: t.ID, TemplateName: t.Name, TemplateVersion: t.Version,
		ProviderID: providerID, Region: region, Arch: t.Settings.Arch, State: StatePending, Pool: PoolUnclaimed}
	if err := providerThereTx(ctx, tx, providerID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO vms (id, seq, owner_id, name, template_id, template_version, provider_id,
		region, arch, state, pool_state, created_at, updated_at)
		VALUES (?, (SELECT coalesce(max(seq), 0) + 1 FROM vms), '', ?, ?, ?, ?, ?, ?, ?, 'unclaimed', ?, ?)`,
		v.ID, v.Name, v.TemplateID, v.TemplateVersion, v.ProviderID, v.Region, v.Arch, v.State, now, now); err != nil {
		return err
	}
	if err := s.eventTx(ctx, tx, v.ID, "state", string(StatePending)); err != nil {
		return err
	}
	if err := s.rec.RecordTx(ctx, tx, audit.Entry{Action: "vm.create", Target: target(v), Details: map[string]any{
		"pool": true, "template": t.Name, "template_version": t.Version, "region": region}}); err != nil {
		return err
	}
	if err := record(s.entry(ctx, v, "vm.create", fmt.Sprintf("created for the warm pool  %s v%d", t.Name, t.Version))); err != nil {
		return err
	}
	_, _, err := s.queue.EnqueueTx(ctx, tx, KindCreate, jobPayload{VMID: v.ID},
		append([]jobs.EnqueueOption{jobs.ForVM(v.ID)}, retryOptions(t.Settings)...)...)
	return err
}

// poolTerminate terminates an unclaimed pool server for reason, when it
// is still unclaimed in the terminate's transaction: a create may have
// claimed it since it was read.
func (s *Service) poolTerminate(ctx context.Context, id, reason string) error {
	_, _, _, err := s.actFor(ctx, id, StateTerminating, sysAction{reason: reason,
		summary: "terminating  " + poolSummaries[reason],
		due:     func(v VM) bool { return v.Pool == PoolUnclaimed }})
	return err
}

// poolStatusTx records a pool server's move to to in its template's pool
// status: a failure counts, and a server that became ready ends the run
// of failures.
func (s *Service) poolStatusTx(ctx context.Context, tx *sql.Tx, v VM, to State, errMsg string) error {
	switch to {
	case StateFailed:
		_, err := tx.ExecContext(ctx, `INSERT INTO pool_status (template_id, failures, last_error, failed_at) VALUES (?, 1, ?, ?)
			ON CONFLICT (template_id) DO UPDATE SET failures = failures + 1, last_error = excluded.last_error,
			failed_at = excluded.failed_at`, v.TemplateID, nullStr(errMsg), s.clock.Now().UTC())
		return err
	case StateRunning:
		_, err := tx.ExecContext(ctx, `UPDATE pool_status SET failures = 0 WHERE template_id = ?`, v.TemplateID)
		return err
	}
	return nil
}

// poolStatus is a template's pool status.
type poolStatus struct {
	failures  int
	lastError string
	failedAt  time.Time
}

func (s *Service) poolStatuses(ctx context.Context) (map[string]poolStatus, error) {
	rows, err := s.st.ReadDB().QueryContext(ctx, `SELECT template_id, failures, coalesce(last_error, ''), failed_at FROM pool_status`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := map[string]poolStatus{}
	for rows.Next() {
		var id string
		var st poolStatus
		var at sql.NullTime
		if err := rows.Scan(&id, &st.failures, &st.lastError, &at); err != nil {
			return nil, err
		}
		st.failedAt = at.Time
		out[id] = st
	}
	return out, rows.Err()
}

// poolSpend returns what unclaimed pool servers cost this month in all
// and by template, in cents, and whether any had an estimate.
func (s *Service) poolSpend(ctx context.Context) (float64, map[string]float64, bool, error) {
	if s.quotas == nil {
		return 0, map[string]float64{}, false, nil
	}
	sp, err := s.quotas.PoolSpend(ctx)
	if err != nil {
		return 0, nil, false, err
	}
	return sp.Cents, sp.ByTemplate, sp.Known, nil
}

// budgetLeft reports whether the pool budget allows another pool server:
// there is none, or this month's spend is below it.
func (s *Service) budgetLeft(spent float64) bool {
	b := s.cfg().Quotas.PoolBudgetCents
	return b.IsUnlimited() || spent < float64(b)
}

// auditExhausted audits that the pool budget is spent, once each UTC
// month, as the system, with the budget and the spend.
func (s *Service) auditExhausted(ctx context.Context, spent float64) error {
	now := s.clock.Now().UTC()
	month := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC)
	return s.st.Tx(ctx, func(tx *sql.Tx) error {
		var n int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM audit_events WHERE action = 'pool.budget_exhausted' AND at >= ?`,
			month).Scan(&n); err != nil || n > 0 {
			return err
		}
		return s.rec.RecordTx(audit.WithActor(ctx, audit.System), tx, audit.Entry{Action: "pool.budget_exhausted",
			Details: map[string]any{"budget_cents": int64(s.cfg().Quotas.PoolBudgetCents), "spend_cents": math.Round(spent*100) / 100,
				"month": month.Format("2006-01")}})
	})
}

// ready reports whether a pool server is ready to be claimed.
func ready(v VM) bool { return v.State == StateRunning }

// Refill keeps every pool at its target (§7.5), as the package's comment
// says.
func (s *Service) Refill(ctx context.Context) error {
	tpls, err := s.tpls.List(ctx)
	if err != nil {
		return fmt.Errorf("vms: listing templates for the pools: %w", err)
	}
	servers, err := s.List(ctx, Filter{Pool: PoolOnly})
	if err != nil {
		return err
	}
	statuses, err := s.poolStatuses(ctx)
	if err != nil {
		return fmt.Errorf("vms: reading the pools' status: %w", err)
	}
	spent, _, _, err := s.poolSpend(ctx)
	if err != nil {
		return err
	}
	byTemplate := map[string][]VM{}
	creating := 0
	for _, v := range servers {
		byTemplate[v.TemplateID] = append(byTemplate[v.TemplateID], v)
		if v.State == StatePending || v.State == StateProvisioning {
			creating++
		}
	}
	known := map[string]bool{}
	now := s.clock.Now().UTC()
	var errs []error
	for _, t := range tpls {
		known[t.ID] = true
		list := byTemplate[t.ID]
		if !poolOn(t) {
			for _, v := range list {
				if v.State != StateTerminating {
					errs = append(errs, s.poolTerminate(ctx, v.ID, ReasonPoolOff))
				}
			}
			continue
		}
		live, errl := s.recycle(ctx, t, list, now)
		errs = append(errs, errl...)
		pool := t.Settings.Pool
		target := pool.Target(now, pool.Location(s.cfg().Server.TimeZone))
		if len(live) > target {
			errs = append(errs, s.shrink(ctx, live, len(live)-target)...)
			continue
		}
		short := target - len(live)
		if short == 0 {
			continue
		}
		if statuses[t.ID].failures >= PoolFailing {
			// A pool that can't fill boots one server at a time.
			if slices.ContainsFunc(live, func(v VM) bool { return !ready(v) }) {
				continue
			}
			short = 1
		}
		noAttach, err := s.cantAttach(ctx, s.st.ReadDB(), t.Settings.Provider)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if s.installProblem(t) != "" || s.provs.Health(t.Settings.Provider) == providers.HealthDegraded || noAttach {
			continue
		}
		if !s.budgetLeft(spent) {
			errs = append(errs, s.auditExhausted(ctx, spent))
			continue
		}
		providerID, err := s.provs.ID(ctx, t.Settings.Provider)
		if err != nil {
			continue
		}
		for range short {
			if creating >= PoolCreatesAtOnce {
				break
			}
			err := s.feed.Tx(ctx, func(tx *sql.Tx, record activity.RecordFunc) error {
				return s.poolCreateTx(ctx, tx, record, t, t.Settings.PoolRegion(), providerID)
			})
			if err != nil {
				errs = append(errs, fmt.Errorf("vms: creating a pool server of %s: %w", t.Name, err))
				break
			}
			creating++
		}
	}
	// A template that is gone keeps no pool.
	for id, list := range byTemplate {
		if known[id] {
			continue
		}
		for _, v := range list {
			if v.State != StateTerminating {
				errs = append(errs, s.poolTerminate(ctx, v.ID, ReasonPoolOff))
			}
		}
	}
	return errors.Join(errs...)
}

// recycle terminates the template's pool servers that a claim would
// never take, and returns the rest that are not terminating.
func (s *Service) recycle(ctx context.Context, t templates.Template, list []VM, now time.Time) ([]VM, []error) {
	var live []VM
	var errs []error
	cache := map[string]bool{}
	region := t.Settings.PoolRegion()
	maxAge := t.Settings.Pool.MaxAge.Std()
	for _, v := range list {
		reason := ""
		switch {
		case v.State == StateTerminating:
			continue
		case v.State == StateFailed || v.State == StateStopping || v.State == StateStopped:
			reason = ReasonPoolFailed
		case v.AgentMissing:
			reason = ReasonPoolAgentMissing
		case v.Region != region:
			reason = ReasonPoolRegion
		case !s.poolCompatible(ctx, cache, t, v.TemplateVersion):
			reason = ReasonPoolVersion
		case now.Sub(v.CreatedAt) >= maxAge:
			reason = ReasonPoolMaxAge
		}
		if reason == "" {
			live = append(live, v)
			continue
		}
		errs = append(errs, s.poolTerminate(ctx, v.ID, reason))
	}
	return live, errs
}

// shrink terminates n of the pool's servers: those still booting first,
// the newest of them first, then the oldest ready ones.
func (s *Service) shrink(ctx context.Context, live []VM, n int) []error {
	order := slices.Clone(live)
	slices.SortStableFunc(order, func(a, b VM) int {
		switch ra, rb := ready(a), ready(b); {
		case ra != rb:
			if ra {
				return 1
			}
			return -1
		case !ra:
			if c := b.CreatedAt.Compare(a.CreatedAt); c != 0 {
				return c
			}
			return cmp.Compare(b.Seq, a.Seq)
		}
		if c := a.CreatedAt.Compare(b.CreatedAt); c != 0 {
			return c
		}
		return cmp.Compare(a.Seq, b.Seq)
	})
	var errs []error
	for _, v := range order[:n] {
		errs = append(errs, s.poolTerminate(ctx, v.ID, ReasonPoolShrink))
	}
	return errs
}

// PoolInfo is a template's pool as admins see it.
type PoolInfo struct {
	TemplateID   string
	TemplateName string
	// Version is the template's current version.
	Version int
	// Mode is off for a template whose pool was turned off while it
	// still has servers.
	Mode     string
	Region   string
	TimeZone string
	// Target is how many servers the pool keeps ready now, and Peak the
	// most it ever keeps.
	Target, Peak int
	MaxAge       time.Duration
	// Ready are the servers ready to be claimed, Booting those on their
	// way, and Oldest when the oldest ready one was made.
	Ready, Booting int
	Oldest         time.Time
	// Failures are how many pool servers failed in a row, with the last
	// one's error; Failing is set from PoolFailing on.
	Failures  int
	LastError string
	FailedAt  time.Time
	Failing   bool
	// Problem is why the pool can't make servers at all, such as a
	// cloud_init template without an https server.public_url, or "".
	Problem string
	// SpendCents is what its unclaimed servers cost this month.
	SpendCents float64
	// Servers are its unclaimed servers that aren't terminated, oldest
	// first.
	Servers []VM
}

// PoolsOverview is every pool and the pool budget.
type PoolsOverview struct {
	Pools []PoolInfo
	// BudgetCents is the budget a month, when HasBudget.
	BudgetCents float64
	HasBudget   bool
	// SpendCents is what unclaimed pool servers cost this month; known
	// when a provider gave an estimate.
	SpendCents float64
	SpendKnown bool
	// Exhausted is set when the budget is spent: pools don't refill.
	Exhausted bool
}

// Pools returns every template's pool that is on or still has servers,
// by template name, with the pool budget.
func (s *Service) Pools(ctx context.Context) (PoolsOverview, error) {
	tpls, err := s.tpls.List(ctx)
	if err != nil {
		return PoolsOverview{}, err
	}
	servers, err := s.List(ctx, Filter{Pool: PoolOnly})
	if err != nil {
		return PoolsOverview{}, err
	}
	statuses, err := s.poolStatuses(ctx)
	if err != nil {
		return PoolsOverview{}, err
	}
	var ov PoolsOverview
	var byTemplate map[string]float64
	if ov.SpendCents, byTemplate, ov.SpendKnown, err = s.poolSpend(ctx); err != nil {
		return PoolsOverview{}, err
	}
	b := s.cfg().Quotas.PoolBudgetCents
	ov.BudgetCents, ov.HasBudget = float64(b), !b.IsUnlimited()
	ov.Exhausted = !s.budgetLeft(ov.SpendCents)
	byID := map[string][]VM{}
	for _, v := range servers {
		byID[v.TemplateID] = append(byID[v.TemplateID], v)
	}
	now := s.clock.Now().UTC()
	tz := s.cfg().Server.TimeZone
	for _, t := range tpls {
		list := byID[t.ID]
		if !poolOn(t) && len(list) == 0 {
			continue
		}
		pool := t.Settings.Pool
		loc := pool.Location(tz)
		p := PoolInfo{TemplateID: t.ID, TemplateName: t.Name, Version: t.Version, Mode: pool.Mode,
			Region: t.Settings.PoolRegion(), TimeZone: loc.String(), MaxAge: pool.MaxAge.Std(), SpendCents: byTemplate[t.ID]}
		if !poolOn(t) {
			p.Mode = "off"
		} else {
			p.Target, p.Peak = pool.Target(now, loc), pool.Peak()
		}
		st := statuses[t.ID]
		p.Failures, p.LastError, p.FailedAt, p.Failing = st.failures, st.lastError, st.failedAt, st.failures >= PoolFailing
		if poolOn(t) {
			p.Problem = s.installProblem(t)
		}
		slices.Reverse(list)
		for _, v := range list {
			switch {
			case v.State == StateTerminating:
			case ready(v):
				p.Ready++
				if p.Oldest.IsZero() || v.CreatedAt.Before(p.Oldest) {
					p.Oldest = v.CreatedAt
				}
			case v.State == StatePending || v.State == StateProvisioning || v.State == StateBootstrapping:
				p.Booting++
			}
		}
		p.Servers = list
		ov.Pools = append(ov.Pools, p)
	}
	slices.SortFunc(ov.Pools, func(a, b PoolInfo) int { return strings.Compare(a.TemplateName, b.TemplateName) })
	return ov, nil
}

// PoolServers returns the unclaimed servers of the template's pool that
// aren't terminated, oldest first, or ErrNotFound when the template
// doesn't exist.
func (s *Service) PoolServers(ctx context.Context, templateID string) ([]VM, error) {
	if _, err := s.tpls.Get(ctx, templateID); err != nil {
		if errors.Is(err, templates.ErrNotFound) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	list, err := s.List(ctx, Filter{Pool: PoolOnly, TemplateID: templateID})
	if err != nil {
		return nil, err
	}
	slices.Reverse(list)
	return list, nil
}

// PoolProblems returns whether the pool budget is spent while a pool is
// on, and the pools that can't fill, for "Needs attention" (§7.5).
func (s *Service) PoolProblems(ctx context.Context) (bool, []PoolInfo, error) {
	ov, err := s.Pools(ctx)
	if err != nil {
		return false, nil, err
	}
	on := false
	var failing []PoolInfo
	for _, p := range ov.Pools {
		on = on || p.Mode != "off"
		if (p.Failing || p.Problem != "") && p.Mode != "off" {
			p.Servers = nil
			failing = append(failing, p)
		}
	}
	return ov.Exhausted && on, failing, nil
}
