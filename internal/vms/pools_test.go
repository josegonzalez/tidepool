package vms_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/providers"
	"github.com/josegonzalez/tidepool/internal/quotas"
	"github.com/josegonzalez/tidepool/internal/templates"
	"github.com/josegonzalez/tidepool/internal/vms"
	"github.com/josegonzalez/tidepool/internal/vms/vmstest"
)

// poolSpec is a template spec on the Fake with regions local and remote
// and the pool given as JSON.
func poolSpec(pool string) string {
	return `{"provider": "fake", "image": "img", "size": "small", "regions": ["local", "remote"], "agent_install": "cloud_init",
		"pool": ` + pool + `}`
}

// warm creates the template warm with the pool.
func (e *env) warm(pool string) templates.Template {
	e.t.Helper()
	return e.template("warm", poolSpec(pool))
}

// publish publishes a new version of the template from the spec.
func (e *env) publish(id, spec string) templates.Template {
	e.t.Helper()
	sp, err := config.ParseTemplateSpec([]byte(spec))
	if err != nil {
		e.t.Fatal(err)
	}
	p, err := e.tpls.Update(e.ctx, vmstest.Ada, id, templates.Change{Spec: &sp})
	if err != nil {
		e.t.Fatal(err)
	}
	return p.Template
}

// refill runs the refill and fails the test on an error.
func (e *env) refill() {
	e.t.Helper()
	if err := e.svc.Refill(e.ctx); err != nil {
		e.t.Fatal(err)
	}
}

// pool returns the template's unclaimed pool servers, oldest first.
func (e *env) pool(id string) []vms.VM {
	e.t.Helper()
	list, err := e.svc.PoolServers(e.ctx, id)
	if err != nil {
		e.t.Fatal(err)
	}
	return list
}

// live returns the pool servers that aren't terminating.
func (e *env) live(id string) []vms.VM {
	e.t.Helper()
	var out []vms.VM
	for _, v := range e.pool(id) {
		if v.State != vms.StateTerminating {
			out = append(out, v)
		}
	}
	return out
}

// bootPool runs every pending job and bootstraps every pool server that
// is bootstrapping, so they are ready.
func (e *env) bootPool(id string) []vms.VM {
	e.t.Helper()
	e.RunAll()
	for _, v := range e.pool(id) {
		if v.State == vms.StateBootstrapping {
			if err := e.Bootstrap(v.ID); err != nil {
				e.t.Fatal(err)
			}
		}
	}
	return e.live(id)
}

// fill refills the pool and readies its servers.
func (e *env) fill(id string) []vms.VM {
	e.t.Helper()
	e.refill()
	return e.bootPool(id)
}

// beatPool has the agent of each of the pool's servers send a heartbeat,
// so a create may claim them.
func (e *env) beatPool(id string) {
	e.t.Helper()
	for _, v := range e.live(id) {
		e.beat(v.ID, vms.Heartbeat{})
	}
}

func states(list []vms.VM) []string {
	var out []string
	for _, v := range list {
		out = append(out, string(v.State))
	}
	return out
}

func TestPoolFillsAndStaysOutOfLists(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	tpl := e.warm(`{"mode": "fixed", "size": 2}`)
	e.refill()
	list := e.pool(tpl.ID)
	if len(list) != 2 || list[0].OwnerID != "" || list[0].Pool != vms.PoolUnclaimed || !strings.HasPrefix(list[0].Name, "pool-") ||
		list[0].Region != "local" {
		t.Fatalf("pool = %+v", list)
	}
	// A second refill while they boot makes no more.
	e.refill()
	if n := len(e.pool(tpl.ID)); n != 2 {
		t.Fatalf("pool after a second refill = %d", n)
	}
	// Their plan runs every step but the account.
	e.RunAll()
	p := e.plan(list[0].ID)
	if slices.Contains(p.Steps, vms.StepAccount) || p.Account.Login != "" || len(p.DirectKeys) != 0 {
		t.Errorf("pool plan = %+v", p)
	}
	ready := e.bootPool(tpl.ID)
	if !slices.Equal(states(ready), []string{"running", "running"}) {
		t.Fatalf("pool states = %v", states(ready))
	}
	// Users' lists and the default list leave them out.
	if all, _ := e.svc.List(e.ctx, vms.Filter{}); len(all) != 0 {
		t.Errorf("default list = %d servers", len(all))
	}
	if mine, _ := e.svc.List(e.ctx, vms.Filter{OwnerID: vmstest.Ada}); len(mine) != 0 {
		t.Errorf("ada's list = %d servers", len(mine))
	}
	if all, _ := e.svc.List(e.ctx, vms.Filter{Pool: vms.PoolInclude}); len(all) != 2 {
		t.Errorf("list with the pool = %d servers", len(all))
	}
	// Their creates are audited and fed as the pool's.
	if d, _ := e.lastAudit(list[0].ID, "vm.create"); d["pool"] != true {
		t.Errorf("audit details = %v", d)
	}
	// No timer runs on them.
	e.clock.Advance(30 * 24 * time.Hour)
	if n := e.check(); n != 0 {
		t.Errorf("timers ran %d actions on pool servers", n)
	}
}

func TestPoolClaim(t *testing.T) {
	t.Parallel()
	e := newEnvKnown(t)
	tpl := e.warm(`{"mode": "fixed", "size": 2}`)
	var refreshed []string
	e.svc.SetRefresh(func(_ context.Context, id string) error { refreshed = append(refreshed, id); return nil })
	ready := e.fill(tpl.ID)
	oldest := ready[0]
	e.clock.Advance(time.Hour)
	e.beatPool(tpl.ID)

	v, job, err := e.svc.Create(e.ctx, e.ada, vms.CreateRequest{Template: "warm", Name: "quick"})
	if err != nil {
		t.Fatal(err)
	}
	if v.ID != oldest.ID || v.Name != "quick" || v.OwnerID != vmstest.Ada || v.Pool != vms.PoolClaimed ||
		v.State != vms.StateBootstrapping || !v.CreatedAt.Equal(e.clock.Now()) || job.Kind != vms.KindClaim {
		t.Fatalf("claimed %+v, job %+v", v, job)
	}
	// The owner's account is made now.
	if p := e.plan(v.ID); !slices.Contains(p.Steps, vms.StepAccount) || p.Account.Login != "ada" {
		t.Errorf("claimed plan = %+v", p)
	}
	if d, _ := e.lastAudit(v.ID, "vm.create"); d["from_pool"] != true {
		t.Errorf("audit details = %v", d)
	}
	if _, summary, _ := e.lastFeed(v.ID); !strings.Contains(summary, "warm pool") {
		t.Errorf("feed = %q", summary)
	}
	if log := e.eventLog(v.ID); !strings.Contains(log, "claimed from the warm pool by ada") {
		t.Errorf("events = %s", log)
	}
	// The claim job refreshes the agent, and a refill is queued.
	e.runOK(job)
	if !slices.Equal(refreshed, []string{v.ID}) {
		t.Errorf("refreshed = %v", refreshed)
	}
	if e.count(`SELECT count(*) FROM jobs WHERE kind = ? AND state = 'pending'`, vms.KindPoolRefill) != 1 {
		t.Error("no refill queued after the claim")
	}
	if err := e.Bootstrap(v.ID); err != nil {
		t.Fatal(err)
	}
	got, _ := e.svc.Get(e.ctx, v.ID)
	if got.State != vms.StateRunning || got.OwnerName != "ada" {
		t.Fatalf("after the claim's bootstrap: %+v", got)
	}
	// Its lifetime counts from the claim.
	if tm := e.timersOf(v.ID); tm.LifetimeAt.IsZero() || !tm.LifetimeAt.Equal(e.clock.Now().Add(e.tpl.Settings.MaxLifetime.Std())) {
		t.Errorf("lifetime = %v", tm.LifetimeAt)
	}
	if mine, _ := e.svc.List(e.ctx, vms.Filter{OwnerID: vmstest.Ada}); len(mine) != 1 {
		t.Errorf("ada's list = %d servers", len(mine))
	}
	// The refill replaces it.
	e.RunAll()
	if live := e.live(tpl.ID); len(live) != 2 {
		t.Errorf("pool after the refill = %v", states(live))
	}
	// Without a refresher the claim job does nothing.
	e.svc.SetRefresh(nil)
	v2, job2, err := e.svc.Create(e.ctx, e.ada, vms.CreateRequest{Template: "warm"})
	if err != nil || v2.Pool != vms.PoolClaimed {
		t.Fatalf("second claim %+v, %v", v2, err)
	}
	e.runOK(job2)
}

func TestPoolMismatchProvisionsFresh(t *testing.T) {
	t.Parallel()
	e := newEnvKnown(t)
	tpl := e.warm(`{"mode": "fixed", "size": 1}`)
	e.fill(tpl.ID)
	// Another region provisions a server of its own.
	v, job, err := e.svc.Create(e.ctx, e.ada, vms.CreateRequest{Template: "warm", Region: "remote"})
	if err != nil {
		t.Fatal(err)
	}
	if v.Pool != "" || v.State != vms.StatePending || job.Kind != vms.KindCreate {
		t.Fatalf("remote create = %+v, job %s", v, job.Kind)
	}
	// A template without a pool provisions as before.
	v, _ = e.create(vms.CreateRequest{Template: "go-dev"})
	if v.Pool != "" {
		t.Fatalf("go-dev create = %+v", v)
	}
	if n := len(e.live(tpl.ID)); n != 1 {
		t.Fatalf("pool = %d", n)
	}
	// A change to the pool alone keeps its servers claimable.
	e.publish(tpl.ID, poolSpec(`{"mode": "fixed", "size": 1, "max_age": "48h"}`))
	e.refill()
	if live := e.live(tpl.ID); len(live) != 1 || live[0].TemplateVersion != 1 {
		t.Fatalf("pool after a pool change = %+v", live)
	}
	v, _, err = e.svc.Create(e.ctx, e.ada, vms.CreateRequest{Template: "warm"})
	if err != nil || v.Pool != vms.PoolClaimed || v.TemplateVersion != 2 {
		t.Fatalf("claim across a pool change = %+v, %v", v, err)
	}
	// Any other change makes the pool's servers stale: creates provision
	// fresh until the refill replaces them.
	e.fill(tpl.ID)
	e.publish(tpl.ID, strings.Replace(poolSpec(`{"mode": "fixed", "size": 1, "max_age": "48h"}`), `"img"`, `"img2"`, 1))
	v, _, err = e.svc.Create(e.ctx, e.ada, vms.CreateRequest{Template: "warm"})
	if err != nil || v.Pool != "" {
		t.Fatalf("create after a version change = %+v, %v", v, err)
	}
	e.refill()
	list := e.pool(tpl.ID)
	var terminating, fresh int
	for _, s := range list {
		switch {
		case s.State == vms.StateTerminating:
			terminating++
		case s.TemplateVersion == 3:
			fresh++
		}
	}
	if terminating != 1 || fresh != 1 {
		t.Fatalf("pool after a version change = %v", states(list))
	}
	if _, reason := e.lastAudit(list[0].ID, "vm.terminate"); reason == "" {
		t.Log("terminate audit has no reason")
	}
}

func TestPoolClaimChecksQuotas(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	tpl := e.warm(`{"mode": "fixed", "size": 1}`)
	e.fill(tpl.ID)
	(*e.cfg).Quotas.ConcurrentVMs.Limit = 0
	_, _, err := e.svc.Create(e.ctx, e.ada, vms.CreateRequest{Template: "warm"})
	var ex *quotas.ExceededError
	if !errors.As(err, &ex) {
		t.Fatalf("create past the quota = %v", err)
	}
	if live := e.live(tpl.ID); len(live) != 1 || live[0].OwnerID != "" {
		t.Fatalf("pool after a refused claim = %+v", live)
	}
	// Pool servers count against no one's quota.
	(*e.cfg).Quotas.ConcurrentVMs.Limit = 1
	if _, _, err := e.svc.Create(e.ctx, e.ada, vms.CreateRequest{Template: "warm"}); err != nil {
		t.Fatalf("create within the quota = %v", err)
	}
}

func TestPoolClaimRace(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	tpl := e.warm(`{"mode": "fixed", "size": 1}`)
	e.fill(tpl.ID)
	bob := vms.Creator{UserID: vmstest.Bob, Username: "bob", Perms: anyTemplate}
	var wg sync.WaitGroup
	got := make([]vms.VM, 2)
	errs := make([]error, 2)
	for i, c := range []vms.Creator{e.ada, bob} {
		wg.Go(func() { got[i], _, errs[i] = e.svc.Create(e.ctx, c, vms.CreateRequest{Template: "warm"}) })
	}
	wg.Wait()
	if errs[0] != nil || errs[1] != nil {
		t.Fatal(errs)
	}
	claimed := 0
	for _, v := range got {
		if v.Pool == vms.PoolClaimed {
			claimed++
		}
	}
	if claimed != 1 || got[0].ID == got[1].ID {
		t.Fatalf("claims = %+v", got)
	}
}

func TestPoolRecycles(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	tpl := e.warm(`{"mode": "fixed", "size": 2, "max_age": "2h"}`)
	first := e.fill(tpl.ID)
	// A server past the max age isn't claimed, and the refill replaces it.
	e.clock.Advance(2 * time.Hour)
	if v, _, err := e.svc.Create(e.ctx, e.ada, vms.CreateRequest{Template: "warm"}); err != nil || v.Pool != "" {
		t.Fatalf("create from an old pool = %+v, %v", v, err)
	}
	e.refill()
	for _, v := range first {
		if s := e.state(v.ID); s != vms.StateTerminating {
			t.Errorf("old pool server %s", s)
		}
	}
	if n := len(e.live(tpl.ID)); n != 2 {
		t.Errorf("replacements = %d", n)
	}
	e.RunAll()

	// A failed or stopped server is replaced.
	live := e.bootPool(tpl.ID)
	e.exec(`UPDATE vms SET state = 'stopped' WHERE id = ?`, live[0].ID)
	e.refill()
	if s := e.state(live[0].ID); s != vms.StateTerminating {
		t.Errorf("stopped pool server %s", s)
	}
	e.bootPool(tpl.ID)

	// A smaller target terminates the excess, booting ones first.
	e.publish(tpl.ID, poolSpec(`{"mode": "fixed", "size": 1, "max_age": "2h"}`))
	e.refill()
	if n := len(e.live(tpl.ID)); n != 1 {
		t.Errorf("pool after shrinking = %d", n)
	}
	// Another region replaces them all.
	e.bootPool(tpl.ID)
	e.publish(tpl.ID, poolSpec(`{"mode": "fixed", "size": 1, "max_age": "2h", "region": "remote"}`))
	e.refill()
	live = e.live(tpl.ID)
	if len(live) != 1 || live[0].Region != "remote" {
		t.Errorf("pool after a region change = %+v", live)
	}
	// Turning the pool off terminates its servers; they still show until
	// they're gone.
	e.RunAll()
	e.publish(tpl.ID, poolSpec(`{"mode": "off"}`))
	e.refill()
	if n := len(e.live(tpl.ID)); n != 0 {
		t.Errorf("pool after turning it off = %d", n)
	}
	ov, err := e.svc.Pools(e.ctx)
	if err != nil || len(ov.Pools) != 1 || ov.Pools[0].Mode != "off" {
		t.Fatalf("pools = %+v, %v", ov, err)
	}
	e.RunAll()
	if ov, _ := e.svc.Pools(e.ctx); len(ov.Pools) != 0 {
		t.Errorf("pools once drained = %+v", ov.Pools)
	}
}

func TestPoolShrinkOrder(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	tpl := e.warm(`{"mode": "fixed", "size": 2}`)
	ready := e.fill(tpl.ID)
	e.clock.Advance(time.Minute)
	e.publish(tpl.ID, poolSpec(`{"mode": "fixed", "size": 4}`))
	e.refill()
	e.RunAll()
	// Two ready, two bootstrapping: a target of one terminates the two
	// booting and the oldest ready one.
	e.publish(tpl.ID, poolSpec(`{"mode": "fixed", "size": 1}`))
	e.refill()
	live := e.live(tpl.ID)
	if len(live) != 1 || live[0].ID != ready[1].ID {
		t.Fatalf("kept %+v, want %s", live, ready[1].ID)
	}
}

func TestPoolScheduleTarget(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	(*e.cfg).Server.TimeZone = "America/New_York"
	// Thursday 2026-12-17 12:00 UTC is 07:00 in New York.
	tpl := e.warm(`{"mode": "schedule", "schedule": ["weekdays 08:00-18:00 2", "daily 06:00-09:00 1"]}`)
	e.refill()
	if n := len(e.live(tpl.ID)); n != 1 {
		t.Fatalf("pool at 07:00 = %d", n)
	}
	e.clock.Advance(time.Hour)
	e.refill()
	if n := len(e.live(tpl.ID)); n != 2 {
		t.Fatalf("pool at 08:00 = %d", n)
	}
	ov, _ := e.svc.Pools(e.ctx)
	if p := ov.Pools[0]; p.Target != 2 || p.Peak != 2 || p.TimeZone != "America/New_York" || p.Booting != 2 {
		t.Errorf("pool info = %+v", p)
	}
	e.clock.Advance(12 * time.Hour)
	e.refill()
	if n := len(e.live(tpl.ID)); n != 0 {
		t.Fatalf("pool at 20:00 = %d", n)
	}
}

func TestPoolBudget(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.fake.SetHourlyCents(100)
	(*e.cfg).Quotas.PoolBudgetCents = 150
	tpl := e.warm(`{"mode": "fixed", "size": 1}`)
	ready := e.fill(tpl.ID)
	e.clock.Advance(2 * time.Hour)
	e.beatPool(tpl.ID)
	ov, err := e.svc.Pools(e.ctx)
	if err != nil || !ov.Exhausted || !ov.HasBudget || !ov.SpendKnown || ov.SpendCents < 150 || ov.Pools[0].SpendCents != ov.SpendCents {
		t.Fatalf("pools = %+v, %v", ov, err)
	}
	exhausted, _, err := e.svc.PoolProblems(e.ctx)
	if err != nil || !exhausted {
		t.Fatalf("problems = %v, %v", exhausted, err)
	}
	// The warm server is still claimed, and the pool doesn't refill.
	v, _, err := e.svc.Create(e.ctx, e.ada, vms.CreateRequest{Template: "warm"})
	if err != nil || v.ID != ready[0].ID {
		t.Fatalf("claim on a spent budget = %+v, %v", v, err)
	}
	e.refill()
	if n := len(e.live(tpl.ID)); n != 0 {
		t.Fatalf("pool refilled past its budget: %d", n)
	}
	// The claimed server's cost is ada's from the claim.
	e.clock.Advance(time.Hour)
	if _, err := e.svc.Get(e.ctx, v.ID); err != nil {
		t.Fatal(err)
	}
	pool := e.cents(`SELECT coalesce(sum(estimate_cents), 0) FROM cost_ledger WHERE billed_to = 'pool'`)
	if pool < 199 || pool > 201 {
		t.Errorf("pool ledger = %v", pool)
	}
	// Raising the budget refills it.
	(*e.cfg).Quotas.PoolBudgetCents = config.Unlimited
	e.refill()
	if n := len(e.live(tpl.ID)); n != 1 {
		t.Fatalf("pool after raising the budget = %d", n)
	}
}

// failCreates fails the create of every pool server that is pending,
// for good.
func (e *env) failCreates(id string) {
	e.t.Helper()
	for _, v := range e.pool(id) {
		if v.State != vms.StatePending {
			continue
		}
		job := e.jobsOf(v.ID, vms.KindCreate)[0]
		e.fake.FailNext(providers.ModeCreate, errors.New("no capacity"))
		job.Attempts = job.MaxAttempts
		if err := e.svc.RunJob(e.ctx, job); err == nil {
			e.t.Fatal("the create succeeded")
		}
		e.exec(`UPDATE jobs SET state = 'failed' WHERE id = ?`, job.ID)
		e.wantState(v.ID, vms.StateFailed)
	}
}

func TestPoolFailing(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	tpl := e.warm(`{"mode": "fixed", "size": 2}`)
	e.refill()
	e.failCreates(tpl.ID)
	// The failed servers are terminated and replaced.
	e.refill()
	ov, _ := e.svc.Pools(e.ctx)
	if p := ov.Pools[0]; p.Failures != 2 || p.Failing || !strings.Contains(p.LastError, "create") || p.FailedAt.IsZero() ||
		p.Booting != 2 {
		t.Fatalf("pool after two failures = %+v", p)
	}
	// From the third failure in a row it boots one at a time. (Failing
	// creates through the Fake again would degrade it.)
	e.exec(`UPDATE vms SET state = 'failed' WHERE pool_state = 'unclaimed' AND state = 'pending'`)
	e.exec(`UPDATE pool_status SET failures = 4`)
	e.refill()
	if n := len(e.live(tpl.ID)); n != 1 {
		t.Fatalf("a failing pool booted %d", n)
	}
	_, failing, _ := e.svc.PoolProblems(e.ctx)
	if len(failing) != 1 || failing[0].TemplateID != tpl.ID || failing[0].Failures != 4 {
		t.Fatalf("failing pools = %+v", failing)
	}
	// It doesn't boot another while one boots.
	e.refill()
	if n := len(e.live(tpl.ID)); n != 1 {
		t.Fatalf("a failing pool booted %d while one boots", n)
	}
	// One that becomes ready ends the failures.
	e.bootPool(tpl.ID)
	ov, _ = e.svc.Pools(e.ctx)
	if p := ov.Pools[0]; p.Failures != 0 || p.Failing {
		t.Fatalf("pool after a success = %+v", p)
	}
}

func TestPoolHoldsForDegradedProviderAndCapsCreates(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	tpl := e.warm(`{"mode": "fixed", "size": 7}`)
	e.refill()
	if n := len(e.live(tpl.ID)); n != vms.PoolCreatesAtOnce {
		t.Fatalf("pool creates at once = %d", n)
	}
	other := e.template("other", strings.Replace(poolSpec(`{"mode": "fixed", "size": 1}`), `"img"`, `"img3"`, 1))
	e.refill()
	if n := len(e.live(other.ID)); n != 0 {
		t.Fatalf("pool past the creates at once = %d", n)
	}
	e.RunAll()
	e.degrade()
	e.refill()
	if n := len(e.live(other.ID)); n != 0 {
		t.Fatalf("pool created on a degraded provider: %d", n)
	}
}

func TestPoolTemplateGone(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	tpl := e.warm(`{"mode": "fixed", "size": 1}`)
	e.fill(tpl.ID)
	e.exec(`UPDATE vms SET template_id = 'gone' WHERE pool_state = 'unclaimed'`)
	e.refill()
	if n := e.count(`SELECT count(*) FROM vms WHERE template_id = 'gone' AND state != 'terminating'`); n != 0 {
		t.Fatalf("pool servers of a gone template = %d", n)
	}
	if _, err := e.svc.PoolServers(e.ctx, "gone"); !errors.Is(err, vms.ErrNotFound) {
		t.Fatalf("pool servers of a gone template = %v", err)
	}
}

func TestRunPoolsEnqueuesRefills(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx, cancel := context.WithCancel(e.ctx)
	done := make(chan struct{})
	go func() { defer close(done); e.svc.RunPools(ctx) }()
	pending := func() int {
		return e.count(`SELECT count(*) FROM jobs WHERE kind = ? AND state = 'pending'`, vms.KindPoolRefill)
	}
	if err := e.clock.BlockUntil(t.Context(), 1); err != nil {
		t.Fatal(err)
	}
	if n := pending(); n != 1 {
		t.Fatalf("refills at start = %d", n)
	}
	e.RunAll()
	e.clock.Advance(vms.PoolInterval)
	if err := e.clock.BlockUntil(t.Context(), 1); err != nil {
		t.Fatal(err)
	}
	if n := pending(); n != 1 {
		t.Fatalf("refills after a minute = %d", n)
	}
	cancel()
	<-done
}
