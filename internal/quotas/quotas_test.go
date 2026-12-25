package quotas_test

import (
	"context"
	"database/sql"
	"errors"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/quotas"
	"github.com/josegonzalez/tidepool/internal/vms"
	"github.com/josegonzalez/tidepool/internal/vms/vmstest"
)

// env is a vmstest.Env whose quotas are the defaults (vmstest makes
// concurrent servers unlimited), with helpers.
type env struct {
	*vmstest.Env
	t *testing.T
}

func newEnv(t *testing.T) *env {
	t.Helper()
	e := &env{Env: vmstest.New(t, nil), t: t}
	e.Config.Quotas.ConcurrentVMs.Limit = 3
	return e
}

func (e *env) check(err error) {
	e.t.Helper()
	if err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) exec(q string, args ...any) {
	e.t.Helper()
	_, err := e.Store.DB().Exec(q, args...)
	e.check(err)
}

// creator is bob, a developer who may use any template.
func (e *env) creator(id, name string) vms.Creator {
	c := vms.Creator{UserID: id, Username: name}
	c.Perms.Templates = []string{"*"}
	return c
}

// create creates a server for bob, returning it with its job.
func (e *env) create(name string) (vms.VM, error) {
	v, job, err := e.Service.Create(e.Ctx, e.creator(vmstest.Bob, "bob"), vms.CreateRequest{Name: name})
	if err == nil {
		e.RunOK(job)
	}
	return v, err
}

// running creates a running server for bob.
func (e *env) running(name string) vms.VM {
	e.t.Helper()
	v, err := e.create(name)
	e.check(err)
	e.check(e.Bootstrap(v.ID))
	return v
}

// stop stops the server and runs its job.
func (e *env) stop(id string) {
	e.t.Helper()
	_, job, err := e.Service.Stop(e.Ctx, id)
	e.check(err)
	e.RunOK(job)
}

func (e *env) count(q string, args ...any) int {
	e.t.Helper()
	var n int
	e.check(e.Store.DB().QueryRow(q, args...).Scan(&n))
	return n
}

func (e *env) group(id, name string, members ...string) {
	e.t.Helper()
	e.exec(`INSERT INTO groups (id, name, created_at) VALUES (?, ?, ?)`, id, name, vmstest.Start)
	for _, m := range members {
		e.exec(`INSERT INTO group_members (group_id, user_id, source, added_at) VALUES (?, ?, 'local', ?)`, id, m, vmstest.Start)
	}
}

func (e *env) set(kind, id string, n quotas.Name, limit, action string) {
	e.t.Helper()
	_, err := e.Quotas.Set(e.Ctx, kind, id, n, limit, action)
	e.check(err)
}

func (e *env) effective(user string) map[quotas.Name]quotas.Quota {
	e.t.Helper()
	list, err := e.Quotas.Effective(context.Background(), e.Store.ReadDB(), user)
	e.check(err)
	out := map[quotas.Name]quotas.Quota{}
	for _, q := range list {
		out[q.Name] = q
	}
	return out
}

func (e *env) usage(user string) quotas.Usage {
	e.t.Helper()
	u, err := e.Quotas.Usage(context.Background(), e.Store.ReadDB(), user, "")
	e.check(err)
	return u
}

func near(a, b float64) bool { return math.Abs(a-b) < 1e-6 }

func TestEffectiveDefaultsGroupsAndUser(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	eff := e.effective(vmstest.Bob)
	if q := eff[quotas.ConcurrentVMs]; q.Limit != 3 || q.Action != quotas.ActionBlock || q.Source != quotas.SourceDefault {
		t.Errorf("default concurrent servers = %+v", q)
	}
	if q := eff[quotas.Storage]; q.LimitText() != "500G" {
		t.Errorf("default storage = %q", q.LimitText())
	}
	if !eff[quotas.VMHours].IsUnlimited() || eff[quotas.VMHours].LimitText() != "unlimited" {
		t.Errorf("default server hours = %+v", eff[quotas.VMHours])
	}

	// Between groups the most generous wins: unlimited over a limit, a
	// larger limit over a smaller, and the milder action between equals.
	e.group("g1", "small", vmstest.Bob)
	e.group("g2", "large", vmstest.Bob)
	e.group("g3", "other")
	e.set(quotas.SubjectGroup, "g1", quotas.ConcurrentVMs, "4", quotas.ActionStop)
	e.set(quotas.SubjectGroup, "g2", quotas.ConcurrentVMs, "6", quotas.ActionStop)
	e.set(quotas.SubjectGroup, "g3", quotas.ConcurrentVMs, "unlimited", "")
	e.set(quotas.SubjectGroup, "g1", quotas.VMHours, "100", quotas.ActionStop)
	e.set(quotas.SubjectGroup, "g2", quotas.VMHours, "100", quotas.ActionWarn)
	e.set(quotas.SubjectGroup, "g1", quotas.Cost, "50", quotas.ActionBlock)
	e.set(quotas.SubjectGroup, "g2", quotas.Cost, "unlimited", "")
	eff = e.effective(vmstest.Bob)
	if q := eff[quotas.ConcurrentVMs]; q.Limit != 6 || q.Source != quotas.SourceGroup || q.Group != "large" {
		t.Errorf("group concurrent servers = %+v", q)
	}
	if q := eff[quotas.VMHours]; q.Action != quotas.ActionWarn {
		t.Errorf("between equal limits the milder action should win: %+v", q)
	}
	if q := eff[quotas.Cost]; !q.IsUnlimited() {
		t.Errorf("an unlimited group cost should win: %+v", q)
	}
	// The user's own setting wins over their groups'.
	e.set(quotas.SubjectUser, vmstest.Bob, quotas.ConcurrentVMs, "1", quotas.ActionWarn)
	if q := e.effective(vmstest.Bob)[quotas.ConcurrentVMs]; q.Limit != 1 || q.Source != quotas.SourceUser {
		t.Errorf("user concurrent servers = %+v", q)
	}
	// Ada is in no group.
	if q := e.effective(vmstest.Ada)[quotas.ConcurrentVMs]; q.Source != quotas.SourceDefault {
		t.Errorf("ada's concurrent servers = %+v", q)
	}
}

func TestEffectiveProxyMembersOnlyWithTheHeader(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.group("g1", "proxied")
	e.exec(`INSERT INTO group_members (group_id, user_id, source, added_at) VALUES ('g1', ?, 'proxy', ?)`, vmstest.Bob, vmstest.Start)
	e.set(quotas.SubjectGroup, "g1", quotas.ConcurrentVMs, "9", quotas.ActionBlock)
	if q := e.effective(vmstest.Bob)[quotas.ConcurrentVMs]; q.Limit != 3 {
		t.Errorf("a proxy membership counted without the groups header: %+v", q)
	}
	e.Config.Auth.Proxy.GroupsHeader = "X-Groups"
	if q := e.effective(vmstest.Bob)[quotas.ConcurrentVMs]; q.Limit != 9 {
		t.Errorf("a proxy membership didn't count with the groups header: %+v", q)
	}
}

func TestEffectiveSkipsBrokenRows(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.exec(`INSERT INTO quotas (subject_kind, subject_id, quota, limit_value, action, updated_at) VALUES
		('user', ?, 'nonsense', '1', 'block', ?), ('user', ?, 'concurrent_vms', 'lots', 'block', ?)`,
		vmstest.Bob, vmstest.Start, vmstest.Bob, vmstest.Start)
	if q := e.effective(vmstest.Bob)[quotas.ConcurrentVMs]; q.Source != quotas.SourceDefault {
		t.Errorf("a broken row applied: %+v", q)
	}
	list, err := e.Quotas.Overrides(context.Background())
	e.check(err)
	if len(list) != 0 {
		t.Errorf("Overrides() = %+v, want the broken rows left out", list)
	}
}

func TestConcurrentServersBlockCreateAndStart(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.set(quotas.SubjectUser, vmstest.Bob, quotas.ConcurrentVMs, "2", quotas.ActionBlock)
	a := e.running("a")
	e.running("b")
	_, err := e.create("c")
	qe, ok := errors.AsType[*quotas.ExceededError](err)
	if !ok || qe.Quota.Name != quotas.ConcurrentVMs || qe.Used != 2 {
		t.Fatalf("a third create: %v", err)
	}
	if want := "you have 2 of your 2 concurrent servers running or starting"; !strings.Contains(qe.Message(), want) {
		t.Errorf("Message() = %q, want it to hold %q", qe.Message(), want)
	}
	if n := e.count(`SELECT count(*) FROM vms WHERE name = 'c'`); n != 0 {
		t.Errorf("the refused create left %d rows", n)
	}
	// A stopped server doesn't count, but starting it again does.
	e.stop(a.ID)
	c, err := e.create("c")
	e.check(err)
	if _, _, err := e.Service.Start(e.Ctx, a.ID); !errors.As(err, &qe) {
		t.Fatalf("a start past the quota: %v", err)
	}
	if v, _ := e.Service.Get(e.Ctx, a.ID); v.State != vms.StateStopped {
		t.Errorf("a refused start left the server %s", v.State)
	}
	_, _, err = e.Service.Terminate(e.Ctx, c.ID)
	e.check(err)
	e.check(e.Drain())
	if _, _, err := e.Service.Start(e.Ctx, a.ID); err != nil {
		t.Errorf("a start within the quota: %v", err)
	}
}

func TestStopActionBlocksLikeBlock(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.set(quotas.SubjectUser, vmstest.Bob, quotas.ConcurrentVMs, "0", quotas.ActionStop)
	if _, err := e.create(""); !errors.As(err, new(*quotas.ExceededError)) {
		t.Fatalf("a create past a stop quota: %v", err)
	}
}

func TestWarnActionWarnsOncePerMonth(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.set(quotas.SubjectUser, vmstest.Bob, quotas.ConcurrentVMs, "1", quotas.ActionWarn)
	first, err := e.create("a")
	e.check(err)
	if len(first.Warnings) != 0 {
		t.Errorf("the first create warned: %q", first.Warnings)
	}
	second, err := e.create("b")
	e.check(err)
	if len(second.Warnings) != 1 || !strings.Contains(second.Warnings[0], "past your quota of 1 concurrent servers") {
		t.Fatalf("the second create's warnings = %q", second.Warnings)
	}
	third, err := e.create("c")
	e.check(err)
	if len(third.Warnings) != 1 {
		t.Errorf("the third create's warnings = %q", third.Warnings)
	}
	// The audit log and the activity feed hear of it once a month.
	if n := e.count(`SELECT count(*) FROM audit_events WHERE action = 'quota.warn' AND target_id = ?`, vmstest.Bob); n != 1 {
		t.Errorf("%d quota.warn entries, want 1", n)
	}
	if n := e.count(`SELECT count(*) FROM activity_events WHERE action = 'quota.warn' AND owner_id = ?`, vmstest.Bob); n != 1 {
		t.Errorf("%d quota.warn activity entries, want 1", n)
	}
	e.Clock.Set(time.Date(2027, 1, 1, 0, 0, 1, 0, time.UTC))
	if _, err := e.create("d"); err != nil {
		t.Fatal(err)
	}
	if n := e.count(`SELECT count(*) FROM audit_events WHERE action = 'quota.warn'`); n != 2 {
		t.Errorf("%d quota.warn entries after the month turned, want 2", n)
	}
}

func TestLedgerAccruesLiveTime(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.Fake.SetHourlyCents(12)
	v := e.running("a")
	got, _ := e.Service.Get(e.Ctx, v.ID)
	if !got.Cost.Known || got.Cost.HourlyCents != 12 || got.Cost.MonthlyCents() != 12*vms.HoursPerMonth {
		t.Errorf("the server's cost = %+v", got.Cost)
	}
	e.Clock.Advance(3 * time.Hour)
	u := e.usage(vmstest.Bob)
	if !near(u.VMHours, 3) || !near(u.CostCents, 36) || !u.CostKnown {
		t.Errorf("open period usage = %+v", u)
	}
	e.stop(v.ID)
	// Stopped time doesn't accrue.
	e.Clock.Advance(5 * time.Hour)
	u = e.usage(vmstest.Bob)
	if !near(u.VMHours, 3) || !near(u.CostCents, 36) {
		t.Errorf("usage after the stop = %+v", u)
	}
	if n := e.count(`SELECT count(*) FROM cost_ledger WHERE vm_id = ? AND billed_to = ?`, v.ID, vmstest.Bob); n != 1 {
		t.Errorf("%d ledger rows, want 1", n)
	}
	if n := e.count(`SELECT count(*) FROM vms WHERE id = ? AND accrued_at IS NULL`, v.ID); n != 1 {
		t.Error("a stopped server still has an open period")
	}
}

func TestLedgerSplitsAtMonthsAndRateChanges(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.Clock.Set(time.Date(2026, 12, 31, 22, 0, 0, 0, time.UTC))
	e.Fake.SetHourlyCents(10)
	v := e.running("a")
	e.Clock.Advance(3 * time.Hour) // 01:00 on January 1
	// In January, December's two hours no longer count.
	u := e.usage(vmstest.Bob)
	if !near(u.VMHours, 1) || !near(u.CostCents, 10) {
		t.Errorf("January's usage = %+v", u)
	}
	e.stop(v.ID)
	if n := e.count(`SELECT count(*) FROM cost_ledger WHERE vm_id = ?`, v.ID); n != 2 {
		t.Errorf("%d ledger rows across the month, want 2", n)
	}
	// A start with a new rate charges the time after it at that rate.
	e.Fake.SetHourlyCents(20)
	_, job, err := e.Service.Start(e.Ctx, v.ID)
	e.check(err)
	e.Clock.Advance(time.Hour) // bootstrapping at the old rate
	e.RunOK(job)
	e.Clock.Advance(time.Hour) // at the new rate
	u = e.usage(vmstest.Bob)
	if !near(u.VMHours, 3) || !near(u.CostCents, 10+10+20) {
		t.Errorf("usage after the rate changed = %+v", u)
	}
	costs, err := e.Quotas.TemplateCosts(context.Background())
	e.check(err)
	if len(costs) != 1 || costs[0].TemplateName != "go-dev" || !near(costs[0].Hours, 3) || !near(costs[0].CostCents, 40) {
		t.Errorf("TemplateCosts() = %+v", costs)
	}
}

func TestUnknownCostDoesNotCount(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.set(quotas.SubjectUser, vmstest.Bob, quotas.Cost, "0", quotas.ActionBlock)
	e.running("a")
	e.Clock.Advance(time.Hour)
	u := e.usage(vmstest.Bob)
	if u.CostKnown || u.CostCents != 0 || !near(u.VMHours, 1) {
		t.Errorf("usage without an estimate = %+v", u)
	}
	if _, err := e.create("b"); err != nil {
		t.Errorf("an unknown cost refused a create: %v", err)
	}
}

func TestHoursCapWarnsThenBlocks(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.set(quotas.SubjectUser, vmstest.Bob, quotas.VMHours, "10", quotas.ActionBlock)
	e.running("a")
	e.Clock.Advance(8*time.Hour + 30*time.Minute)
	v, err := e.create("b")
	e.check(err)
	if len(v.Warnings) != 1 || !strings.Contains(v.Warnings[0], "8.5 of your 10 server hours this month (past 80%)") {
		t.Errorf("warnings past warn_at = %q", v.Warnings)
	}
	e.Clock.Advance(time.Hour)
	_, err = e.create("c")
	qe, ok := errors.AsType[*quotas.ExceededError](err)
	if !ok || qe.Quota.Name != quotas.VMHours {
		t.Fatalf("a create past the hours cap: %v", err)
	}
	if !strings.Contains(qe.Message(), "server hours this month") {
		t.Errorf("Message() = %q", qe.Message())
	}
}

func TestCostCapMessages(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.Fake.SetHourlyCents(100)
	e.set(quotas.SubjectUser, vmstest.Bob, quotas.Cost, "5", quotas.ActionWarn)
	e.running("a")
	e.Clock.Advance(4*time.Hour + 30*time.Minute)
	v, err := e.create("b")
	e.check(err)
	if len(v.Warnings) != 1 || !strings.Contains(v.Warnings[0], "$4.50 of your $5.00 cap") {
		t.Errorf("cost warning = %q", v.Warnings)
	}
	e.set(quotas.SubjectUser, vmstest.Bob, quotas.Cost, "4", quotas.ActionBlock)
	_, err = e.create("c")
	qe, ok := errors.AsType[*quotas.ExceededError](err)
	if !ok || !strings.Contains(qe.Message(), "estimated cost this month is $4.") {
		t.Fatalf("a create past the cost cap: %v", err)
	}
}

func TestStorageQuotaCountsVolumes(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.KnownWithoutVolumes()
	e.set(quotas.SubjectUser, vmstest.Bob, quotas.Storage, "0", quotas.ActionBlock)
	if _, err := e.create("a"); err != nil {
		t.Errorf("a storage quota of 0 refused a create without volumes: %v", err)
	}
	// Bob's home volume and a detached data volume count, at their
	// provisioned sizes; ada's doesn't.
	for _, v := range []struct {
		id, kind, owner, name string
		size                  int64
	}{{"h1", "home", vmstest.Bob, "", 20 << 30}, {"d1", "data", vmstest.Bob, "old", 50 << 30}, {"d2", "data", vmstest.Ada, "x", 1 << 40}} {
		e.exec(`INSERT INTO volumes (id, kind, owner_id, vm_name, provider_id, region, provider_volume_id, size_bytes, state,
			created_at, updated_at) VALUES (?, ?, ?, nullif(?, ''), 'config:fake', 'local', ?, ?, 'available', ?, ?)`,
			v.id, v.kind, v.owner, v.name, "p-"+v.id, v.size, vmstest.Start, vmstest.Start)
	}
	st, err := e.Quotas.Status(e.Ctx, vmstest.Bob)
	e.check(err)
	if st.Usage.StorageBytes != 70<<30 {
		t.Errorf("storage = %d", st.Usage.StorageBytes)
	}
	e.set(quotas.SubjectUser, vmstest.Bob, quotas.Storage, "100G", quotas.ActionBlock)
	err = e.Store.Tx(e.Ctx, func(tx *sql.Tx) error { return e.Quotas.CheckStorageTx(e.Ctx, tx, vmstest.Bob, 30<<30) })
	if err != nil {
		t.Errorf("growing to the limit = %v", err)
	}
	err = e.Store.Tx(e.Ctx, func(tx *sql.Tx) error { return e.Quotas.CheckStorageTx(e.Ctx, tx, vmstest.Bob, 31<<30) })
	var qe *quotas.ExceededError
	if !errors.As(err, &qe) || qe.Used != 70<<30 {
		t.Errorf("growing past the limit = %v", err)
	}
	// A warn quota doesn't refuse.
	e.set(quotas.SubjectUser, vmstest.Bob, quotas.Storage, "1G", quotas.ActionWarn)
	err = e.Store.Tx(e.Ctx, func(tx *sql.Tx) error { return e.Quotas.CheckStorageTx(e.Ctx, tx, vmstest.Bob, 1<<30) })
	if err != nil {
		t.Errorf("a warn quota refused = %v", err)
	}
	msg := (&quotas.ExceededError{Quota: quotas.Quota{Name: quotas.Storage, Limit: 1 << 30}, Used: 2 << 30}).Message()
	if !strings.Contains(msg, "2G of your 1G storage quota") {
		t.Errorf("storage Message() = %q", msg)
	}
}

func TestSweepStopsServersPastAStopCap(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.Quotas.OnStop(func(ctx context.Context, id string) error {
		_, _, err := e.Service.StopFor(ctx, id, "quota")
		return err
	})
	e.set(quotas.SubjectUser, vmstest.Bob, quotas.VMHours, "2", quotas.ActionStop)
	a := e.running("a")
	b := e.running("b")
	e.Clock.Advance(45 * time.Minute)
	n, err := e.Quotas.Sweep(context.Background())
	e.check(err)
	if n != 0 {
		t.Fatalf("Sweep() stopped %d below the cap", n)
	}
	if n := e.count(`SELECT count(*) FROM audit_events WHERE action = 'quota.warn'`); n != 0 {
		t.Errorf("%d warnings below warn_at", n)
	}
	e.Clock.Advance(15 * time.Minute) // 2 servers x 1h = 2h, the cap
	n, err = e.Quotas.Sweep(context.Background())
	e.check(err)
	if n != 2 {
		t.Fatalf("Sweep() stopped %d, want 2", n)
	}
	for _, id := range []string{a.ID, b.ID} {
		if v, _ := e.Service.Get(e.Ctx, id); v.State != vms.StateStopping {
			t.Errorf("server %s is %s", id, v.State)
		}
	}
	if n := e.count(`SELECT count(*) FROM audit_events WHERE action = 'vm.stop' AND actor_kind = 'system'
		AND details LIKE '%"reason":"quota"%'`); n != 2 {
		t.Errorf("%d vm.stop entries with reason quota, want 2", n)
	}
	if n := e.count(`SELECT count(*) FROM audit_events WHERE action = 'quota.warn' AND details LIKE '%"level":"limit"%'`); n != 1 {
		t.Errorf("%d limit warnings, want 1", n)
	}
	// A stopping server isn't stopped again.
	if n, err := e.Quotas.Sweep(context.Background()); err != nil || n != 0 {
		t.Errorf("a second Sweep() = %d, %v", n, err)
	}
}

func TestSweepWithoutAStopperOnlyWarns(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.set(quotas.SubjectUser, vmstest.Bob, quotas.VMHours, "1", quotas.ActionStop)
	e.running("a")
	e.Clock.Advance(50 * time.Minute)
	if n, err := e.Quotas.Sweep(context.Background()); err != nil || n != 0 {
		t.Fatalf("Sweep() = %d, %v", n, err)
	}
	if n := e.count(`SELECT count(*) FROM audit_events WHERE action = 'quota.warn' AND details LIKE '%"level":"warn_at"%'`); n != 1 {
		t.Errorf("%d warn_at warnings, want 1", n)
	}
	e.Clock.Advance(20 * time.Minute)
	if n, err := e.Quotas.Sweep(context.Background()); err != nil || n != 0 {
		t.Fatalf("Sweep() past the cap without a stopper = %d, %v", n, err)
	}
}

func TestSweepCarriesOnPastAFailedStop(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.Quotas.OnStop(func(context.Context, string) error { return errors.New("no") })
	e.running("a")
	e.set(quotas.SubjectUser, vmstest.Bob, quotas.VMHours, "0", quotas.ActionStop)
	if n, err := e.Quotas.Sweep(context.Background()); err != nil || n != 0 {
		t.Errorf("Sweep() = %d, %v", n, err)
	}
}

func TestRunSweepsOnTheClock(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	stopped := make(chan string, 4)
	e.Quotas.OnStop(func(ctx context.Context, id string) error {
		_, _, err := e.Service.StopFor(ctx, id, "quota")
		stopped <- id
		return err
	})
	v := e.running("a")
	e.set(quotas.SubjectUser, vmstest.Bob, quotas.VMHours, "0", quotas.ActionStop)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { e.Quotas.Run(ctx); close(done) }()
	e.check(e.Clock.BlockUntil(t.Context(), 1))
	e.Clock.Advance(quotas.SweepInterval)
	select {
	case id := <-stopped:
		if id != v.ID {
			t.Errorf("stopped %s, want %s", id, v.ID)
		}
	case <-t.Context().Done():
		t.Fatal("the sweep didn't run")
	}
	cancel()
	<-done
}

func TestSetAndClear(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.group("g1", "platform")
	for _, c := range []struct {
		n             quotas.Name
		limit, action string
		field         string
	}{
		{"nope", "1", "block", "quota"},
		{quotas.ConcurrentVMs, "1.5", "block", "limit"},
		{quotas.Storage, "lots", "block", "limit"},
		{quotas.VMHours, "-1", "block", "limit"},
		{quotas.Cost, "10", "", "action"},
		{quotas.Cost, "10", "explode", "action"},
	} {
		_, err := e.Quotas.Set(e.Ctx, quotas.SubjectUser, vmstest.Bob, c.n, c.limit, c.action)
		ie, ok := errors.AsType[*quotas.InvalidError](err)
		if !ok || ie.Field != c.field {
			t.Errorf("Set(%s, %q, %q) = %v, want a %s problem", c.n, c.limit, c.action, err, c.field)
		} else if ie.Error() == "" {
			t.Error("an empty InvalidError")
		}
	}
	if _, err := e.Quotas.Set(e.Ctx, "team", "x", quotas.Cost, "1", "warn"); !errors.As(err, new(*quotas.InvalidError)) {
		t.Errorf("a bad subject kind: %v", err)
	}
	if _, err := e.Quotas.Set(e.Ctx, quotas.SubjectUser, "nobody", quotas.Cost, "1", "warn"); !errors.Is(err, quotas.ErrNotFound) {
		t.Errorf("a missing user: %v", err)
	}
	o, err := e.Quotas.Set(e.Ctx, quotas.SubjectGroup, "g1", quotas.Storage, "1T", quotas.ActionWarn)
	e.check(err)
	if o.SubjectName != "platform" || quotas.FormatLimit(o.Quota, o.Limit) != "1T" {
		t.Errorf("Set() = %+v", o)
	}
	e.set(quotas.SubjectGroup, "g1", quotas.Storage, "2T", quotas.ActionBlock)
	e.set(quotas.SubjectUser, vmstest.Bob, quotas.Cost, "25.5", quotas.ActionWarn)
	e.set(quotas.SubjectUser, vmstest.Bob, quotas.ConcurrentVMs, "unlimited", "")
	list, err := e.Quotas.Overrides(context.Background())
	e.check(err)
	if len(list) != 3 || list[0].SubjectName != "bob" || list[0].Quota != quotas.ConcurrentVMs || list[1].Quota != quotas.Cost ||
		list[2].SubjectKind != quotas.SubjectGroup || quotas.FormatLimit(list[2].Quota, list[2].Limit) != "2T" {
		t.Errorf("Overrides() = %+v", list)
	}
	if n := e.count(`SELECT count(*) FROM audit_events WHERE action = 'quota.set'`); n != 4 {
		t.Errorf("%d quota.set entries, want 4", n)
	}
	e.check(e.Quotas.Unset(e.Ctx, quotas.SubjectUser, vmstest.Bob, quotas.Cost))
	if err := e.Quotas.Unset(e.Ctx, quotas.SubjectUser, vmstest.Bob, quotas.Cost); !errors.Is(err, quotas.ErrNotFound) {
		t.Errorf("clearing twice: %v", err)
	}
	if err := e.Quotas.Unset(e.Ctx, quotas.SubjectUser, vmstest.Bob, "nope"); !errors.As(err, new(*quotas.InvalidError)) {
		t.Errorf("clearing a bad quota: %v", err)
	}
	if err := e.Quotas.Unset(e.Ctx, quotas.SubjectGroup, "nope", quotas.Cost); !errors.Is(err, quotas.ErrNotFound) {
		t.Errorf("clearing for a missing group: %v", err)
	}
	if n := e.count(`SELECT count(*) FROM audit_events WHERE action = 'quota.unset'`); n != 1 {
		t.Errorf("%d quota.unset entries, want 1", n)
	}
}

func TestResolveSubject(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.group("g1", "Platform")
	for _, c := range []struct{ kind, ref, id, name string }{
		{quotas.SubjectUser, vmstest.Bob, vmstest.Bob, "bob"},
		{quotas.SubjectUser, "BOB", vmstest.Bob, "bob"},
		{quotas.SubjectGroup, "g1", "g1", "Platform"},
		{quotas.SubjectGroup, "platform", "g1", "Platform"},
	} {
		id, name, err := e.Quotas.ResolveSubject(context.Background(), c.kind, c.ref)
		if err != nil || id != c.id || name != c.name {
			t.Errorf("ResolveSubject(%s, %s) = %s, %s, %v", c.kind, c.ref, id, name, err)
		}
	}
	if _, _, err := e.Quotas.ResolveSubject(context.Background(), quotas.SubjectGroup, "none"); !errors.Is(err, quotas.ErrNotFound) {
		t.Errorf("a missing group: %v", err)
	}
	if _, _, err := e.Quotas.ResolveSubject(context.Background(), "team", "x"); err == nil {
		t.Error("a bad kind resolved")
	}
}

func TestStatusAndOverview(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.Fake.SetHourlyCents(50)
	e.running("a")
	e.Clock.Advance(2 * time.Hour)
	st, err := e.Quotas.Status(context.Background(), vmstest.Bob)
	e.check(err)
	if st.Username != "bob" || st.Period != "2026-12" || st.WarnAt != 80 || st.Usage.ConcurrentVMs != 1 ||
		!near(st.Usage.Of(quotas.Cost), 1) || len(st.Quotas) != len(quotas.All) {
		t.Errorf("Status() = %+v", st)
	}
	if q := st.Quota(quotas.JobHours); q.Name != quotas.JobHours || !q.Name.Enforced() || quotas.Name("nope").Enforced() {
		t.Errorf("job hours = %+v", q)
	}
	if q := (quotas.Status{}).Quota(quotas.Cost); !q.IsUnlimited() {
		t.Errorf("a missing quota = %+v", q)
	}
	if _, err := e.Quotas.Status(context.Background(), "nobody"); !errors.Is(err, quotas.ErrNotFound) {
		t.Errorf("Status() of nobody: %v", err)
	}
	ov, err := e.Quotas.Overview(context.Background())
	e.check(err)
	if len(ov.Defaults) != len(quotas.All) || len(ov.Users) != 2 || ov.Users[0].Username != "ada" || len(ov.Templates) != 1 {
		t.Errorf("Overview() = %+v", ov)
	}
}

func TestExplain(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.set(quotas.SubjectUser, vmstest.Bob, quotas.ConcurrentVMs, "1", quotas.ActionWarn)
	v := e.running("a")
	warns, err := e.Quotas.Explain(context.Background(), vmstest.Bob, "")
	if err != nil || len(warns) != 1 {
		t.Errorf("Explain() = %q, %v", warns, err)
	}
	if warns, err := e.Quotas.Explain(context.Background(), vmstest.Bob, v.ID); err != nil || len(warns) != 0 {
		t.Errorf("Explain() leaving the server out = %q, %v", warns, err)
	}
	e.set(quotas.SubjectUser, vmstest.Bob, quotas.ConcurrentVMs, "1", quotas.ActionBlock)
	if _, err := e.Quotas.Explain(context.Background(), vmstest.Bob, ""); !errors.As(err, new(*quotas.ExceededError)) {
		t.Errorf("Explain() past a block quota: %v", err)
	}
	// Nothing was recorded.
	if n := e.count(`SELECT count(*) FROM quota_warnings`); n != 0 {
		t.Errorf("Explain recorded %d warnings", n)
	}
}

func TestLimitsAndLabels(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		n    quotas.Name
		text string
		want float64
	}{
		{quotas.ConcurrentVMs, "3", 3}, {quotas.ConcurrentJobs, "unlimited", quotas.Unlimited},
		{quotas.Storage, "200G", 200 << 30}, {quotas.VMHours, "12.5", 12.5}, {quotas.JobHours, "0", 0},
	} {
		got, err := quotas.ParseLimit(c.n, c.text)
		if err != nil || got != c.want {
			t.Errorf("ParseLimit(%s, %q) = %v, %v", c.n, c.text, got, err)
		}
		if back := quotas.FormatLimit(c.n, got); back != c.text {
			t.Errorf("FormatLimit(%s, %v) = %q, want %q", c.n, got, back, c.text)
		}
	}
	labels := map[string]bool{}
	for _, n := range quotas.All {
		if !n.Valid() || n.Label() == "" || labels[n.Label()] {
			t.Errorf("%s: label %q", n, n.Label())
		}
		labels[n.Label()] = true
	}
	if quotas.Name("x").Valid() {
		t.Error("x is valid")
	}
	if got := quotas.Dollars(1234.4); got != "$12.34" {
		t.Errorf("Dollars() = %q", got)
	}
	if got := quotas.MonthStart(time.Date(2026, 12, 19, 5, 0, 0, 0, time.FixedZone("x", -8*3600))); !got.Equal(time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)) {
		t.Errorf("MonthStart() = %v", got)
	}
	err := &quotas.ExceededError{Quota: quotas.Quota{Name: quotas.ConcurrentVMs, Limit: 1}, Used: 1}
	if !strings.HasPrefix(err.Error(), "quotas: ") {
		t.Errorf("Error() = %q", err.Error())
	}
}
