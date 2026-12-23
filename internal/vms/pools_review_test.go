package vms_test

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/vms"
	"github.com/josegonzalez/tidepool/internal/vms/vmstest"
)

func TestPoolSkipsServersWithoutAnAgent(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	tpl := e.warm(`{"mode": "fixed", "size": 2}`)
	ready := e.fill(tpl.ID)
	// The oldest server's agent is missing: the next one is claimed.
	e.exec(`UPDATE vms SET agent_missing_at = ? WHERE id = ?`, e.clock.Now(), ready[0].ID)
	v, _, err := e.svc.Create(e.ctx, e.ada, vms.CreateRequest{Template: "warm"})
	if err != nil || v.ID != ready[1].ID {
		t.Fatalf("claimed %+v, %v; want %s", v, err, ready[1].ID)
	}
	// The refill replaces the one without an agent.
	e.refill()
	if s := e.state(ready[0].ID); s != vms.StateTerminating {
		t.Fatalf("pool server without an agent %s", s)
	}
	if d, _ := e.lastAudit(ready[0].ID, "vm.terminate"); d["reason"] != vms.ReasonPoolAgentMissing {
		t.Errorf("terminate audit = %v", d)
	}
	// An agent not seen lately isn't claimed either.
	live := e.bootPool(tpl.ID)
	e.clock.Advance(2 * time.Minute)
	if v, _, err := e.svc.Create(e.ctx, e.ada, vms.CreateRequest{Template: "warm"}); err != nil || v.Pool != "" {
		t.Fatalf("create with stale agents = %+v, %v", v, err)
	}
	e.beat(live[0].ID, vms.Heartbeat{})
	if v, _, err := e.svc.Create(e.ctx, e.ada, vms.CreateRequest{Template: "warm"}); err != nil || v.ID != live[0].ID {
		t.Fatalf("create after a heartbeat = %+v, %v", v, err)
	}
}

func TestPoolClaimCooldown(t *testing.T) {
	t.Parallel()
	e := newEnvKnown(t)
	tpl := e.warm(`{"mode": "fixed", "size": 3}`)
	e.fill(tpl.ID)
	v, _, err := e.svc.Create(e.ctx, e.ada, vms.CreateRequest{Template: "warm"})
	if err != nil || v.Pool != vms.PoolClaimed {
		t.Fatalf("first claim = %+v, %v", v, err)
	}
	if _, _, err := e.svc.Terminate(e.ctx, v.ID); err != nil {
		t.Fatal(err)
	}
	// Ada terminated a claimed server: her creates provision fresh, and
	// count against her.
	e.clock.Advance(time.Minute)
	e.beatPool(tpl.ID)
	fresh, _, err := e.svc.Create(e.ctx, e.ada, vms.CreateRequest{Template: "warm"})
	if err != nil || fresh.Pool != "" || fresh.OwnerID != vmstest.Ada {
		t.Fatalf("create during the cooldown = %+v, %v", fresh, err)
	}
	// Bob still claims.
	bob := vms.Creator{UserID: vmstest.Bob, Username: "bob", Perms: anyTemplate}
	if b, _, err := e.svc.Create(e.ctx, bob, vms.CreateRequest{Template: "warm"}); err != nil || b.Pool != vms.PoolClaimed {
		t.Fatalf("bob's claim = %+v, %v", b, err)
	}
	// Once the cooldown is over, ada claims again.
	e.clock.Advance(vms.ClaimCooldown)
	e.beatPool(tpl.ID)
	if again, _, err := e.svc.Create(e.ctx, e.ada, vms.CreateRequest{Template: "warm"}); err != nil || again.Pool != vms.PoolClaimed {
		t.Fatalf("claim after the cooldown = %+v, %v", again, err)
	}
}

func TestPoolClaimCooldownIsForOwnServers(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	tpl := e.warm(`{"mode": "fixed", "size": 3}`)
	e.fill(tpl.ID)
	bob := vms.Creator{UserID: vmstest.Bob, Username: "bob", Perms: anyTemplate}
	b, _, err := e.svc.Create(e.ctx, bob, vms.CreateRequest{Template: "warm"})
	if err != nil || b.Pool != vms.PoolClaimed {
		t.Fatalf("bob's claim = %+v, %v", b, err)
	}
	// Ada terminates bob's claimed server, as an admin would: her own
	// creates still claim.
	if _, _, err := e.svc.Terminate(e.ctx, b.ID); err != nil {
		t.Fatal(err)
	}
	e.clock.Advance(time.Minute)
	e.beatPool(tpl.ID)
	if v, _, err := e.svc.Create(e.ctx, e.ada, vms.CreateRequest{Template: "warm"}); err != nil || v.Pool != vms.PoolClaimed {
		t.Fatalf("ada's claim after terminating bob's server = %+v, %v", v, err)
	}
}

func TestPoolClaimDropsPausesAndWarnings(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	tpl := e.warm(`{"mode": "fixed", "size": 1}`)
	ready := e.fill(tpl.ID)
	id := ready[0].ID
	now := e.clock.Now()
	e.exec(`INSERT INTO pauses (id, vm_id, set_by, holds_lifetime, override, created_at, expires_at) VALUES ('p1', ?, ?, 1, 1, ?, ?)`,
		id, vmstest.Ada, now, now.Add(24*time.Hour))
	e.exec(`INSERT INTO vm_warnings (vm_id, reason, deadline, lead_seconds, sent_at) VALUES (?, 'lifetime', 1, 300, ?)`, id, now)
	v, _, err := e.svc.Create(e.ctx, e.ada, vms.CreateRequest{Template: "warm"})
	if err != nil || v.ID != id {
		t.Fatalf("claim = %+v, %v", v, err)
	}
	if len(v.Pauses) != 0 || e.count(`SELECT count(*) FROM pauses WHERE vm_id = ?`, id) != 0 ||
		e.count(`SELECT count(*) FROM vm_warnings WHERE vm_id = ?`, id) != 0 {
		t.Errorf("pauses or warnings carried over: %+v", v.Pauses)
	}
}

func TestPoolBudgetExhaustedAudited(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.fake.SetHourlyCents(100)
	(*e.cfg).Quotas.PoolBudgetCents = 150
	tpl := e.warm(`{"mode": "fixed", "size": 1}`)
	e.fill(tpl.ID)
	e.clock.Advance(2 * time.Hour)
	e.beatPool(tpl.ID)
	if _, _, err := e.svc.Create(e.ctx, e.ada, vms.CreateRequest{Template: "warm"}); err != nil {
		t.Fatal(err)
	}
	e.refill()
	e.refill()
	audited := func() int {
		return e.count(`SELECT count(*) FROM audit_events WHERE action = 'pool.budget_exhausted' AND actor_kind = 'system'`)
	}
	if n := audited(); n != 1 {
		t.Fatalf("budget exhaustion audited %d times", n)
	}
	var details string
	if err := e.st.ReadDB().QueryRow(`SELECT details FROM audit_events WHERE action = 'pool.budget_exhausted'`).Scan(&details); err != nil {
		t.Fatal(err)
	}
	var d map[string]any
	_ = json.Unmarshal([]byte(details), &d)
	if d["budget_cents"] != float64(150) || d["spend_cents"].(float64) < 150 || d["month"] != "2026-12" {
		t.Errorf("details = %v", d)
	}
	// A new month starts afresh: the budget isn't spent until it is
	// again, and then it is audited again.
	e.clock.Set(time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC))
	e.refill()
	e.RunAll()
	e.exec(`INSERT INTO cost_ledger (vm_id, template_id, period_start, period_end, hourly_cents, estimate_cents, billed_to)
		VALUES ('x', ?, ?, ?, 100, 500, 'pool')`, tpl.ID, e.clock.Now(), e.clock.Now().Add(time.Hour))
	e.publish(tpl.ID, poolSpec(`{"mode": "fixed", "size": 3}`))
	e.refill()
	if n := audited(); n != 2 {
		t.Fatalf("budget exhaustion audited %d times over two months", n)
	}
}

func TestPoolNeedsHTTPSForCloudInit(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	tpl := e.warm(`{"mode": "fixed", "size": 1}`)
	(*e.cfg).Server.PublicURL = "http://tidepool.example.com"
	e.refill()
	if n := len(e.pool(tpl.ID)); n != 0 {
		t.Fatalf("pool made %d servers without https", n)
	}
	ov, err := e.svc.Pools(e.ctx)
	if err != nil || len(ov.Pools) != 1 || ov.Pools[0].Problem == "" {
		t.Fatalf("pools = %+v, %v", ov, err)
	}
	_, failing, err := e.svc.PoolProblems(e.ctx)
	if err != nil || len(failing) != 1 || failing[0].Problem == "" {
		t.Fatalf("problems = %+v, %v", failing, err)
	}
}
