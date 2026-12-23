package vms_test

import (
	"context"
	"errors"
	"testing"

	"github.com/josegonzalez/tidepool/internal/vms"
)

func TestPoolClaimFaults(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	tpl := e.warm(`{"mode": "fixed", "size": 1}`)
	ready := e.fill(tpl.ID)
	for _, f := range []struct{ event, when string }{
		{"UPDATE ON vms", "NEW.pool_state = 'claimed'"},
		{"INSERT ON vm_events", "NEW.kind = 'pool'"},
		{"INSERT ON vm_events", "NEW.kind = 'state'"},
		{"INSERT ON audit_events", ""},
		{"INSERT ON activity_events", ""},
		{"INSERT ON jobs", "NEW.kind = 'vm.claim'"},
		{"INSERT ON jobs", "NEW.kind = 'pool.refill'"},
	} {
		drop := e.fault(f.event, f.when)
		_, _, err := e.svc.Create(e.ctx, e.ada, vms.CreateRequest{Template: "warm"})
		drop()
		if err == nil {
			t.Fatalf("%s %s: claimed", f.event, f.when)
		}
		if live := e.live(tpl.ID); len(live) != 1 || live[0].ID != ready[0].ID || live[0].OwnerID != "" {
			t.Fatalf("%s %s: pool = %+v", f.event, f.when, live)
		}
	}
	// A server of a version that can't be read isn't claimed, and is
	// replaced.
	e.exec(`UPDATE vms SET template_version = 99 WHERE id = ?`, ready[0].ID)
	if v, _, err := e.svc.Create(e.ctx, e.ada, vms.CreateRequest{Template: "warm"}); err != nil || v.Pool != "" {
		t.Fatalf("create from an unreadable version = %+v, %v", v, err)
	}
	e.refill()
	if s := e.state(ready[0].ID); s != vms.StateTerminating {
		t.Errorf("server of an unreadable version %s", s)
	}
}

func TestPoolRefillFaults(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	tpl := e.warm(`{"mode": "fixed", "size": 1}`)
	for _, event := range []string{"INSERT ON vms", "INSERT ON vm_events", "INSERT ON audit_events", "INSERT ON activity_events",
		"INSERT ON jobs"} {
		drop := e.fault(event, "")
		if err := e.svc.Refill(e.ctx); err == nil {
			t.Errorf("%s: refilled", event)
		}
		drop()
	}
	if n := len(e.pool(tpl.ID)); n != 0 {
		t.Fatalf("pool after failed refills = %d", n)
	}
	for _, table := range []string{"pool_status", "templates", "vms", "cost_ledger"} {
		e.exec(`ALTER TABLE ` + table + ` RENAME TO away`)
		if err := e.svc.Refill(e.ctx); err == nil {
			t.Errorf("refilled without %s", table)
		}
		if _, err := e.svc.Pools(e.ctx); err == nil {
			t.Errorf("pools without %s", table)
		}
		if _, _, err := e.svc.PoolProblems(e.ctx); err == nil {
			t.Errorf("pool problems without %s", table)
		}
		if table == "templates" || table == "vms" {
			if _, err := e.svc.PoolServers(e.ctx, tpl.ID); err == nil || errors.Is(err, vms.ErrNotFound) {
				t.Errorf("pool servers without %s = %v", table, err)
			}
		}
		e.exec(`ALTER TABLE away RENAME TO ` + table)
	}
	// A terminate that fails is reported.
	e.fill(tpl.ID)
	e.publish(tpl.ID, poolSpec(`{"mode": "off"}`))
	drop := e.fault("INSERT ON audit_events", "")
	if err := e.svc.Refill(e.ctx); err == nil {
		t.Error("refilled with a failing terminate")
	}
	drop()
}

func TestPoolClaimJob(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	j, _, err := e.queue.Enqueue(e.ctx, vms.KindClaim, "not an object")
	if err != nil {
		t.Fatal(err)
	}
	if err := e.svc.RunJob(e.ctx, j); err == nil {
		t.Error("a claim job without a server ran")
	}
	boom := errors.New("no tunnel")
	e.svc.SetRefresh(func(context.Context, string) error { return boom })
	// A server that is gone, or no longer bootstrapping, has nothing to
	// read.
	j = e.enqueue(vms.KindClaim, "x")
	if err := e.svc.RunJob(e.ctx, j); err != nil {
		t.Errorf("claim job of a missing server = %v", err)
	}
	v := e.stopped()
	if err := e.svc.RunJob(e.ctx, e.enqueue(vms.KindClaim, v.ID)); err != nil {
		t.Errorf("claim job of a stopped server = %v", err)
	}
	if _, _, err := e.svc.Start(e.ctx, v.ID); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.RunJob(e.ctx, e.enqueue(vms.KindClaim, v.ID)); !errors.Is(err, boom) {
		t.Errorf("claim job = %v", err)
	}
}
