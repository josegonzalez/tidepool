package vms_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/jobs"
	"github.com/josegonzalez/tidepool/internal/providers"
	"github.com/josegonzalez/tidepool/internal/vms"
	"github.com/josegonzalez/tidepool/internal/vms/vmstest"
)

// used is ada's server hours and estimated cost this month.
func (e *env) used() (hours, cents float64) {
	e.t.Helper()
	u, err := e.Quotas.Usage(e.ctx, e.st.ReadDB(), vmstest.Ada, "")
	if err != nil {
		e.t.Fatal(err)
	}
	return u.VMHours, u.CostCents
}

// spent runs do and fails the test unless ada's hours grew by want
// meanwhile, and the cost by 100 cents an hour.
func (e *env) spent(what string, want time.Duration, do func()) {
	e.t.Helper()
	h, c := e.used()
	do()
	h2, c2 := e.used()
	const close = 1e-6
	if d := h2 - h - want.Hours(); d > close || d < -close {
		e.t.Errorf("%s: %v hours more, want %v", what, h2-h, want.Hours())
	}
	if d := c2 - c - 100*want.Hours(); d > 100*close || d < -100*close {
		e.t.Errorf("%s: %v cents more, want %v", what, c2-c, 100*want.Hours())
	}
}

// terminateUnpushed has ada terminate the server, whose pushes fail until
// the terminate gives up, and runs meanwhile in between.
func (e *syncEnv) terminateUnpushed(id string, meanwhile func()) {
	e.t.Helper()
	_, job, err := e.svc.Terminate(e.ctx, id)
	if err != nil {
		e.t.Fatal(err)
	}
	if err := e.run(job); err == nil {
		e.t.Fatal("the first attempt finished")
	}
	meanwhile()
	e.clock.Advance(vms.FinalPushLimit)
	e.runOK(job)
}

func TestCostOfATerminateThatCantPush(t *testing.T) {
	t.Parallel()
	e := newSyncEnv(t)
	e.fake.SetHourlyCents(100)
	v := e.writer()
	e.failPushes()
	// Terminating again and again is no way to run uncounted.
	for range 3 {
		e.spent("a terminate that can't push", vms.FinalPushLimit+time.Minute, func() {
			e.terminateUnpushed(v.ID, func() {})
			e.wantState(v.ID, vms.StateRunning)
			e.clock.Advance(time.Minute)
		})
	}
	// A failed server's instance is up while its terminate tries.
	e.exec(`UPDATE vms SET state = 'failed', accrued_at = NULL WHERE id = ?`, v.ID)
	e.spent("a failed server's terminate", vms.FinalPushLimit, func() {
		e.terminateUnpushed(v.ID, func() {})
		e.wantState(v.ID, vms.StateFailed)
		e.clock.Advance(time.Hour)
	})
	// A restore reported once the terminate began makes a push due.
	e.exec(`UPDATE vms SET state = 'bootstrapping', accrued_at = ? WHERE id = ?`, e.clock.Now().UTC(), v.ID)
	e.exec(`UPDATE sync_homes SET lease_ready = 0, unpushed = 0`)
	_, job, err := e.svc.Terminate(e.ctx, v.ID)
	if err != nil {
		t.Fatal(err)
	}
	e.exec(`UPDATE sync_homes SET lease_ready = 1`)
	if err := e.run(job); err == nil {
		t.Fatal("terminated without the push")
	}
	e.spent("a push due later", time.Minute, func() { e.clock.Advance(time.Minute) })
}

func TestCostOfAnOrdinaryTerminate(t *testing.T) {
	t.Parallel()
	e := newSyncEnv(t)
	e.fake.SetHourlyCents(100)
	e.SyncPush = func(context.Context, string) error { return nil }
	tpl := e.template("plain", `{"provider": "fake", "image": "img", "regions": ["local"]}`)
	// One at a time, as another would count while it runs.
	for name, server := range map[string]func() vms.VM{"with a pushed home": e.writer, "without one": func() vms.VM {
		v, create := e.create(vms.CreateRequest{Template: tpl.ID})
		e.runOK(create)
		if err := e.Bootstrap(v.ID); err != nil {
			t.Fatal(err)
		}
		return v
	}} {
		v := server()
		_, job, err := e.svc.Terminate(e.ctx, v.ID)
		if err != nil {
			t.Fatal(err)
		}
		e.fake.FailNext(providers.ModeDestroy, errors.New("busy"))
		if err := e.run(job); err == nil {
			t.Fatal("the destroy succeeded")
		}
		e.spent("a slow provider, "+name, 0, func() {
			e.clock.Advance(10 * time.Hour)
			e.runOK(job)
		})
		e.wantState(v.ID, vms.StateTerminated)
	}
	// Nothing goes to the provider while the count can't be ended.
	v := e.writer()
	_, job, err := e.svc.Terminate(e.ctx, v.ID)
	if err != nil {
		t.Fatal(err)
	}
	drop := e.fault("UPDATE OF accrued_at ON vms", "")
	if err := e.run(job); err == nil {
		t.Error("terminated without ending the count")
	}
	drop()
	e.runOK(job)
}

// TestCapReachesATerminateThatCantPush: a `stop` cap stops the server
// whose terminate can't push, instead of the server running again.
func TestCapReachesATerminateThatCantPush(t *testing.T) {
	t.Parallel()
	e := newSyncEnv(t)
	v := e.writer()
	e.failPushes()
	e.Quotas.OnStop(func(ctx context.Context, id string) error {
		_, _, err := e.svc.StopFor(ctx, id, "quota")
		return err
	})
	sweep := func(want int) {
		if n, err := e.Quotas.Sweep(e.ctx); err != nil || n != want {
			t.Errorf("Sweep() = %d, %v, want %d", n, err, want)
		}
	}
	e.terminateUnpushed(v.ID, func() {
		e.clock.Advance(time.Minute)
		sweep(0)
		e.Config.Quotas.VMHours = config.AmountQuota{Limit: 0, Action: "stop"}
		for _, on := range []string{"INSERT ON vm_events", "INSERT ON audit_events"} {
			drop := e.fault(on, "")
			sweep(0)
			drop()
		}
		sweep(1)
		// It is told once.
		sweep(0)
		if _, _, err := e.svc.StopFor(e.ctx, v.ID, "quota"); !errors.Is(err, vms.ErrState) {
			t.Errorf("a second StopFor() = %v", err)
		}
	})
	if d, actor := e.lastAudit(v.ID, "vm.stop"); d["reason"] != "quota" || d["if"] != "sync_unpushed" || actor != "system" {
		t.Errorf("vm.stop audited by %s with %v", actor, d)
	}
	e.wantState(v.ID, vms.StateStopped)
	if e.holder(vmstest.Ada) != v.ID || !e.unpushed() {
		t.Error("the stopped server doesn't keep its changes")
	}
	e.spent("a stopped server", 0, func() { e.clock.Advance(time.Hour) })
}

// A terminate that puts the server back as stopped has the provider stop
// it, as it may run still: a stopped server doesn't count.
func TestTerminateThatCantPushStopsTheInstance(t *testing.T) {
	t.Parallel()
	for name, begin := range map[string]func(e *syncEnv, id string) jobs.Job{
		"while it stops": func(e *syncEnv, id string) jobs.Job {
			_, stop, err := e.svc.Stop(e.ctx, id)
			if err != nil {
				e.t.Fatal(err)
			}
			if err := e.run(stop); err == nil {
				e.t.Fatal("stopped without the push")
			}
			_, job, err := e.svc.Terminate(e.ctx, id)
			if err != nil {
				e.t.Fatal(err)
			}
			return job
		},
		"before its restore was reported": func(e *syncEnv, id string) jobs.Job {
			e.exec(`UPDATE vms SET state = 'bootstrapping' WHERE id = ?`, id)
			e.exec(`UPDATE sync_homes SET lease_ready = 0, unpushed = 0`)
			_, job, err := e.svc.Terminate(e.ctx, id)
			if err != nil {
				e.t.Fatal(err)
			}
			e.exec(`UPDATE sync_homes SET lease_ready = 1`)
			return job
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newSyncEnv(t)
			v := e.writer()
			e.failPushes()
			job := begin(e, v.ID)
			if err := e.run(job); err == nil {
				t.Fatal("terminated without the push")
			}
			// A cap reaches it too.
			if _, _, err := e.svc.StopFor(e.ctx, v.ID, "quota"); err != nil {
				t.Errorf("StopFor() = %v", err)
			}
			e.exec(`UPDATE vms SET sync_system = 0 WHERE id = ?`, v.ID)
			e.clock.Advance(vms.FinalPushLimit)
			stops := func() (n int) {
				for _, c := range e.fake.Calls() {
					if c.Mode == providers.ModeStop && c.InstanceID != "" {
						n++
					}
				}
				return n
			}
			e.fake.FailNext(providers.ModeStop, errors.New("busy"))
			if err := e.run(job); err == nil {
				t.Error("put back though the provider didn't stop the instance")
			}
			e.wantState(v.ID, vms.StateTerminating)
			n := stops()
			e.runOK(job)
			e.wantState(v.ID, vms.StateStopped)
			if stops() != n+1 {
				t.Error("the provider wasn't asked to stop the instance")
			}
			if e.holder(vmstest.Ada) != v.ID || !e.unpushed() {
				t.Error("the stopped server doesn't keep its changes")
			}
		})
	}
}

// loseInstance has the server's machine gone at the provider.
func (e *syncEnv) loseInstance(id string) {
	e.t.Helper()
	v, err := e.svc.Get(e.ctx, id)
	if err != nil {
		e.t.Fatal(err)
	}
	if _, err := e.fake.Call(e.ctx, providers.Request{Mode: providers.ModeDestroy, InstanceID: v.InstanceID,
		State: []byte(`{"instance_id":"` + v.InstanceID + `"}`)}); err != nil {
		e.t.Fatal(err)
	}
}

// noStop has the provider's next stop answer that it has none.
func (e *syncEnv) noStop() { e.without(providers.ModeStop) }

// without has the provider's next call of mode answer that it has none.
func (e *syncEnv) without(mode providers.Mode) {
	e.fake.FailNext(mode, &providers.Error{Provider: "fake", Mode: mode, Kind: providers.KindUnsupported, Err: providers.ErrUnsupported})
}

// A terminate that can't push ends though the machine to stop is gone, or
// its provider can't stop one: the server is stopped, or runs on and
// counts. An admin can force the next one.
func TestTerminateThatCantPushOrStop(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		lost, stopping, system bool
		want                   vms.State
		says                   string
	}{
		"gone, system":                    {lost: true, system: true, want: vms.StateStopped, says: "instance is gone"},
		"gone, while it stops":            {lost: true, stopping: true, want: vms.StateStopped, says: "instance is gone"},
		"no stop, system":                 {system: true, want: vms.StateRunning, says: "can't stop a server"},
		"no stop, while it stops":         {stopping: true, want: vms.StateRunning, says: "can't stop a server"},
		"no stop, system, while it stops": {stopping: true, system: true, want: vms.StateRunning, says: "can't stop a server"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newSyncEnv(t)
			v := e.writer()
			e.failPushes()
			if c.stopping {
				_, stop, err := e.svc.Stop(e.ctx, v.ID)
				if err != nil {
					t.Fatal(err)
				}
				if err := e.run(stop); err == nil {
					t.Fatal("stopped without the push")
				}
			}
			e.terminateUnpushed(v.ID, func() {
				if c.system {
					if _, _, err := e.svc.StopFor(e.ctx, v.ID, "quota"); err != nil {
						t.Error(err)
					}
				}
				if c.lost {
					e.loseInstance(v.ID)
				} else {
					e.noStop()
				}
			})
			e.wantState(v.ID, c.want)
			got, err := e.svc.Get(e.ctx, v.ID)
			if err != nil {
				t.Fatal(err)
			}
			if st, err := e.svc.SyncStatusOf(e.ctx, got); err != nil || !strings.Contains(st.Attention, c.says) {
				t.Errorf("attention = %q, %v", st.Attention, err)
			}
			if e.holder(vmstest.Ada) != v.ID {
				t.Error("the server lost its lease")
			}
			counted := time.Duration(0)
			if c.want == vms.StateRunning {
				counted = time.Hour
			}
			e.fake.SetHourlyCents(0)
			e.exec(`UPDATE vms SET cost_hourly_cents = 100`)
			e.spent("afterwards", counted, func() { e.clock.Advance(time.Hour) })
			_, job, err := e.svc.ForceTerminate(e.ctx, v.ID)
			if err != nil {
				t.Fatal(err)
			}
			e.runOK(job)
			e.wantState(v.ID, vms.StateTerminated)
		})
	}
}

// With a provider that can't stop a server, a status that fails is asked
// again, and one it doesn't have either leaves the server running.
func TestTerminateThatCantPushOrStopOrAsk(t *testing.T) {
	t.Parallel()
	e := newSyncEnv(t)
	v := e.writer()
	e.failPushes()
	_, job, err := e.svc.Terminate(e.ctx, v.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.run(job); err == nil {
		t.Fatal("terminated without the push")
	}
	if _, _, err := e.svc.StopFor(e.ctx, v.ID, "quota"); err != nil {
		t.Fatal(err)
	}
	e.clock.Advance(vms.FinalPushLimit)
	e.noStop()
	e.fake.FailNext(providers.ModeStatus, errors.New("busy"))
	if err := e.run(job); err == nil || jobs.IsPermanent(err) {
		t.Errorf("a status that failed = %v", err)
	}
	e.wantState(v.ID, vms.StateTerminating)
	e.noStop()
	e.without(providers.ModeStatus)
	e.runOK(job)
	e.wantState(v.ID, vms.StateRunning)
}

// A failed server with unpushed changes whose machine is gone is stopped by
// its cleanup; with a provider that has no stop it stays failed.
func TestCleanupOfAFailedServerWhoseInstanceIsGone(t *testing.T) {
	t.Parallel()
	for name, lost := range map[string]bool{"gone": true, "no stop": false} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newSyncEnv(t)
			v := e.writer()
			e.failPushes()
			e.exec(`UPDATE vms SET state = 'failed' WHERE id = ?`, v.ID)
			e.terminateUnpushed(v.ID, func() {})
			e.wantState(v.ID, vms.StateFailed)
			if lost {
				e.loseInstance(v.ID)
			} else {
				e.noStop()
			}
			for _, j := range e.pending(vms.KindCleanup) {
				if err := e.run(j); (err == nil) != lost {
					t.Errorf("cleanup = %v", err)
				}
			}
			want := vms.StateStopped
			if !lost {
				want = vms.StateFailed
			}
			e.wantState(v.ID, want)
			if e.holder(vmstest.Ada) != v.ID {
				t.Error("the server lost its lease")
			}
		})
	}
}

// An admin can force a terminate that still tries to push, also in the
// middle of a try: it goes on without the push, and counts no more.
func TestForceATerminateUnderWay(t *testing.T) {
	t.Parallel()
	for _, during := range []bool{false, true} {
		t.Run(fmt.Sprintf("during a push %v", during), func(t *testing.T) {
			t.Parallel()
			e := newSyncEnv(t)
			v := e.writer()
			e.failPushes()
			_, job, err := e.svc.Terminate(e.ctx, v.ID)
			if err != nil {
				t.Fatal(err)
			}
			if err := e.run(job); err == nil {
				t.Fatal("terminated without the push")
			}
			if _, _, err := e.svc.Terminate(e.ctx, v.ID); !errors.Is(err, vms.ErrState) {
				t.Errorf("a second terminate = %v", err)
			}
			force := func() {
				if _, _, err := e.svc.ForceTerminate(e.ctx, v.ID); err != nil {
					t.Error(err)
				}
				// There is nothing left to force.
				if _, _, err := e.svc.ForceTerminate(e.ctx, v.ID); !errors.Is(err, vms.ErrState) {
					t.Errorf("forced twice = %v", err)
				}
			}
			if during {
				e.SyncPush = func(context.Context, string) error {
					force()
					return errors.New("agent gone")
				}
				e.clock.Advance(vms.FinalPushLimit)
				if err := e.run(job); err == nil {
					t.Error("the attempt finished though its terminate was forced")
				}
				e.wantState(v.ID, vms.StateTerminating)
			} else {
				force()
			}
			if e.holder(vmstest.Ada) != "" || len(e.liveCerts(v.ID)) != 0 {
				t.Errorf("holder %q, certificates %q", e.holder(vmstest.Ada), e.liveCerts(v.ID))
			}
			if d, actor := e.lastAudit(vmstest.Ada, "home.lease_force"); d["vm"] != v.ID || actor != "user" {
				t.Errorf("audit = %v %s", d, actor)
			}
			e.spent("a forced terminate", 0, func() { e.clock.Advance(time.Hour) })
			for _, j := range e.pending(vms.KindTerminate) {
				e.exec(`UPDATE jobs SET state = 'succeeded' WHERE id != ? AND kind = ?`, j.ID, vms.KindTerminate)
				e.runOK(j)
				break
			}
			e.wantState(v.ID, vms.StateTerminated)
		})
	}
}
