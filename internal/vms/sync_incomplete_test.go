package vms_test

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/josegonzalez/tidepool/internal/enroll"
	"github.com/josegonzalez/tidepool/internal/homesync"
	"github.com/josegonzalez/tidepool/internal/jobs"
	"github.com/josegonzalez/tidepool/internal/pki"
	"github.com/josegonzalez/tidepool/internal/providers"
	"github.com/josegonzalez/tidepool/internal/vms"
	"github.com/josegonzalez/tidepool/internal/vms/vmstest"
)

// restoreStep is the sync_restore step of the server's agent, whose home
// is root: a holder with unpushed changes pushes them, and any other
// restores the home.
func (e *syncEnv) restoreStep(id, root string) {
	e.t.Helper()
	op := homesync.OpRestore
	if l := e.lease(id, true); l.Role == vms.SyncWriter && l.Unpushed {
		op = homesync.OpPush
	}
	if _, err := e.syncOp(id, op, root); err != nil {
		e.t.Fatalf("%s: %v", op, err)
	}
}

// storedHome makes a home with two files in object storage, pushed by a
// server that then stopped.
func (e *syncEnv) storedHome() {
	e.t.Helper()
	root := e.t.TempDir()
	writeFile(e.t, filepath.Join(root, "a.txt"), "a")
	writeFile(e.t, filepath.Join(root, "work", "b.txt"), "b")
	v := e.writer()
	if _, err := e.syncOp(v.ID, homesync.OpPush, root); err != nil {
		e.t.Fatal(err)
	}
	e.stopPushed(v.ID)
}

// wantStored fails the test unless a restore of the stored home by a new
// server has both of storedHome's files.
func (e *syncEnv) wantStored() {
	e.t.Helper()
	w, root := e.server(), e.t.TempDir()
	e.lease(w.ID, true)
	if _, err := e.syncOp(w.ID, homesync.OpRestore, root); err != nil {
		e.t.Fatal(err)
	}
	for _, f := range []string{"a.txt", "work/b.txt"} {
		if _, err := os.Stat(filepath.Join(root, f)); err != nil {
			e.t.Errorf("the stored home lost a file: %v", err)
		}
	}
}

// provision runs an attempt of the server's create job, and during while
// the provider's create runs, which then makes the instance when made is
// set, and the attempt records it when recorded is.
func (e *syncEnv) provision(job jobs.Job, made, recorded bool, during func()) {
	e.t.Helper()
	hang := e.fake.HangNext()
	ran := make(chan error, 1)
	go func() { ran <- e.run(job) }()
	<-hang.Started
	// A retry looks for an earlier attempt's instance first.
	for calls := e.fake.Calls(); calls[len(calls)-1].Mode != providers.ModeCreate; calls = e.fake.Calls() {
		next := e.fake.HangNext()
		hang.Release()
		hang = next
		<-hang.Started
	}
	during()
	if made {
		hang.Release()
	} else {
		hang.Expire()
	}
	if err := <-ran; (err == nil) != recorded {
		e.t.Fatalf("the create attempt = %v", err)
	}
}

// firstInstance makes a server whose create's first attempt made an
// instance that restored its home completely, and then failed. It returns
// the serial of that instance's agent, and the job to try again.
func (e *syncEnv) firstInstance() (vms.VM, string, jobs.Job) {
	e.t.Helper()
	v, job := e.create(vms.CreateRequest{Template: e.tplID})
	serial := ""
	e.provision(job, false, false, func() {
		serial = e.AgentSerial(v.ID)
		if _, err := e.svc.Plan(e.ctx, v.ID, serial); err != nil {
			e.t.Fatal(err)
		}
		e.restoreStep(v.ID, e.t.TempDir())
	})
	return v, serial, job
}

// failBootstrap has the server's bootstrap fail at step, and its cleanup
// run.
func (e *syncEnv) failBootstrap(id, step string) {
	e.t.Helper()
	p := e.plan(id)
	if err := e.svc.Bootstrapped(e.ctx, id, vms.Result{Run: p.Run, Step: step, Error: "no"}); err != nil {
		e.t.Fatal(err)
	}
	e.wantState(id, vms.StateFailed)
	for _, j := range e.pending(vms.KindCleanup) {
		e.runOK(j)
	}
}

// startAgain starts the server when it was kept, stopped, and runs its
// agent's sync_restore step on root.
func (e *syncEnv) startAgain(id, root string) {
	e.t.Helper()
	if e.state(id) != vms.StateStopped {
		return
	}
	_, job, err := e.svc.Start(e.ctx, id)
	if err != nil {
		e.t.Fatal(err)
	}
	e.runOK(job)
	if _, err := e.svc.SweepSync(e.ctx); err != nil {
		e.t.Fatal(err)
	}
	e.restoreStep(id, root)
	e.stopPushed(id)
}

// TestSyncIncompleteHomeIsNeverPushed runs the chain of #342: an earlier
// instance's finished restore says nothing of the home a later one has,
// whose restore didn't finish, so what that one holds is never pushed over
// the stored home.
func TestSyncIncompleteHomeIsNeverPushed(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		// took is whether the second instance's agent took the lease for
		// its restore before the server ended.
		took bool
		end  func(e *syncEnv, id string)
	}{
		"it failed before its restore": {false, func(e *syncEnv, id string) { e.failBootstrap(id, vms.StepSSHD) }},
		"its restore failed":           {true, func(e *syncEnv, id string) { e.failBootstrap(id, vms.StepSyncRestore) }},
		"its terminate can't push": {true, func(e *syncEnv, id string) {
			e.failPushes()
			_, job, err := e.svc.Terminate(e.ctx, id)
			if err != nil {
				e.t.Fatal(err)
			}
			if e.run(job) != nil {
				e.clock.Advance(vms.FinalPushLimit)
				e.runOK(job)
			}
			if e.state(id) == vms.StateBootstrapping {
				e.failBootstrap(id, vms.StepSyncRestore)
			}
		}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newSyncEnv(t)
			e.storedHome()
			v, _, job := e.firstInstance()
			e.runOK(job)
			e.wantState(v.ID, vms.StateBootstrapping)
			e.plan(v.ID)
			if tc.took {
				e.lease(v.ID, true)
			}
			// What its home holds: one of the files, none of the others.
			half := t.TempDir()
			writeFile(t, filepath.Join(half, "a.txt"), "a")
			tc.end(e, v.ID)
			e.startAgain(v.ID, half)
			if h := e.holder(vmstest.Ada); h != "" {
				t.Errorf("%s still holds the lease", h)
			}
			e.wantStored()
		})
	}
}

// TestSyncRestoreBegunAgain: an agent that restarts in a bootstrap
// restores the home again, which counts as incomplete until it is done.
func TestSyncRestoreBegunAgain(t *testing.T) {
	t.Parallel()
	e := newSyncEnv(t)
	v := e.server()
	e.restoreStep(v.ID, t.TempDir())
	if !e.lease(v.ID, false).Ready {
		t.Fatal("not ready after a restore")
	}
	if l := e.lease(v.ID, true); l.Role != vms.SyncWriter || l.Ready {
		t.Errorf("lease of a restore begun again = %+v", l)
	}
	if _, err := e.svc.PresignSync(e.ctx, v.ID, "", []homesync.Op{{Op: "DELETE", Key: homesync.BlobKey(strings.Repeat("d", 64))}}); !errors.Is(err, vms.ErrNotLeaseHolder) {
		t.Errorf("a write during the restore = %v", err)
	}
	e.restoreStep(v.ID, t.TempDir())
	// Changes the server couldn't push are pushed, never restored over.
	e.stopUnpushed(v.ID)
	_, job, err := e.svc.Start(e.ctx, v.ID)
	if err != nil {
		t.Fatal(err)
	}
	e.runOK(job)
	for range 2 {
		if l := e.lease(v.ID, true); !l.Ready || !l.Unpushed {
			t.Errorf("lease with unpushed changes = %+v", l)
		}
	}

	e.exec(`UPDATE sync_homes SET unpushed = 0`)
	drop := e.fault("UPDATE OF lease_ready ON sync_homes", "")
	if _, err := e.svc.SyncLeaseOf(e.ctx, v.ID, "", true); err == nil {
		t.Error("a restore began without forgetting the earlier one")
	}
	drop()
}

// TestSyncTerminateOfARetriedCreate: an agent that restarted as the
// server's terminate began knows nothing of the restore it was making, and
// asks whether to push. An earlier instance's finished restore doesn't make
// it: not before the new one's restore begins, nor partway through it.
func TestSyncTerminateOfARetriedCreate(t *testing.T) {
	t.Parallel()
	for name, begun := range map[string]bool{"before its restore": false, "partway through its restore": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newSyncEnv(t)
			e.storedHome()
			v, _, job := e.firstInstance()
			if !e.lease(v.ID, false).Ready {
				t.Fatal("the first instance's restore didn't count")
			}
			e.runOK(job)
			serial := e.AgentSerial(v.ID)
			if _, err := e.svc.Plan(e.ctx, v.ID, serial); err != nil {
				t.Fatal(err)
			}
			if begun {
				if _, err := e.svc.SyncLeaseOf(e.ctx, v.ID, "", true); err != nil {
					t.Fatal(err)
				}
			}
			half := t.TempDir()
			writeFile(t, filepath.Join(half, "a.txt"), "a")
			// The restarted agent pushes what it has when the lease says so.
			ask := func() error {
				l, err := e.svc.SyncLeaseOf(e.ctx, v.ID, "", false)
				if err != nil || l.Role != vms.SyncWriter || l.Ready || l.Unpushed {
					t.Errorf("the restarted agent's lease = %+v, %v", l, err)
				}
				if l.Role == vms.SyncWriter && l.Ready {
					_, err = e.syncOp(v.ID, homesync.OpPush, half)
				}
				return err
			}
			e.SyncPush = func(context.Context, string) error { return ask() }
			_, end, err := e.svc.Terminate(e.ctx, v.ID)
			if err != nil {
				t.Fatal(err)
			}
			if err := ask(); err != nil {
				t.Errorf("asking = %v", err)
			}
			e.runOK(end)
			e.wantState(v.ID, vms.StateTerminated)
			e.wantStored()
		})
	}
}

// report reports the server's restore, as finished.
func (e *syncEnv) report(id string) {
	e.t.Helper()
	if err := e.svc.ReportSync(e.ctx, id, vms.SyncReport{Kind: homesync.OpRestore, OK: true}); err != nil {
		e.t.Error(err)
	}
}

// TestSyncNewInstanceStartsOver: whatever an earlier instance's agent does
// while a retry's create makes a new instance, until the new one's agent
// joins, which ends the earlier one's certificate, and with a request that
// was past that check by then, the new instance has a bootstrap of its own
// or restores the home in the earlier one's, and nothing it holds is
// pushed before. It then pushes: whether the create records it, or fails to
// and the next attempt finds it.
func TestSyncNewInstanceStartsOver(t *testing.T) {
	t.Parallel()
	for name, earlier := range map[string]struct {
		// before runs before the new agent joins, as the earlier one, and
		// after once it joined.
		before, after func(e *syncEnv, id, old string)
	}{
		"nothing": {},
		"it began a run": {before: func(e *syncEnv, id, old string) {
			if _, err := e.svc.Plan(e.ctx, id, old); err != nil {
				e.t.Error(err)
			}
		}},
		"it restored": {before: func(e *syncEnv, id, old string) {
			if _, err := e.svc.Plan(e.ctx, id, old); err != nil {
				e.t.Error(err)
			}
			e.lease(id, true)
			e.report(id)
		}},
		"it bootstrapped": {before: func(e *syncEnv, id, old string) {
			p, err := e.svc.Plan(e.ctx, id, old)
			if err != nil {
				e.t.Error(err)
			}
			e.lease(id, true)
			e.report(id)
			if err := e.svc.Bootstrapped(e.ctx, id, vms.Result{Run: p.Run, OK: true}); err != nil {
				e.t.Error(err)
			}
		}},
		"its plan in flight": {after: func(e *syncEnv, id, old string) {
			if _, err := e.svc.Plan(e.ctx, id, old); !errors.Is(err, enroll.ErrCertInvalid) {
				e.t.Errorf("the earlier instance's plan = %v", err)
			}
		}},
		"its report in flight": {before: func(e *syncEnv, id, _ string) { e.lease(id, true) },
			after: func(e *syncEnv, id, old string) {
				if err := e.svc.ReportSync(e.ctx, id, vms.SyncReport{Kind: homesync.OpRestore, OK: true, Serial: old}); !errors.Is(err, enroll.ErrCertInvalid) {
					e.t.Errorf("the earlier instance's report = %v", err)
				}
			}},
	} {
		for _, found := range []bool{false, true} {
			end := ", recorded"
			if found {
				end = ", found later"
			}
			t.Run(name+end, func(t *testing.T) {
				t.Parallel()
				e := newSyncEnv(t)
				e.storedHome()
				v, old, job := e.firstInstance()
				cur, home := "", t.TempDir()
				// The new agent's bootstrap, up to its restore.
				restore := func() {
					p, err := e.svc.Plan(e.ctx, v.ID, cur)
					if err != nil || !p.Bootstrap {
						t.Fatalf("the new instance's plan = %+v, %v", p, err)
					}
					if l := e.lease(v.ID, true); l.Role != vms.SyncWriter || l.Ready || l.Unpushed {
						t.Errorf("lease as the restore begins = %+v", l)
					}
					if _, err := e.syncOp(v.ID, homesync.OpRestore, home); err != nil {
						t.Fatal(err)
					}
				}
				drop := func() {}
				if found {
					drop = e.fault("UPDATE OF instance_id ON vms", "")
				}
				e.provision(job, true, !found, func() {
					if earlier.before != nil {
						earlier.before(e, v.ID, old)
					}
					if cur = e.AgentSerial(v.ID); cur == old {
						t.Fatal("the new instance's agent didn't join")
					}
					if l := e.lease(v.ID, false); l.Ready {
						t.Errorf("lease as the new agent joins = %+v", l)
					}
					if earlier.after != nil {
						earlier.after(e, v.ID, old)
					}
					restore()
				})
				if drop(); found {
					e.runOK(job)
				}
				e.wantState(v.ID, vms.StateBootstrapping)
				if !strings.Contains(e.eventLog(v.ID), "made by an earlier attempt") == found {
					t.Errorf("events: %s", e.eventLog(v.ID))
				}
				if !e.lease(v.ID, false).Ready {
					t.Fatal("the new instance's restore was forgotten")
				}
				p, err := e.svc.Plan(e.ctx, v.ID, cur)
				if err != nil {
					t.Fatal(err)
				}
				if err := e.svc.Bootstrapped(e.ctx, v.ID, vms.Result{Run: p.Run, OK: true}); err != nil {
					t.Fatal(err)
				}
				e.wantState(v.ID, vms.StateRunning)
				if l := e.lease(v.ID, false); l.Role != vms.SyncWriter || !l.Ready {
					t.Fatalf("lease of the running server = %+v", l)
				}
				// Its stop pushes the owner's changes.
				writeFile(t, filepath.Join(home, "new.txt"), "n")
				pushes := 0
				e.SyncPush = func(_ context.Context, id string) error {
					pushes++
					_, err := e.syncOp(id, homesync.OpPush, home)
					return err
				}
				_, stop, err := e.svc.Stop(e.ctx, v.ID)
				if err != nil {
					t.Fatal(err)
				}
				e.runOK(stop)
				if pushes != 1 {
					t.Errorf("the stop pushed %d times", pushes)
				}
				e.wantStored()
			})
		}
	}
}

// TestSyncNewInstanceJoinsLate: the agent of a new instance that joins
// once the create ended, as most do, isn't given the restore of an earlier
// one either, so a bootstrap that fails before its own leaves nothing to
// push.
func TestSyncNewInstanceJoinsLate(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		recorded bool
		during   func(e *syncEnv, id, old string)
	}{
		"recorded": {true, func(e *syncEnv, id, old string) {
			if _, err := e.svc.Plan(e.ctx, id, old); err != nil {
				e.t.Error(err)
			}
			e.lease(id, true)
			e.report(id)
		}},
		"found later": {false, func(*syncEnv, string, string) {}},
		"found later, after the earlier one restored": {false, func(e *syncEnv, id, old string) {
			if _, err := e.svc.Plan(e.ctx, id, old); err != nil {
				e.t.Error(err)
			}
			e.lease(id, true)
			e.report(id)
		}},
		"found later, after the earlier one bootstrapped": {false, func(e *syncEnv, id, old string) {
			p, err := e.svc.Plan(e.ctx, id, old)
			if err != nil {
				e.t.Error(err)
			}
			e.lease(id, true)
			e.report(id)
			if err := e.svc.Bootstrapped(e.ctx, id, vms.Result{Run: p.Run, OK: true}); err != nil {
				e.t.Error(err)
			}
		}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newSyncEnv(t)
			e.storedHome()
			v, old, job := e.firstInstance()
			drop := func() {}
			if !tc.recorded {
				drop = e.fault("UPDATE OF instance_id ON vms", "")
			}
			e.provision(job, true, tc.recorded, func() { tc.during(e, v.ID, old) })
			if drop(); !tc.recorded {
				e.runOK(job)
			}
			e.wantState(v.ID, vms.StateBootstrapping)
			// The earlier one's agent has no say any more, though the new
			// one's hasn't joined.
			if err := e.svc.ReportSync(e.ctx, v.ID, vms.SyncReport{Kind: homesync.OpRestore, OK: true, Serial: old}); !errors.Is(err, enroll.ErrCertInvalid) {
				t.Errorf("the earlier instance's report = %v", err)
			}
			if e.AgentSerial(v.ID) == old || e.lease(v.ID, false).Ready {
				t.Error("the new instance has the earlier one's restore")
			}
			e.failBootstrap(v.ID, vms.StepSSHD)
			e.startAgain(v.ID, t.TempDir())
			e.wantStored()
		})
	}
}

// TestCreateRetryAttemptLabel: the instance a retry finds says which
// attempt made it; without a word of the server's own, nothing is
// forgotten and no agent revoked.
func TestCreateRetryAttemptLabel(t *testing.T) {
	t.Parallel()
	for name, label := range map[string]string{"its own": "", "none": "-", "another's": "aaaaaaaaaaaaaaaaaaaaaaaaaa"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newSyncEnv(t)
			v, job := e.create(vms.CreateRequest{Template: e.tplID})
			serial := ""
			drop := e.fault("UPDATE OF instance_id ON vms", "")
			e.provision(job, true, false, func() {
				serial = e.AgentSerial(v.ID)
				if _, err := e.svc.Plan(e.ctx, v.ID, serial); err != nil {
					t.Fatal(err)
				}
				e.lease(v.ID, true)
				e.report(v.ID)
			})
			drop()
			calls := e.fake.Calls()
			labels := map[string]string{}
			for _, c := range calls {
				if c.Mode == providers.ModeCreate {
					labels = c.Labels
				}
			}
			if labels[vms.LabelAttempt] == "" {
				t.Fatalf("the create's labels = %v", labels)
			}
			if label != "" {
				labels = maps.Clone(labels)
				labels[vms.LabelAttempt] = strings.Trim(label, "-")
				e.fake.SetLabels("i-1", labels)
			}
			e.runOK(job)
			e.wantState(v.ID, vms.StateBootstrapping)
			if got := e.AgentSerial(v.ID); got != serial || !e.lease(v.ID, false).Ready {
				t.Errorf("agent %q, want %q, lease %+v", got, serial, e.lease(v.ID, false))
			}
		})
	}
}

// TestCreateRetryAfterAFailedAttempt: a retry that finds the instance of an
// attempt before the last one takes it with its agent, which the last
// one's token can't replace, and fails for good when that agent hadn't
// joined, as the last attempt revoked its token.
func TestCreateRetryAfterAFailedAttempt(t *testing.T) {
	t.Parallel()
	for _, joined := range []bool{true, false} {
		t.Run(fmt.Sprintf("joined %v", joined), func(t *testing.T) {
			t.Parallel()
			e := newEnv(t)
			v, job := e.create(vms.CreateRequest{})
			drop := e.fault("UPDATE OF instance_id ON vms", "")
			if err := e.run(job); err == nil {
				t.Fatal("the first attempt was recorded")
			}
			drop()
			first := ""
			if joined {
				first = e.joinWith().Cert.Serial
			}
			// The second doesn't find the first one's instance, and makes
			// none.
			e.fake.FailNext(providers.ModeList, &providers.Error{Kind: providers.KindUnsupported, Err: providers.ErrUnsupported})
			e.fake.FailNext(providers.ModeCreate, errors.New("busy"))
			if err := e.run(job); err == nil {
				t.Fatal("the second attempt succeeded")
			}
			if !joined {
				if err := e.run(job); err == nil || !strings.Contains(err.Error(), "can no longer join") {
					t.Errorf("the third attempt = %v", err)
				}
				e.wantState(v.ID, vms.StateFailed)
				if got, _ := e.svc.Get(e.ctx, v.ID); !strings.Contains(got.Error, "can no longer join") {
					t.Errorf("error = %q", got.Error)
				}
				return
			}
			e.runOK(job)
			e.wantState(v.ID, vms.StateBootstrapping)
			if got := e.AgentSerial(v.ID); got != first {
				t.Errorf("agent %q, want %q", got, first)
			}
			if live := e.liveCerts(v.ID); len(live) != 1 || live[0] != first {
				t.Errorf("live certificates = %q, want %s", live, first)
			}
		})
	}
}

// TestSyncReplacedAgent: what an earlier instance's agent asked for before
// the new one joined, and which arrives whole only after, changes nothing.
func TestSyncReplacedAgent(t *testing.T) {
	t.Parallel()
	e := newSyncEnv(t)
	e.storedHome()
	v, old, job := e.firstInstance()
	e.runOK(job)
	cur := e.AgentSerial(v.ID)
	p := e.plan(v.ID)
	e.lease(v.ID, true)
	for _, kind := range []string{homesync.OpRestore, homesync.OpPush} {
		if err := e.svc.ReportSync(e.ctx, v.ID, vms.SyncReport{Kind: kind, OK: true, Serial: old}); !errors.Is(err, enroll.ErrCertInvalid) {
			t.Errorf("the earlier agent's %s = %v", kind, err)
		}
	}
	if e.lease(v.ID, false).Ready {
		t.Error("the new instance has the earlier one's restore")
	}
	if err := e.svc.ReportSync(e.ctx, v.ID, vms.SyncReport{Kind: homesync.OpRestore, OK: true, Serial: cur}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.SyncLeaseOf(e.ctx, v.ID, old, true); !errors.Is(err, enroll.ErrCertInvalid) {
		t.Errorf("the earlier agent's lease = %v", err)
	}
	// Nor does it get URLs to write the home, or the new one's run.
	write := []homesync.Op{{Op: "DELETE", Key: homesync.BlobKey(strings.Repeat("d", 64))}}
	if _, err := e.svc.PresignSync(e.ctx, v.ID, old, write); !errors.Is(err, enroll.ErrCertInvalid) {
		t.Errorf("the earlier agent's URLs = %v", err)
	}
	if _, err := e.svc.PresignSync(e.ctx, v.ID, cur, write); err != nil {
		t.Errorf("the new agent's URLs = %v", err)
	}
	if _, err := e.svc.Plan(e.ctx, v.ID, old); !errors.Is(err, enroll.ErrCertInvalid) {
		t.Errorf("the earlier agent's plan = %v", err)
	}
	if !e.lease(v.ID, false).Ready {
		t.Error("the new instance's restore was forgotten")
	}
	if err := e.svc.Bootstrapped(e.ctx, v.ID, vms.Result{Run: p.Run, OK: true}); err != nil {
		t.Fatal(err)
	}
	e.wantState(v.ID, vms.StateRunning)
}

// TestSyncJoinFaults: an agent whose join can't forget what an earlier
// instance did doesn't join, and may try again; one that joins again after
// a start forgets nothing, as its changes may not be pushed yet.
func TestSyncJoinFaults(t *testing.T) {
	t.Parallel()
	e := newSyncEnv(t)
	v, old, job := e.firstInstance()
	e.provision(job, true, true, func() {
		for _, event := range []string{"UPDATE OF bootstrap_run ON vms", "UPDATE OF lease_ready ON sync_homes"} {
			drop := e.fault(event, "")
			if got := e.AgentSerial(v.ID); got != old {
				t.Errorf("%s: joined", event)
			}
			drop()
		}
		if e.AgentSerial(v.ID) == old {
			t.Error("the join's token was used up")
		}
	})
	e.restoreStep(v.ID, t.TempDir())
	if err := e.Bootstrap(v.ID); err != nil {
		t.Fatal(err)
	}
	e.stopUnpushed(v.ID)
	_, start, err := e.svc.Start(e.ctx, v.ID)
	if err != nil {
		t.Fatal(err)
	}
	e.runOK(start)
	tok, _, err := e.Enroll.CreateToken(e.ctx, enroll.NewToken{Kind: pki.KindVM, TargetID: v.ID})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.Enroll.Join(e.ctx, tok, newCSR(t)); err != nil {
		t.Fatal(err)
	}
	if l := e.lease(v.ID, true); !l.Ready || !l.Unpushed {
		t.Errorf("lease after joining again = %+v", l)
	}
}
