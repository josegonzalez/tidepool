package vms_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/jobs"
	"github.com/josegonzalez/tidepool/internal/providers"
	"github.com/josegonzalez/tidepool/internal/vms"
	"github.com/josegonzalez/tidepool/internal/vms/vmstest"
)

// removed removes the server, whose instance is gone without the provider
// having been asked, and returns the job that ends it.
func (e *env) removed(v vms.VM) jobs.Job {
	e.t.Helper()
	e.fake.Lose(v.InstanceID)
	return e.remove(v)
}

func (e *env) remove(v vms.VM) jobs.Job {
	e.t.Helper()
	e.fake.ForgetCalls()
	if got, err := e.svc.RemoveOrphan(e.ctx, v.ID, v.InstanceID); err != nil || !got.Removing() {
		e.t.Fatalf("removed = %+v, %v", got, err)
	}
	if got := e.modes(); len(got) != 0 {
		e.t.Errorf("the removal called %v", got)
	}
	if d, _ := e.lastAudit(v.ID, "vm.remove"); d["instance_id"] != v.InstanceID {
		e.t.Errorf("audit = %v", d)
	}
	e.wantState(v.ID, vms.StateTerminating)
	list := e.jobsOf(v.ID, vms.KindTerminate)
	if len(list) != 1 || list[0].State != jobs.StatePending {
		e.t.Fatalf("terminate jobs = %+v", list)
	}
	return list[0]
}

// letGo runs the job until the instance was found gone twice.
func (e *env) letGo(job jobs.Job) {
	e.t.Helper()
	e.foundGone(job)
	e.runOK(job)
}

// attached counts the volumes attached to the server.
func (e *env) attached(id string) int {
	e.t.Helper()
	return e.count(`SELECT count(*) FROM volumes WHERE attached_vm_id = ?`, id)
}

// A removed server's volumes are free once its instance is found gone,
// also with a provider that still had them attached to it. Until then no
// other server gets them.
func TestRemoveReleasesVolumes(t *testing.T) {
	t.Parallel()
	e := volEnv(t, false)
	v := e.running()
	vols := e.volumesOf(v.ID)
	home, data := vols[vms.VolumeHome], vols[vms.VolumeData]
	job := e.removed(v)
	if n := e.attached(v.ID); n != 2 {
		t.Errorf("%d volumes attached after the removal", n)
	}
	var inUse *vms.VolumeInUseError
	strict := e.template("strict", `{"provider": "fake", "image": "x", "regions": ["local"], "home": {"second_server": "refuse"}}`)
	if _, _, err := e.svc.Create(e.ctx, e.ada, vms.CreateRequest{Template: strict.ID, Name: "next"}); !errors.As(err, &inUse) || inUse.VMID != v.ID {
		t.Errorf("a create meanwhile = %v", err)
	}
	if _, _, err := e.svc.Create(e.ctx, e.ada, vms.CreateRequest{Template: strict.ID, Name: v.Name}); !errors.Is(err, vms.ErrNameTaken) {
		t.Errorf("a create of the same name meanwhile = %v", err)
	}
	e.letGo(job)
	if got, _ := e.svc.Get(e.ctx, v.ID); got.State != vms.StateTerminated || !strings.HasPrefix(got.Error, "removed: ") {
		t.Errorf("ended = %+v", got)
	}
	if got := e.detaches(); !slices.Equal(got, []string{v.InstanceID, v.InstanceID}) {
		t.Errorf("detached from %v", got)
	}
	if got := e.ending(); !slices.Equal(got, []providers.Mode{providers.ModeVolumeDetach, providers.ModeVolumeDetach}) {
		t.Errorf("called %v", got)
	}
	e.released()
	for _, vol := range []vms.Volume{home, data} {
		if fv, _ := e.fake.Volume(vol.ProviderVolumeID); fv.Instance != "" {
			t.Errorf("the provider still has the %s volume on %s", vol.Kind, fv.Instance)
		}
		if d, actor := e.lastAudit(vol.ID, "volume.detach"); d["reason"] != "remove" || d["vm"] != v.ID || actor != "system" {
			t.Errorf("%s audit = %v by %s", vol.Kind, d, actor)
		}
	}
	home, _ = e.svc.GetVolume(e.ctx, home.ID)
	data, _ = e.svc.GetVolume(e.ctx, data.ID)
	if want := e.clock.Now().Add(30 * 24 * time.Hour); !home.DeleteAfter.IsZero() || !data.DeleteAfter.Equal(want) {
		t.Errorf("expiries = %v and %v, want none and %v", home.DeleteAfter, data.DeleteAfter, want)
	}
	if st, _ := e.Providers.State(e.ctx, "fake", "vm:"+v.ID); st != nil {
		t.Errorf("state kept: %s", st)
	}
	// The next server of that name has both.
	next, job := e.create(vms.CreateRequest{Template: strict.ID, Name: v.Name})
	e.runOK(job)
	if got := e.volumesOf(next.ID); got[vms.VolumeHome].ID != home.ID || got[vms.VolumeData].ID != data.ID {
		t.Errorf("the next server's volumes = %+v", got)
	}
}

// Once released, a volume can be deleted, given to another user, attached
// by a claim, and goes with its offboarded owner.
func TestRemovedVolumesAreUsable(t *testing.T) {
	t.Parallel()
	for name, use := range map[string]func(e *env, home, data vms.Volume){
		"delete": func(e *env, home, data vms.Volume) {
			for _, vol := range []vms.Volume{home, data} {
				if _, err := e.svc.DeleteVolume(e.ctx, vol.ID); err != nil {
					e.t.Errorf("delete %s: %v", vol.Kind, err)
				}
			}
			e.runKind(vms.KindVolumeDelete)
			if _, there := e.fake.Volume(home.ProviderVolumeID); there || e.count(`SELECT count(*) FROM volumes`) != 0 {
				e.t.Error("volumes left")
			}
		},
		"attach": func(e *env, _, data vms.Volume) {
			other := e.running()
			e.stop(other.ID)
			if _, err := e.svc.DetachVolume(e.ctx, e.volumesOf(other.ID)[vms.VolumeData].ID); err != nil {
				e.t.Fatal(err)
			}
			if got, err := e.svc.AttachVolume(e.ctx, data.ID, other.ID); err != nil || got.AttachedVMID != other.ID {
				e.t.Errorf("attached = %+v, %v", got, err)
			}
		},
		"claim": func(e *env, home, _ vms.Volume) {
			v, job := e.claimed()
			e.runOK(job)
			if got := e.volumesOf(v.ID)[vms.VolumeHome]; got.ID != home.ID {
				e.t.Errorf("home = %+v", got)
			}
		},
		"transfer": func(e *env, _, _ vms.Volume) {
			e.disable(vmstest.Ada)
			if got, err := e.svc.TransferUserData(e.ctx, vmstest.Ada, vmstest.Bob, false); err != nil || got.Volumes != 2 {
				e.t.Errorf("transferred = %+v, %v", got, err)
			}
		},
		"offboard": func(e *env, _, _ vms.Volume) {
			e.disableDue(vmstest.Ada)
			e.deleteData(vmstest.Ada)
			e.runKind(vms.KindVolumeDelete)
			if !e.deleteData(vmstest.Ada).Done || e.count(`SELECT count(*) FROM volumes`) != 0 {
				e.t.Error("offboarding isn't done")
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := volEnv(t, false)
			v := e.running()
			vols := e.volumesOf(v.ID)
			e.letGo(e.removed(v))
			use(e, vols[vms.VolumeHome], vols[vms.VolumeData])
		})
	}
}

// A removed server's copy of a home is deleted at the provider.
func TestRemoveDeletesACopiedHome(t *testing.T) {
	t.Parallel()
	e := snapEnv(t)
	tpl := e.template("copy", `{"provider": "fake", "image": "x", "size": "small", "regions": ["local"],
		"home": {"second_server": "snapshot_copy"}}`)
	first, job := e.create(vms.CreateRequest{Template: tpl.ID, Name: "first"})
	e.runOK(job)
	home := e.volumesOf(first.ID)[vms.VolumeHome]
	e.snapshot(home.ID)
	v, job := e.create(vms.CreateRequest{Template: tpl.ID, Name: "second"})
	e.runOK(job)
	v, _ = e.svc.Get(e.ctx, v.ID)
	cp := e.volumesOf(v.ID)[vms.VolumeHome]
	if !cp.Scratch {
		t.Fatalf("copy = %+v", cp)
	}
	e.letGo(e.removed(v))
	e.runKind(vms.KindVolumeDelete)
	if _, there := e.fake.Volume(cp.ProviderVolumeID); there {
		t.Error("the copy is still at the provider")
	}
	if _, err := e.svc.GetVolume(e.ctx, cp.ID); !errors.Is(err, vms.ErrVolumeNotFound) {
		t.Errorf("copy = %v", err)
	}
	if got, _ := e.svc.GetVolume(e.ctx, home.ID); got.AttachedVMID != first.ID {
		t.Errorf("the home itself = %+v", got)
	}
}

// While the instance may still have the volumes, they stay with the
// removed server, and nothing is stopped, detached or destroyed.
func TestRemoveOnAWrongAnswer(t *testing.T) {
	t.Parallel()
	const back = "force the server's terminate"
	for name, c := range map[string]struct {
		wrong func(e *env, v vms.VM)
		says  string
	}{
		"runs": {says: back},
		"stopped": {wrong: func(e *env, v vms.VM) {
			if _, err := e.Providers.Call(e.ctx, "fake", "vm:"+v.ID, providers.Request{Mode: providers.ModeStop, InstanceID: v.InstanceID}); err != nil {
				e.t.Fatal(err)
			}
		}, says: back},
		"listed": {wrong: func(e *env, v vms.VM) { e.fake.Gone = map[string]bool{v.InstanceID: true} }, says: back},
		"status fails": {wrong: func(e *env, _ vms.VM) { e.fake.FailNext(providers.ModeStatus, errors.New("the API is down")) },
			says: "fake: status:"},
		"list fails": {wrong: func(e *env, v vms.VM) {
			e.fake.Gone = map[string]bool{v.InstanceID: true}
			e.fake.FailNext(providers.ModeList, errors.New("the API is down"))
		}, says: "fake: list:"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := volEnv(t, false)
			v := e.running()
			job := e.remove(v)
			if c.wrong != nil {
				c.wrong(e, v)
			}
			e.fake.ForgetCalls()
			if err := e.run(job); err == nil || !strings.Contains(err.Error(), c.says) {
				t.Errorf("the job = %v, want %q", err, c.says)
			}
			if got := e.ending(); len(got) != 0 || e.attached(v.ID) != 2 {
				t.Errorf("called %v, %d volumes attached", got, e.attached(v.ID))
			}
			// Once it is gone for good they are free.
			e.fake.Lose(v.InstanceID)
			e.letGo(job)
			e.released()
		})
	}
}

// A gone answer counts only next to another one.
func TestRemoveDoubtsAGoneInstance(t *testing.T) {
	t.Parallel()
	e := volEnv(t, false)
	v := e.running()
	job := e.remove(v)
	for i, gone := range []bool{true, false, true} {
		e.fake.Gone = map[string]bool{v.InstanceID: gone}
		e.without(providers.ModeList)
		if err := e.run(job); err == nil || strings.Contains(err.Error(), "looking again") != gone {
			t.Errorf("attempt %d = %v", i, err)
		}
		e.clock.Advance(jobs.DeferWait)
	}
	if n := e.attached(v.ID); n != 2 {
		t.Errorf("%d volumes attached", n)
	}
}

// The two answers that the instance is gone are apart by when status gave
// them, though the list after the second one takes long: "Retry now" may
// have the job run early.
func TestRemoveWithASlowList(t *testing.T) {
	t.Parallel()
	e := volEnv(t, false)
	v := e.running()
	job := e.remove(v)
	e.goneOnce(v, job, "the first time")
	e.clock.Advance(10 * time.Second)
	e.without(providers.ModeList)
	err := e.during(job, providers.ModeList, func() { e.clock.Advance(jobs.DeferWait) })
	if err == nil || !strings.Contains(err.Error(), "looking again") || e.attached(v.ID) != 2 || len(e.detaches()) != 0 {
		t.Fatalf("job = %v, %d volumes attached, detached from %v", err, e.attached(v.ID), e.detaches())
	}
	e.without(providers.ModeList)
	e.runOK(job)
	e.wantState(v.ID, vms.StateTerminated)
	e.released()
}

// The second answer counts from 30 seconds on, and a restart in between
// takes two new ones.
func TestRemoveAcrossARestart(t *testing.T) {
	t.Parallel()
	e := volEnv(t, false)
	v := e.running()
	job := e.removed(v)
	for i, step := range []struct {
		wait    time.Duration
		restart bool
		ends    bool
	}{{}, {wait: jobs.DeferWait - time.Second}, {wait: time.Second, restart: true}, {wait: jobs.DeferWait, ends: true}} {
		e.clock.Advance(step.wait)
		if step.restart {
			e.coldRestart()
		}
		// The env's run would go on with the service from before.
		if err := e.svc.RunJob(e.ctx, job); step.ends != (err == nil) || err != nil && !strings.Contains(err.Error(), "looking again") {
			t.Errorf("attempt %d = %v", i, err)
		}
		if n := e.attached(v.ID); (n == 0) != step.ends || (len(e.detaches()) == 0) == step.ends {
			t.Errorf("attempt %d: %d volumes attached, detached from %v", i, n, e.detaches())
		}
	}
	e.released()
}

// The way out for an instance that is there after all: a forced terminate
// destroys it and keeps the volumes. An ordinary one is refused, and so are
// adopting it and re-linking the server.
func TestForceARemovedServer(t *testing.T) {
	t.Parallel()
	for _, running := range []bool{false, true} {
		e := volEnv(t, false)
		v := e.running()
		job := e.remove(v)
		if err := e.run(job); err == nil {
			t.Fatal("ended with its instance there")
		}
		if _, _, err := e.svc.Terminate(e.ctx, v.ID); !errors.Is(err, vms.ErrState) {
			t.Errorf("terminate = %v", err)
		}
		if _, err := e.svc.Adopt(e.ctx, vms.AdoptRequest{ProviderID: v.ProviderID, InstanceID: v.InstanceID, Running: true,
			LabelVM: v.ID, Owner: "ada", Template: e.tpl.ID, Name: "adopted"}); !errors.Is(err, vms.ErrLabelled) {
			t.Errorf("adopt = %v", err)
		}
		if _, err := e.svc.Relink(e.ctx, v.ID, vms.RelinkRequest{InstanceID: "i-other"}); !errors.Is(err, vms.ErrState) {
			t.Errorf("relink = %v", err)
		}
		if running {
			e.exec(`UPDATE jobs SET state = 'running' WHERE id = ?`, job.ID)
		}
		got, forced, err := e.svc.ForceTerminate(e.ctx, v.ID)
		if err != nil || got.Removing() || forced.ID != job.ID {
			t.Fatalf("forced = %+v, %+v, %v", got, forced, err)
		}
		if n := len(e.jobsOf(v.ID, vms.KindTerminate)); n != 1 {
			t.Errorf("%d terminate jobs", n)
		}
		if running {
			// Its attempt ends as the provider still had the instance.
			e.exec(`UPDATE jobs SET state = 'pending' WHERE id = ?`, job.ID)
		}
		e.runOK(forced)
		e.wantState(v.ID, vms.StateTerminated)
		if !slices.Contains(e.modes(), providers.ModeDestroy) {
			t.Errorf("called %v, no destroy", e.modes())
		}
		e.released()
		if _, _, err := e.svc.ForceTerminate(e.ctx, v.ID); !errors.Is(err, vms.ErrState) {
			t.Errorf("forced again = %v", err)
		}
	}
}

// during runs the job as a worker does and calls f while the attempt's
// first call of mode waits. It returns the attempt's error.
func (e *env) during(job jobs.Job, mode providers.Mode, f func()) error {
	e.t.Helper()
	e.exec(`UPDATE jobs SET state = 'running' WHERE id = ?`, job.ID)
	h, done := e.fake.HangOn(mode), make(chan error, 1)
	go func() { done <- e.run(job) }()
	select {
	case <-h.Started:
	case err := <-done:
		e.t.Fatalf("the attempt ended before its %s: %v", mode, err)
	case <-time.After(30 * time.Second):
		e.t.Fatalf("the attempt didn't get to its %s", mode)
	}
	release := sync.OnceFunc(h.Release)
	defer release() // also when f fails the test
	f()
	release()
	err := recv(e.t, done, "the attempt")
	if err != nil {
		e.exec(`UPDATE jobs SET state = 'pending' WHERE id = ?`, job.ID)
	}
	return err
}

// While a job runs for the server, as a cleanup or a claim that could
// destroy its instance, a removal is refused and changes nothing.
func TestRemoveWhileAJobRuns(t *testing.T) {
	t.Parallel()
	refused := func(e *env, v vms.VM) func() {
		return func() {
			e.t.Helper()
			if _, err := e.svc.RemoveOrphan(e.ctx, v.ID, v.InstanceID); !errors.Is(err, vms.ErrJobRunning) {
				e.t.Errorf("removal = %v", err)
			}
			e.wantState(v.ID, v.State)
		}
	}
	e := volEnv(t, false)
	v, claim := e.claimed()
	v, _ = e.svc.Get(e.ctx, v.ID)
	if err := e.during(claim, providers.ModeVolumeAttach, refused(e, v)); err != nil {
		t.Fatal(err)
	}
	e.letGo(e.removed(v))
	e.released()

	// The unpushed work of a failed server's sync home stays.
	se := newSyncEnv(t)
	w := se.writer()
	se.exec(`UPDATE vms SET state = 'failed' WHERE id = ?`, w.ID)
	se.exec(`UPDATE sync_homes SET unpushed = 1`)
	w, _ = se.svc.Get(se.ctx, w.ID)
	cleanup := se.enqueue(vms.KindCleanup, w.ID)
	if err := se.during(cleanup, providers.ModeStop, refused(se.env, w)); err != nil {
		t.Fatal(err)
	}
	if !se.unpushed() || se.holder(vmstest.Ada) != w.ID || slices.Contains(se.modes(), providers.ModeDestroy) {
		t.Errorf("unpushed = %t, holder = %q, called %v", se.unpushed(), se.holder(vmstest.Ada), se.modes())
	}
}

// A forced terminate wins over the removal's attempt under way, wherever
// it is: nothing is released, the provider state stays, and the next
// attempt of the same job destroys the instance.
func TestForceDuringARemoval(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		mode providers.Mode
		// back has the provider say again that the instance runs.
		back bool
	}{"gone": {mode: providers.ModeVolumeDetach}, "there again": {mode: providers.ModeStatus, back: true}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := volEnv(t, false)
			v := e.running()
			job := e.remove(v)
			e.fake.Gone = map[string]bool{v.InstanceID: true}
			e.without(providers.ModeList)
			e.foundGone(job)
			if c.back {
				e.fake.Gone = nil
			}
			e.without(providers.ModeList)
			err := e.during(job, c.mode, func() {
				if _, forced, err := e.svc.ForceTerminate(e.ctx, v.ID); err != nil || forced.ID != job.ID {
					t.Errorf("forced = %+v, %v", forced, err)
				}
			})
			if err == nil || !strings.Contains(err.Error(), "was forced") {
				t.Errorf("the removal's attempt = %v", err)
			}
			if st, _ := e.Providers.State(e.ctx, "fake", "vm:"+v.ID); st == nil || e.attached(v.ID) != 2 {
				t.Errorf("state %s, %d volumes attached", st, e.attached(v.ID))
			}
			e.wantState(v.ID, vms.StateTerminating)
			e.fake.Gone = nil
			e.fake.ForgetCalls()
			e.runOK(job)
			if !slices.Contains(e.modes(), providers.ModeDestroy) || len(e.jobsOf(v.ID, vms.KindTerminate)) != 1 {
				t.Errorf("called %v, jobs %v", e.modes(), e.jobsOf(v.ID, vms.KindTerminate))
			}
			e.wantState(v.ID, vms.StateTerminated)
			e.released()
		})
	}
	// A removal whose job is gone gets a new one.
	e := volEnv(t, false)
	v := e.running()
	job := e.remove(v)
	e.exec(`UPDATE jobs SET state = 'failed' WHERE id = ?`, job.ID)
	_, forced, err := e.svc.ForceTerminate(e.ctx, v.ID)
	if err != nil || forced.ID == job.ID {
		t.Fatalf("forced = %+v, %v", forced, err)
	}
	e.runOK(forced)
	e.released()
}

// A removal without volumes has no job.
func TestRemoveWithoutVolumes(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	v := e.running()
	if _, err := e.svc.RemoveOrphan(e.ctx, v.ID, v.InstanceID); err != nil {
		t.Fatal(err)
	}
	if st, _ := e.Providers.State(e.ctx, "fake", "vm:"+v.ID); st != nil || len(e.jobsOf(v.ID, vms.KindTerminate)) != 0 {
		t.Errorf("state %s, jobs %v", st, e.jobsOf(v.ID, vms.KindTerminate))
	}
}

// The removal of a sync home's holder releases its write lease, with what
// it didn't push.
func TestRemoveReleasesTheLease(t *testing.T) {
	t.Parallel()
	e := newSyncEnv(t)
	v := e.writer()
	e.exec(`UPDATE sync_homes SET unpushed = 1`)
	if _, err := e.svc.RemoveOrphan(e.ctx, v.ID, v.InstanceID); err != nil {
		t.Fatal(err)
	}
	if e.holder(vmstest.Ada) != "" || e.unpushed() {
		t.Errorf("holder = %q, unpushed = %t", e.holder(vmstest.Ada), e.unpushed())
	}
	if d, actor := e.lastAudit(vmstest.Ada, "home.lease_release"); d["reason"] != "remove" || d["vm"] != v.ID || actor != "system" {
		t.Errorf("audit = %v by %s", d, actor)
	}
}

// A removal and a release that fail part way change nothing, and the job
// succeeds later. A degraded provider holds it.
func TestRemoveFaults(t *testing.T) {
	t.Parallel()
	e := volEnv(t, false)
	v := e.running()
	drop := e.fault("INSERT ON jobs", "")
	if _, err := e.svc.RemoveOrphan(e.ctx, v.ID, v.InstanceID); err == nil {
		t.Error("removed without the job")
	}
	drop()
	e.wantState(v.ID, vms.StateRunning)
	job := e.removed(v)
	e.degrade()
	if err := e.run(job); err == nil {
		t.Error("ran on a degraded provider")
	}
	if log := e.eventLog(v.ID); !strings.Contains(log, "before terminating the server") {
		t.Errorf("progress log = %s", log)
	}
	if _, err := e.Providers.Call(providers.WithProbe(e.ctx), "fake", "", providers.Request{Mode: providers.ModeList}); err != nil {
		t.Fatal(err)
	}
	e.foundGone(job)
	for _, event := range []string{"DELETE ON provider_state", "UPDATE ON volumes"} {
		drop := e.fault(event, "")
		if err := e.run(job); err == nil {
			t.Errorf("%s: released", event)
		}
		drop()
		if n := e.attached(v.ID); n != 2 {
			t.Errorf("%s: %d volumes attached", event, n)
		}
		e.foundGone(job)
	}
	e.runOK(job)
	e.released()
}

// foundGone runs the job that finds the instance gone for the first time,
// and lets the time to the second one pass.
func (e *env) foundGone(job jobs.Job) {
	e.t.Helper()
	if err := e.run(job); err == nil || !strings.Contains(err.Error(), "looking again") {
		e.t.Fatalf("gone once: %v", err)
	}
	e.clock.Advance(jobs.DeferWait)
}

// A removed server's agent isn't asked to unmount a network home.
func TestRemoveDoesNotUnmount(t *testing.T) {
	t.Parallel()
	e := volEnv(t, false)
	v := e.networkServer("fail")
	e.SetUnmount(func(context.Context, string, vms.UnmountRequest) (string, error) {
		t.Error("asked to unmount")
		return "", nil
	})
	v, _ = e.svc.Get(e.ctx, v.ID)
	e.letGo(e.removed(v))
	e.wantState(v.ID, vms.StateTerminated)
}

// A server that is removed while it asks for the lease doesn't get it.
func TestLeaseOfARemovedServer(t *testing.T) {
	t.Parallel()
	e := newSyncEnv(t)
	v := e.server()
	// The removal comes between the request's first look and its transaction.
	e.exec(`CREATE TRIGGER removed AFTER INSERT ON sync_homes BEGIN UPDATE vms SET state = 'terminating'; END`)
	if _, err := e.svc.SyncLeaseOf(e.ctx, v.ID, "", true); !errors.Is(err, vms.ErrState) {
		t.Errorf("lease = %v", err)
	}
	e.exec(`DROP TRIGGER removed`)
	if n := e.count(`SELECT count(*) FROM sync_homes WHERE lease_vm_id IS NOT NULL`); n != 0 {
		t.Error("the removed server holds the lease")
	}
	if l := e.lease(e.server().ID, true); l.Role != vms.SyncWriter {
		t.Errorf("the next server's lease = %+v", l)
	}
}

// What the page advises about unpushed changes goes with the removal, as
// the server can't be started again; an ordinary sync error stays.
func TestRemoveClearsTheAdvice(t *testing.T) {
	t.Parallel()
	const advice = "start it so it pushes them"
	for syncErr, want := range map[string]string{advice: "", "no space": "no space"} {
		e := newSyncEnv(t)
		v := e.writer()
		e.exec(`UPDATE vms SET sync_attention = ?, sync_error = ? WHERE id = ?`, advice, syncErr, v.ID)
		if _, err := e.svc.RemoveOrphan(e.ctx, v.ID, v.InstanceID); err != nil {
			t.Fatal(err)
		}
		v, _ = e.svc.Get(e.ctx, v.ID)
		if st, err := e.svc.SyncStatusOf(e.ctx, v); err != nil || st.Attention != "" || st.Error != want {
			t.Errorf("status = %+v, %v", st, err)
		}
	}
}
