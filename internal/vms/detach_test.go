package vms_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/homesync"
	"github.com/josegonzalez/tidepool/internal/jobs"
	"github.com/josegonzalez/tidepool/internal/providers"
	"github.com/josegonzalez/tidepool/internal/providers/providertest"
	"github.com/josegonzalez/tidepool/internal/vms"
)

// ending are the calls that end a server, without those that look.
func (e *env) ending() []providers.Mode {
	return slices.DeleteFunc(e.modes(), func(m providers.Mode) bool {
		return m == providers.ModeStatus || m == providers.ModeList || m == providers.ModeModes
	})
}

// released fails the test unless the server's two volumes are kept and
// free.
func (e *env) released() {
	e.t.Helper()
	if n := e.count(`SELECT count(*) FROM volumes WHERE state = 'available' AND attached_vm_id IS NULL`); n != 2 {
		e.t.Errorf("%d volumes are free", n)
	}
}

// Ending a server stops its instance before its volumes are detached,
// unless it is stopped already or the provider can't.
func TestStopBeforeDetach(t *testing.T) {
	t.Parallel()
	const detach, stop, destroy = providers.ModeVolumeDetach, providers.ModeStop, providers.ModeDestroy
	const stopping, lost = "before its volumes are detached", "what the server wrote last may be lost"
	stops := []providers.Mode{stop, detach, detach, destroy}
	for name, c := range map[string]struct {
		before func(e *env, v vms.VM)
		failed bool
		want   []providers.Mode
		says   string
	}{
		"running": {want: stops, says: stopping},
		"in use":  {before: func(e *env, _ vms.VM) { e.fake.InUse = true }, want: stops, says: stopping},
		"failed":  {failed: true, want: stops, says: stopping},
		"stopped": {before: func(e *env, v vms.VM) {
			_, job, err := e.svc.Stop(e.ctx, v.ID)
			if err != nil {
				e.t.Fatal(err)
			}
			e.runOK(job)
		}, want: []providers.Mode{detach, detach, destroy}},
		"no stop": {before: func(e *env, _ vms.VM) { e.noStop() }, want: stops, says: lost},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := volEnv(t, false)
			v := e.running()
			if c.before != nil {
				c.before(e, v)
			}
			if c.failed {
				e.failStop(v)
				e.fake.ForgetCalls()
				e.runOK(e.jobsOf(v.ID, vms.KindCleanup)[0])
				e.wantState(v.ID, vms.StateFailed)
			} else {
				e.fake.ForgetCalls()
				e.terminated(v.ID)
			}
			if got := e.ending(); !slices.Equal(got, c.want) {
				t.Errorf("called %v, want %v", got, c.want)
			}
			e.released()
			log := e.eventLog(v.ID)
			if !strings.Contains(log, c.says) || strings.Contains(log, stopping) != (c.says != "") ||
				strings.Contains(log, lost) != (c.says == lost) {
				t.Errorf("progress log = %s", log)
			}
		})
	}
}

// A provider that can't detach volumes has its instance stopped only
// until it said so, also when Tidepool restarts.
func TestNoStopWithoutDetach(t *testing.T) {
	t.Parallel()
	e := volEnv(t, false)
	for i, want := range [][]providers.Mode{
		{providers.ModeStop, providers.ModeVolumeDetach, providers.ModeVolumeDetach, providers.ModeDestroy},
		{providers.ModeVolumeDetach, providers.ModeVolumeDetach, providers.ModeDestroy},
	} {
		v := e.running()
		e.fake.ForgetCalls()
		e.without(providers.ModeVolumeDetach)
		e.without(providers.ModeVolumeDetach)
		e.terminated(v.ID)
		if got := e.ending(); !slices.Equal(got, want) {
			t.Errorf("terminate %d called %v, want %v", i, got, want)
		}
	}
	// A server without volumes at the provider isn't stopped either.
	plain := newEnv(t)
	v := plain.running()
	plain.fake.ForgetCalls()
	plain.terminated(v.ID)
	if got := plain.ending(); !slices.Equal(got, []providers.Mode{providers.ModeDestroy}) {
		t.Errorf("without volumes called %v", got)
	}
}

// A stop that returns before the machine is off, the owner's own one
// too, doesn't have a volume detached from a running machine.
func TestDetachWaitsForTheStop(t *testing.T) {
	t.Parallel()
	for _, owners := range []bool{false, true} {
		e := volEnv(t, false)
		v := e.running()
		e.fake.SlowStop = 2
		if owners {
			_, job, err := e.svc.Stop(e.ctx, v.ID)
			if err != nil {
				t.Fatal(err)
			}
			e.runOK(job)
			e.wantState(v.ID, vms.StateStopped)
			e.fake.SlowStop = 1
		}
		_, job, err := e.svc.Terminate(e.ctx, v.ID)
		if err != nil {
			t.Fatal(err)
		}
		if err := e.run(job); err == nil || !strings.Contains(err.Error(), "stay attached") {
			t.Fatalf("owner's stop %t: while it runs: %v", owners, err)
		}
		if got := e.modes(); slices.Contains(got, providers.ModeVolumeDetach) || slices.Contains(got, providers.ModeDestroy) {
			t.Errorf("owner's stop %t: called %v while it runs", owners, got)
		}
		if log := e.eventLog(v.ID); !strings.Contains(log, "as running; its volumes are detached once it is stopped") {
			t.Errorf("owner's stop %t: progress log = %s", owners, log)
		}
		// The next attempts find it stopped in the end.
		e.fake.SlowStop = 0
		e.runOK(job)
		e.wantState(v.ID, vms.StateTerminated)
		e.released()
	}
}

// The network home is unmounted and the sync home pushed while the
// instance still runs.
func TestStopAfterTheAgentsWork(t *testing.T) {
	t.Parallel()
	check := func(t *testing.T, e *env, id string, worked *bool) {
		t.Helper()
		e.fake.ForgetCalls()
		e.terminated(id)
		if !*worked {
			t.Error("the agent wasn't asked, or only after the stop")
		}
		if !slices.Contains(e.modes(), providers.ModeStop) {
			t.Error("the instance wasn't stopped")
		}
	}
	t.Run("network home", func(t *testing.T) {
		t.Parallel()
		e := volEnv(t, false)
		v := e.networkServer("local")
		early := false
		e.SetUnmount(func(context.Context, string, vms.UnmountRequest) (string, error) {
			early = !slices.Contains(e.modes(), providers.ModeStop)
			return "", nil
		})
		check(t, e, v.ID, &early)
	})
	t.Run("sync home", func(t *testing.T) {
		t.Parallel()
		e := newSyncEnv(t)
		e.fake.Volumes = true
		// newSyncEnv has the provider known to have no volumes.
		e.exec(`DELETE FROM provider_volume_modes`)
		v := e.writer()
		early := false
		e.SyncPush = func(_ context.Context, id string) error {
			early = !slices.Contains(e.modes(), providers.ModeStop)
			_, err := e.syncOp(id, homesync.OpPush, t.TempDir())
			return err
		}
		check(t, e.env, v.ID, &early)
	})
}

// While a volume can't be detached, or the instance not stopped, the
// instance isn't destroyed, the terminate goes on trying, and the
// provider stays healthy for others.
func TestDetachKeepsFailing(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		// fails has the provider's next attempt fail.
		fails func(e *env, v vms.VM)
		says  string
		// tries is set when it gets as far as a detach.
		tries bool
	}{
		"it has no stop": {fails: func(e *env, _ vms.VM) { e.noStop() }, says: "the provider can't stop instance", tries: true},
		"stopped too": {fails: func(e *env, _ vms.VM) {
			e.fake.FailNext(providers.ModeVolumeDetach, errors.New("refused"))
		}, says: "fake: volume-detach: exited", tries: true},
		"the stop fails": {fails: func(e *env, _ vms.VM) {
			e.fake.FailNext(providers.ModeStop, errors.New("no power"))
		}, says: "fake: stop: exited"},
		"the stop never ends": {fails: func(e *env, _ vms.VM) { e.fake.SlowStop = 9 }, says: "as running; its volumes are detached once"},
		"status alone says it is gone": {fails: func(e *env, v vms.VM) {
			e.fake.Gone = map[string]bool{v.InstanceID: true}
		}, says: "as gone, but still lists it"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := volEnv(t, false)
			v := e.running()
			e.fake.InUse = true
			_, job, err := e.svc.Terminate(e.ctx, v.ID)
			if err != nil {
				t.Fatal(err)
			}
			for range 6 {
				c.fails(e, v)
				if err := e.run(job); err == nil {
					t.Fatal("the terminate finished")
				}
				if h := e.Providers.Health("fake"); h != providers.HealthHealthy {
					t.Fatalf("the provider is %s for everyone", h)
				}
			}
			e.wantState(v.ID, vms.StateTerminating)
			if slices.Contains(e.modes(), providers.ModeDestroy) {
				t.Error("the instance was destroyed with a volume attached")
			}
			if got := slices.Contains(e.modes(), providers.ModeVolumeDetach); got != c.tries {
				t.Errorf("asked for a detach: %t", got)
			}
			if log := e.eventLog(v.ID); !strings.Contains(log, c.says) {
				t.Errorf("progress log = %s", log)
			}
			e.fake.Gone, e.fake.SlowStop = nil, 0
			e.runOK(job)
			e.wantState(v.ID, vms.StateTerminated)
			e.released()
		})
	}
}

// detaches are the instances a detach was asked from, one for each call,
// up to the first destroy.
func (e *env) detaches() []string {
	var out []string
	for _, c := range e.fake.Calls() {
		if c.Mode == providers.ModeDestroy {
			break
		}
		if c.Mode == providers.ModeVolumeDetach {
			out = append(out, c.InstanceID)
		}
	}
	return out
}

// terminating asks for the server's terminate, with the calls so far
// forgotten.
func (e *env) terminating(id string) jobs.Job {
	e.t.Helper()
	e.fake.ForgetCalls()
	_, job, err := e.svc.Terminate(e.ctx, id)
	if err != nil {
		e.t.Fatal(err)
	}
	return job
}

// An instance that is gone, as two attempts find, has nothing to detach a
// volume from. The provider is asked for each volume all the same, for
// its own record of what is attached.
func TestDetachFromAGoneInstance(t *testing.T) {
	t.Parallel()
	e := volEnv(t, false)
	v := e.running()
	e.loseInstance(v.ID)
	job := e.terminating(v.ID)
	e.fake.FailNext(providers.ModeList, errors.New("list is down"))
	if err := e.run(job); err == nil || !strings.Contains(err.Error(), "fake: list:") {
		t.Errorf("without list: %v", err)
	}
	if err := e.run(job); err == nil || !strings.Contains(err.Error(), "looking again") {
		t.Errorf("gone once: %v", err)
	}
	e.clock.Advance(jobs.DeferWait)
	// The first volume fails, and the second still gets its turn.
	e.fake.ForgetCalls()
	e.fake.FailNext(providers.ModeVolumeDetach, errors.New("no instance"))
	e.runOK(job)
	if got := e.detaches(); !slices.Equal(got, []string{v.InstanceID, v.InstanceID}) {
		t.Errorf("detached from %v", got)
	}
	e.wantState(v.ID, vms.StateTerminated)
	e.released()
	log := e.eventLog(v.ID)
	for _, want := range []string{"is gone, so its volumes need no detach", "from instance " + v.InstanceID + ", which is gone; going on"} {
		if !strings.Contains(log, want) {
			t.Errorf("no %q in the progress log: %s", want, log)
		}
	}
}

// A status that is wrong now and then doesn't get a live instance
// destroyed with its volume attached, also without the provider's list.
func TestDetachDoubtsAGoneInstance(t *testing.T) {
	t.Parallel()
	e := volEnv(t, false)
	v := e.running()
	e.fake.InUse = true
	job := e.terminating(v.ID)
	for i, gone := range []bool{true, false, true} {
		e.fake.Gone = map[string]bool{v.InstanceID: gone}
		e.without(providers.ModeList)
		if !gone {
			e.fake.FailNext(providers.ModeStop, errors.New("the API is down"))
		}
		if err := e.run(job); err == nil {
			t.Fatalf("attempt %d finished the terminate", i)
		}
	}
	if slices.Contains(e.modes(), providers.ModeDestroy) {
		t.Error("destroyed an instance with a volume attached")
	}
	e.fake.Gone = nil
	e.runOK(job)
	e.wantState(v.ID, vms.StateTerminated)
	e.released()
}

// goneOnce has status say the instance is gone, and a run of the job find
// it so for the first time.
func (e *env) goneOnce(v vms.VM, job jobs.Job, when string) {
	e.t.Helper()
	e.fake.Gone = map[string]bool{v.InstanceID: true}
	e.looksAgain(job, when)
}

// looksAgain runs the job without the provider's list, and fails the test unless the instance is still
// doubted to be gone.
func (e *env) looksAgain(job jobs.Job, when string) {
	e.t.Helper()
	// Any call that works has the provider count as healthy again.
	if _, err := e.Providers.Call(e.ctx, "fake", "", providers.Request{Mode: providers.ModeRegions}); err != nil {
		e.t.Fatal(err)
	}
	e.without(providers.ModeList)
	if err := e.run(job); err == nil || !strings.Contains(err.Error(), "looking again") {
		e.t.Fatalf("%s: %v", when, err)
	}
	if slices.Contains(e.modes(), providers.ModeDestroy) {
		e.t.Fatalf("%s: destroyed an instance with a volume attached", when)
	}
}

// The second answer that an instance is gone counts only some time after
// the first, whichever job saw that.
func TestDetachGoneTwiceAtOnce(t *testing.T) {
	t.Parallel()
	e := volEnv(t, false)
	v := e.running()
	e.fake.InUse = true
	e.failStop(v)
	e.fake.ForgetCalls()
	e.goneOnce(v, e.jobsOf(v.ID, vms.KindCleanup)[0], "the cleanup")
	e.clock.Advance(jobs.DeferWait - time.Second)
	job := e.terminating(v.ID)
	e.looksAgain(job, "a terminate at once")
	// The first answer's time stays.
	e.clock.Advance(time.Second)
	e.without(providers.ModeList)
	e.runOK(job)
	e.wantState(v.ID, vms.StateTerminated)
}

// A volume that is detached already, whose detach works again each time,
// doesn't keep a terminate from finding the instance gone.
func TestDetachGoneWithOneDetached(t *testing.T) {
	t.Parallel()
	for _, kind := range []string{vms.VolumeHome, vms.VolumeData} {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()
			e := volEnv(t, false)
			v := e.running()
			id := e.volumesOf(v.ID)[kind].ProviderVolumeID
			if _, err := e.fake.Call(e.ctx, providers.Request{Mode: providers.ModeVolumeDetach, InstanceID: v.InstanceID,
				Volume: &providers.Volume{ID: id}, State: []byte(`{"instance_id":"` + id + `"}`)}); err != nil {
				t.Fatal(err)
			}
			e.fake.InUse = true
			job := e.terminating(v.ID)
			e.goneOnce(v, job, "the first time")
			e.clock.Advance(jobs.DeferWait)
			e.without(providers.ModeList)
			e.runOK(job)
			e.wantState(v.ID, vms.StateTerminated)
			e.released()
		})
	}
}

// Whatever says that the instance is there, or a call that fails, between
// two answers that it is gone starts over, as does a long time.
func TestDetachGoneStartsOver(t *testing.T) {
	t.Parallel()
	// fails runs the job, which has to go on.
	fails := func(e *env, job jobs.Job) {
		e.t.Helper()
		if err := e.run(job); err == nil {
			e.t.Fatal("the terminate finished")
		}
	}
	for name, between := range map[string]func(e *env, job jobs.Job){
		"list shows it": fails,
		"list fails": func(e *env, job jobs.Job) {
			e.fake.FailNext(providers.ModeList, errors.New("list is down"))
			fails(e, job)
		},
		"held back": func(e *env, job jobs.Job) {
			e.degrade()
			fails(e, job)
			e.svc.Probe(e.ctx, "fake")
		},
		"it runs": func(e *env, job jobs.Job) {
			gone := e.fake.Gone
			e.fake.Gone = nil
			e.fake.FailNext(providers.ModeStop, errors.New("the API is down"))
			fails(e, job)
			e.fake.Gone = gone
		},
		"a long time": func(e *env, _ jobs.Job) { e.clock.Advance(10 * time.Minute) },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := volEnv(t, false)
			v := e.running()
			e.fake.InUse = true
			job := e.terminating(v.ID)
			e.goneOnce(v, job, "the first time")
			between(e, job)
			e.clock.Advance(jobs.DeferWait)
			e.looksAgain(job, "after it")
			e.clock.Advance(jobs.DeferWait)
			e.without(providers.ModeList)
			e.runOK(job)
			e.wantState(v.ID, vms.StateTerminated)
		})
	}
}

// stateless is a Fake that needs no state from Tidepool to find an
// instance, as a script that asks its cloud, so it takes calls for any.
type stateless struct{ *providertest.Fake }

func (s stateless) Call(ctx context.Context, req providers.Request) (providers.Response, error) {
	switch req.Mode {
	case providers.ModeStop, providers.ModeStatus, providers.ModeDestroy:
		req.State = []byte(`{"instance_id":"` + req.InstanceID + `"}`)
	}
	return s.Fake.Call(ctx, req)
}

// The volumes are detached from every instance that a terminate destroys,
// as a create that got lost may have left one with them.
func TestDetachFromEveryInstance(t *testing.T) {
	t.Parallel()
	for _, recorded := range []string{"none", "gone", "another"} {
		t.Run(recorded, func(t *testing.T) {
			t.Parallel()
			fake := &providertest.Fake{Name: "fake", Volumes: true}
			e := newEnvWith(t, stateless{fake})
			e.fake = fake
			v, create := e.create(vms.CreateRequest{})
			drop := e.fault("UPDATE ON vms", "NEW.instance_id IS NOT OLD.instance_id")
			if err := e.run(create); err == nil {
				t.Fatal("recorded the instance")
			}
			drop()
			e.exec(`UPDATE jobs SET state = 'failed' WHERE id = ?`, create.ID)
			vol, _ := e.fake.Volume(e.volumesOf(v.ID)[vms.VolumeData].ProviderVolumeID)
			lost := vol.Instance
			if lost == "" {
				t.Fatal("the volume isn't attached")
			}
			other := "i-old"
			if recorded == "another" {
				resp, err := e.fake.Call(e.ctx, providers.Request{Mode: providers.ModeCreate})
				if err != nil {
					t.Fatal(err)
				}
				var made providers.CreateResult
				if err := resp.Decode(&made); err != nil {
					t.Fatal(err)
				}
				other = made.InstanceID
			}
			if recorded != "none" {
				e.exec(`UPDATE vms SET instance_id = ? WHERE id = ?`, other, v.ID)
			}
			job := e.terminating(v.ID)
			if recorded == "gone" {
				if err := e.run(job); err == nil || !strings.Contains(err.Error(), "looking again") {
					t.Fatalf("gone once: %v", err)
				}
				e.clock.Advance(jobs.DeferWait)
			}
			e.runOK(job)
			e.wantState(v.ID, vms.StateTerminated)
			e.released()
			n := 0
			for _, id := range e.detaches() {
				if id == lost {
					n++
				}
			}
			if n != 2 {
				t.Errorf("detached from %v before the destroy, want 2 from %s", e.detaches(), lost)
			}
		})
	}
}

// A provider that detaches volumes though it answered that it can't had
// its instance running: the progress log says what that may cost.
func TestDetachThoughtUnsupported(t *testing.T) {
	t.Parallel()
	for _, stopped := range []bool{false, true} {
		e := volEnv(t, false)
		first := e.running()
		e.without(providers.ModeVolumeDetach)
		e.without(providers.ModeVolumeDetach)
		e.terminated(first.ID)
		v := e.running()
		if stopped {
			_, job, err := e.svc.Stop(e.ctx, v.ID)
			if err != nil {
				t.Fatal(err)
			}
			e.runOK(job)
		}
		e.fake.ForgetCalls()
		e.terminated(v.ID)
		if slices.Contains(e.modes(), providers.ModeStop) {
			t.Error("stopped the instance")
		}
		if log := e.eventLog(v.ID); strings.Contains(log, "what the server wrote last may be lost") == stopped {
			t.Errorf("stopped %t: progress log = %s", stopped, log)
		}
	}
}

// An owner's own detach waits until the provider says that the server is
// off.
func TestOwnersDetachAsksStatus(t *testing.T) {
	t.Parallel()
	e := volEnv(t, false)
	v := e.running()
	data := e.volumesOf(v.ID)[vms.VolumeData]
	e.fake.SlowStop = 1
	_, job, err := e.svc.Stop(e.ctx, v.ID)
	if err != nil {
		t.Fatal(err)
	}
	e.runOK(job)
	e.fake.ForgetCalls()
	refused := func(want string) {
		t.Helper()
		var se *vms.VolumeStateError
		if _, err := e.svc.DetachVolume(e.ctx, data.ID); !errors.As(err, &se) || !strings.Contains(se.Problem, want) {
			t.Errorf("err = %v, want %q", err, want)
		}
	}
	refused("doesn't report " + v.Name + " as stopped yet")
	e.fake.Gone = map[string]bool{v.InstanceID: true}
	refused("is gone; terminate the server")
	e.fake.Gone = nil
	e.fake.FailNext(providers.ModeStatus, errors.New("the API is down"))
	if _, err := e.svc.DetachVolume(e.ctx, data.ID); err == nil || !strings.Contains(err.Error(), "fake: status:") {
		t.Errorf("status fails: %v", err)
	}
	if slices.Contains(e.modes(), providers.ModeVolumeDetach) {
		t.Error("detached the volume")
	}
	if got, err := e.svc.DetachVolume(e.ctx, data.ID); err != nil || got.AttachedVMID != "" {
		t.Errorf("once off: %+v, %v", got, err)
	}
}
