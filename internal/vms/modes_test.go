package vms_test

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/jobs"
	"github.com/josegonzalez/tidepool/internal/providers"
	"github.com/josegonzalez/tidepool/internal/providers/providertest"
	"github.com/josegonzalez/tidepool/internal/vms"
)

// The modes a provider lists, with and without a detach.
var (
	noDetach   = []providers.Mode{providers.ModeCreate, providers.ModeStop, providers.ModeDestroy, providers.ModeStatus, providers.ModeModes}
	withDetach = append([]providers.Mode{providers.ModeVolumeDetach}, noDetach...)
)

// A provider that lists no detach, as the Docker example, has a server
// terminated though its stop keeps failing, with nothing known before.
func TestTerminateWhenStopFails(t *testing.T) {
	t.Parallel()
	for _, kind := range []string{vms.KindTerminate, vms.KindCleanup} {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()
			e := volEnv(t, true)
			e.fake.Modes = noDetach
			v := e.running()
			if kind == vms.KindTerminate {
				e.fake.FailNext(providers.ModeStop, errors.New("no power"))
				e.runOK(e.terminating(v.ID))
				e.wantState(v.ID, vms.StateTerminated)
			} else {
				e.failStop(v)
				e.fake.ForgetCalls()
				e.fake.FailNext(providers.ModeStop, errors.New("no power"))
				e.runOK(e.jobsOf(v.ID, kind)[0])
				e.wantState(v.ID, vms.StateFailed)
			}
			want := []providers.Mode{providers.ModeVolumeDetach, providers.ModeVolumeDetach, providers.ModeDestroy}
			if got := e.ending(); !slices.Equal(got, want) {
				t.Errorf("called %v, want %v", got, want)
			}
			e.released()
		})
	}
}

// Whether a terminate asks for the modes, and whether it stops the
// instance, by what the provider answered to a detach before and what it
// lists now.
func TestStopByListedModes(t *testing.T) {
	t.Parallel()
	const day = 24 * time.Hour
	for _, known := range []struct {
		name string
		// supported and ago are the answer known, none when ago is 0.
		supported bool
		ago       time.Duration
		// silent is whether it stops when the provider lists nothing.
		asks, silent bool
	}{
		{name: "nothing", asks: true, silent: true},
		{name: "unsupported", ago: day - time.Second, asks: true},
		{name: "unsupported long ago", ago: day, asks: true, silent: true},
		{name: "supported", supported: true, ago: 30 * day, silent: true},
	} {
		for _, lists := range []struct {
			name  string
			modes []providers.Mode
			fails error
			stops func(silent bool) bool
			says  string
		}{
			{name: "listed", modes: withDetach, stops: func(bool) bool { return true }},
			{name: "not listed", modes: noDetach, stops: func(bool) bool { return known.supported }},
			{name: "no modes", stops: func(silent bool) bool { return silent }},
			{name: "fails", modes: noDetach, fails: errors.New("no list"), stops: func(silent bool) bool { return silent }, says: "fake: modes: exited"},
			{name: "misspelled", modes: []providers.Mode{"volume_detach"}, stops: func(silent bool) bool { return silent }, says: `"volume_detach", which isn't a mode`},
		} {
			if !known.asks && lists.name != "not listed" {
				// It isn't asked, so what it lists changes nothing.
				continue
			}
			t.Run(known.name+"/"+lists.name, func(t *testing.T) {
				t.Parallel()
				e := volEnv(t, false)
				e.fake.Modes = lists.modes
				v := e.running()
				if known.ago > 0 {
					e.exec(`INSERT INTO provider_volume_modes (provider, mode, supported, learned_at) VALUES ('fake', 'volume-detach', ?, ?)`,
						known.supported, e.clock.Now().Add(-known.ago).UTC())
				}
				if lists.fails != nil {
					e.fake.FailNext(providers.ModeModes, lists.fails)
				}
				e.runOK(e.terminating(v.ID))
				if got := slices.Contains(e.modes(), providers.ModeModes); got != known.asks {
					t.Errorf("asked for the modes: %t", got)
				}
				if got, want := slices.Contains(e.modes(), providers.ModeStop), lists.stops(known.silent); got != want {
					t.Errorf("stopped = %t, want %t", got, want)
				}
				log := e.eventLog(v.ID)
				if known.asks && !strings.Contains(log, lists.says) || strings.Contains(log, "fake: modes: the mode isn't supported") {
					t.Errorf("progress log = %s", log)
				}
				e.released()
			})
		}
	}
}

// A provider that doesn't answer modes holds a terminate for a minute, and
// the terminate then goes on as if it had none.
func TestModesHang(t *testing.T) {
	t.Parallel()
	e := volEnv(t, false)
	e.fake.Modes = noDetach
	v := e.running()
	job := e.terminating(v.ID)
	hang := e.fake.HangOn(providers.ModeModes)
	done := make(chan error, 1)
	go func() { done <- e.Run(job) }()
	<-hang.Started
	e.clock.Advance(time.Minute - time.Second)
	select {
	case err := <-done:
		t.Fatalf("went on early: %v", err)
	default:
	}
	e.clock.Advance(time.Second)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	e.wantState(v.ID, vms.StateTerminated)
	if !slices.Contains(e.modes(), providers.ModeStop) {
		t.Error("didn't stop the instance")
	}
	if log := e.eventLog(v.ID); !strings.Contains(log, "didn't list its modes within 1m0s; going on without") {
		t.Errorf("progress log = %s", log)
	}
}

// lateLister lists its modes as its call is cut short, as a script that
// finishes its work once it is told to stop.
type lateLister struct {
	*providertest.Fake
	started chan struct{}
}

func (l lateLister) Call(ctx context.Context, req providers.Request) (providers.Response, error) {
	if req.Mode == providers.ModeModes {
		close(l.started)
		<-ctx.Done()
		ctx = context.WithoutCancel(ctx)
	}
	return l.Fake.Call(ctx, req)
}

// A list that comes after the minute isn't used.
func TestModesTooLate(t *testing.T) {
	t.Parallel()
	fake := &providertest.Fake{Name: "fake", Volumes: true, Modes: noDetach}
	started := make(chan struct{})
	e := newEnvWith(t, lateLister{fake, started})
	e.fake = fake
	v := e.running()
	job := e.terminating(v.ID)
	done := make(chan error, 1)
	go func() { done <- e.Run(job) }()
	<-started
	e.clock.Advance(time.Minute)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(e.modes(), providers.ModeStop) {
		t.Error("didn't stop the instance")
	}
	if log := e.eventLog(v.ID); !strings.Contains(log, "didn't list its modes within 1m0s; going on without") {
		t.Errorf("progress log = %s", log)
	}
}

// cutShort runs the job until the provider is called for mode, and then
// ends its context, which ends the attempt there.
func (e *env) cutShort(job jobs.Job, mode providers.Mode) {
	e.t.Helper()
	ctx, cancel := context.WithCancel(e.ctx)
	defer cancel()
	hang := e.fake.HangOn(mode)
	done := make(chan error, 1)
	go func() { done <- e.svc.RunJob(ctx, job) }()
	<-hang.Started
	cancel()
	if err := <-done; err == nil || !strings.Contains(err.Error(), "fake: "+string(mode)+": cancelled") {
		e.t.Fatalf("cut short in %s: %v", mode, err)
	}
}

// What a detach that failed teaches: the provider may have the mode after
// all, unless the job was cut short.
func TestFailedDetachTeaches(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		fails func(e *env, job jobs.Job)
		stops bool
	}{
		"refused": {fails: func(e *env, job jobs.Job) {
			e.fake.FailNext(providers.ModeVolumeDetach, errors.New("in use"))
			if err := e.run(job); err == nil {
				e.t.Fatal("the terminate finished")
			}
		}, stops: true},
		"not started": {fails: func(e *env, job jobs.Job) {
			e.fake.FailNext(providers.ModeVolumeDetach, &providers.Error{Provider: "fake", Mode: providers.ModeVolumeDetach,
				Kind: providers.KindStart, Err: errors.New("no such file")})
			if err := e.run(job); err == nil {
				e.t.Fatal("the terminate finished")
			}
		}, stops: true},
		// As when a module couldn't be fetched: a provider that can't stop
		// either would hold every later attempt up.
		"support unknown": {fails: func(e *env, job jobs.Job) {
			e.fake.FailNext(providers.ModeVolumeDetach, &providers.Error{Provider: "fake", Mode: providers.ModeVolumeDetach,
				Kind: providers.KindExit, SupportUnknown: true, Err: errors.New("no route to host")})
			if err := e.run(job); err == nil {
				e.t.Fatal("the terminate finished")
			}
			e.fake.FailNext(providers.ModeStop, errors.New("no power"))
		}},
		"cut short":              {fails: func(e *env, job jobs.Job) { e.cutShort(job, providers.ModeVolumeDetach) }},
		"cut short in the modes": {fails: func(e *env, job jobs.Job) { e.cutShort(job, providers.ModeModes) }},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := volEnv(t, true)
			e.fake.Modes = noDetach
			// An answer of a moment ago, which a cut-short list mustn't have
			// the terminate go on with.
			e.saidUnsupported(0)
			v := e.running()
			job := e.terminating(v.ID)
			c.fails(e, job)
			if slices.Contains(e.modes(), providers.ModeDestroy) || slices.Contains(e.modes(), providers.ModeStop) {
				t.Errorf("called %v", e.modes())
			}
			e.runOK(job)
			e.wantState(v.ID, vms.StateTerminated)
			if got := slices.Contains(e.modes(), providers.ModeStop); got != c.stops {
				t.Errorf("the next attempt stopped the instance: %t", got)
			}
		})
	}
}

// A provider that degrades before it is asked for its modes holds the job.
func TestModesHeld(t *testing.T) {
	t.Parallel()
	e := volEnv(t, true)
	e.fake.Modes = noDetach
	v := e.running()
	job := e.terminating(v.ID)
	hang := e.fake.HangOn(providers.ModeList)
	done := make(chan error, 1)
	go func() { done <- e.Run(job) }()
	<-hang.Started
	e.degrade()
	// The list is answered without a result that would have it recover.
	e.fake.FailNext(providers.ModeList, &providers.Error{Provider: "fake", Mode: providers.ModeList, Kind: providers.KindUnsupported,
		Err: providers.ErrUnsupported})
	hang.Release()
	err := <-done
	if name, held := jobs.IsHold(err); !held || name != "fake" {
		t.Errorf("err = %v, want a hold", err)
	}
	if got := e.ending(); slices.Contains(got, providers.ModeVolumeDetach) || slices.Contains(got, providers.ModeStop) {
		t.Errorf("called %v", got)
	}
}

// An instance that is gone lets the terminate, and the cleanup, end though
// the provider can't detach, as it lists or answered a moment ago, and the
// detach fails, also before the provider runs.
func TestFailedDetachFromAGoneInstance(t *testing.T) {
	t.Parallel()
	for _, kind := range []string{vms.KindTerminate, vms.KindCleanup} {
		for _, listed := range []bool{true, false} {
			for _, why := range []providers.Kind{providers.KindExit, providers.KindStart} {
				t.Run(fmt.Sprintf("%s/listed %t/%s", kind, listed, why), func(t *testing.T) {
					t.Parallel()
					e := volEnv(t, true)
					if listed {
						e.fake.Modes = noDetach
					} else {
						e.saidUnsupported(0)
					}
					v := e.running()
					var job jobs.Job
					if kind == vms.KindTerminate {
						job = e.terminating(v.ID)
					} else {
						e.failStop(v)
						job = e.jobsOf(v.ID, kind)[0]
					}
					e.loseInstance(v.ID)
					refused := &providers.Error{Provider: "fake", Mode: providers.ModeVolumeDetach, Kind: why, Err: errors.New("refused")}
					e.fake.FailNext(providers.ModeVolumeDetach, refused, refused, refused)
					if err := e.run(job); err == nil || !strings.Contains(err.Error(), "fake: volume-detach:") {
						t.Fatalf("the first attempt: %v", err)
					}
					if err := e.run(job); err == nil || !strings.Contains(err.Error(), "looking again") {
						t.Fatalf("gone once: %v", err)
					}
					e.clock.Advance(jobs.DeferWait)
					e.runOK(job)
					e.released()
				})
			}
		}
	}
}

// saidUnsupported records that the provider answered a detach unsupported
// ago.
func (e *env) saidUnsupported(ago time.Duration) {
	e.t.Helper()
	e.exec(`INSERT INTO provider_volume_modes (provider, mode, supported, learned_at) VALUES ('fake', 'volume-detach', 0, ?)`,
		e.clock.Now().Add(-ago).UTC())
}

// stateful is a Fake that answers a new state to a detach.
type stateful struct{ *providertest.Fake }

func (s stateful) Call(ctx context.Context, req providers.Request) (providers.Response, error) {
	resp, err := s.Fake.Call(ctx, req)
	if err == nil && req.Mode == providers.ModeVolumeDetach {
		resp.State = providers.StateChange{Set: true, Value: req.State}
	}
	return resp, err
}

// A detach that worked, but whose state couldn't be saved, has the next
// attempt stop the instance before the other volume is detached.
func TestDetachWithoutItsState(t *testing.T) {
	t.Parallel()
	fake := &providertest.Fake{Name: "fake", Volumes: true}
	e := newEnvWith(t, stateful{fake})
	e.fake = fake
	v := e.running()
	e.saidUnsupported(0)
	job := e.terminating(v.ID)
	drop := e.fault("UPDATE ON provider_state", "NEW.resource_key LIKE '%/volume:%'")
	if err := e.run(job); err == nil || !strings.Contains(err.Error(), "storing the state") {
		t.Fatalf("the first attempt: %v", err)
	}
	drop()
	if slices.Contains(e.modes(), providers.ModeStop) {
		t.Error("the first attempt stopped the instance")
	}
	e.runOK(job)
	if !slices.Contains(e.modes(), providers.ModeStop) {
		t.Error("the next attempt didn't stop the instance")
	}
}

// What is known is read again once the provider listed its modes: a detach
// that worked meanwhile counts more than the list, and an answer that ran
// out meanwhile no longer does.
func TestKnownWhileListing(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		ago   time.Duration
		lists []providers.Mode
		owner bool
	}{
		"detached, not listed": {lists: noDetach, owner: true},
		"detached, no modes":   {owner: true},
		"ran out":              {ago: 24*time.Hour - time.Second},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := volEnv(t, false)
			e.fake.Modes = c.lists
			other := e.running()
			_, stop, err := e.svc.Stop(e.ctx, other.ID)
			if err != nil {
				t.Fatal(err)
			}
			e.runOK(stop)
			v := e.running()
			e.saidUnsupported(c.ago)
			job := e.terminating(v.ID)
			hang := e.fake.HangOn(providers.ModeModes)
			done := make(chan error, 1)
			go func() { done <- e.Run(job) }()
			<-hang.Started
			if c.owner {
				_, err = e.svc.DetachVolume(e.ctx, e.volumesOf(other.ID)[vms.VolumeData].ID)
			} else {
				e.clock.Advance(time.Second)
			}
			hang.Release()
			if rerr := <-done; rerr != nil || err != nil {
				t.Fatalf("terminate: %v, detach: %v", rerr, err)
			}
			if !slices.Contains(e.modes(), providers.ModeStop) {
				t.Errorf("didn't stop the instance: %v", e.modes())
			}
		})
	}
}

// An owner's own detach that worked has the next terminate stop the
// instance, whatever the provider lists.
func TestOwnersDetachTeaches(t *testing.T) {
	t.Parallel()
	e := volEnv(t, false)
	e.fake.Modes = noDetach
	v := e.running()
	_, stop, err := e.svc.Stop(e.ctx, v.ID)
	if err != nil {
		t.Fatal(err)
	}
	e.runOK(stop)
	if _, err := e.svc.DetachVolume(e.ctx, e.volumesOf(v.ID)[vms.VolumeData].ID); err != nil {
		t.Fatal(err)
	}
	_, start, err := e.svc.Start(e.ctx, v.ID)
	if err != nil {
		t.Fatal(err)
	}
	e.runOK(start)
	e.runOK(e.terminating(v.ID))
	if !slices.Contains(e.modes(), providers.ModeStop) {
		t.Error("didn't stop the instance")
	}
}

// A provider that detaches though it lists no detach has its instance
// stopped from the next terminate on.
func TestDetachThoughUnlisted(t *testing.T) {
	t.Parallel()
	e := volEnv(t, false)
	e.fake.Modes = noDetach
	for i, stops := range []bool{false, true} {
		v := e.running()
		e.runOK(e.terminating(v.ID))
		if got := slices.Contains(e.modes(), providers.ModeStop); got != stops {
			t.Errorf("terminate %d stopped: %t", i, got)
		}
		if log := e.eventLog(v.ID); strings.Contains(log, "had said that it can't detach volumes; what the server wrote last may be lost") == stops {
			t.Errorf("terminate %d: progress log = %s", i, log)
		}
	}
}

// A provider that lists a detach and answers it unsupported has its
// instance stopped each time, and the terminate goes on.
func TestListedDetachUnsupported(t *testing.T) {
	t.Parallel()
	e := volEnv(t, true)
	e.fake.Modes = withDetach
	for range 2 {
		v := e.running()
		e.runOK(e.terminating(v.ID))
		e.wantState(v.ID, vms.StateTerminated)
		if !slices.Contains(e.modes(), providers.ModeStop) {
			t.Error("didn't stop the instance")
		}
	}
}
