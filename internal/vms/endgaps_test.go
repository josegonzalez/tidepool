package vms_test

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/exectest"
	"github.com/josegonzalez/tidepool/internal/jobs"
	"github.com/josegonzalez/tidepool/internal/providers"
	"github.com/josegonzalez/tidepool/internal/providers/providertest"
	"github.com/josegonzalez/tidepool/internal/vms"
)

// byVolume is a Fake that detaches a volume by its id alone, whatever
// instance the request names, as a cloud's API does.
type byVolume struct{ *providertest.Fake }

func (p byVolume) Call(ctx context.Context, req providers.Request) (providers.Response, error) {
	if req.Mode == providers.ModeVolumeDetach {
		if v, _ := p.Volume(req.Volume.ID); v.Instance != "" {
			req.InstanceID = v.Instance
		}
	}
	return p.Fake.Call(ctx, req)
}

// recv returns what ch gets, and fails the test when it gets nothing in
// half a minute.
func recv[T any](t *testing.T, ch <-chan T, what string) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(30 * time.Second):
		t.Fatalf("no end of %s", what)
	}
	panic("unreachable")
}

// An owner's detach that ends while the terminate is at the provider frees
// the volume for another server. The terminate doesn't take it off that
// one, be it attached there or about to be.
func TestTerminateLeavesAMovedVolume(t *testing.T) {
	t.Parallel()
	for _, attaching := range []bool{false, true} {
		t.Run(map[bool]string{false: "attached", true: "attaching"}[attaching], func(t *testing.T) {
			t.Parallel()
			fake := &providertest.Fake{Name: "fake", Volumes: true}
			e := newEnvWith(t, byVolume{fake})
			e.fake = fake
			other, _ := e.detachedData()
			v := e.stopped()
			data := e.volumesOf(v.ID)[vms.VolumeData]
			ctx, cancel := context.WithCancel(e.ctx)
			defer cancel() // lets a held call go when the test fails
			detached, attached := make(chan error, 1), make(chan error, 1)
			h := fake.HangOn(providers.ModeVolumeDetach)
			go func() {
				_, err := e.svc.DetachVolume(ctx, data.ID)
				detached <- err
			}()
			recv(t, h.Started, "the wait for the owner's detach")
			job := e.terminating(v.ID)
			err := e.during(job, providers.ModeStatus, func() {
				h.Release()
				if err := recv(t, detached, "the owner's detach"); err != nil {
					t.Errorf("the owner's detach = %v", err)
				}
				if attaching {
					h = fake.HangOn(providers.ModeVolumeAttach)
				}
				go func() {
					_, err := e.svc.AttachVolume(ctx, data.ID, other.ID)
					attached <- err
				}()
				if attaching {
					recv(t, h.Started, "the wait for the attach")
					// The terminate meets the attach, or its end.
					go h.Release()
					return
				}
				if err := recv(t, attached, "the attach"); err != nil {
					t.Errorf("attach to the other server = %v", err)
				}
			})
			if err != nil {
				t.Fatalf("terminate = %v", err)
			}
			if attaching {
				if err := recv(t, attached, "the attach"); err != nil {
					t.Errorf("attach to the other server = %v", err)
				}
			}
			e.wantState(v.ID, vms.StateTerminated)
			if fv, _ := fake.Volume(data.ProviderVolumeID); fv.Instance != other.InstanceID {
				t.Errorf("the provider has the volume on %q, want the other server's %s", fv.Instance, other.InstanceID)
			}
			if got := e.volumesOf(other.ID)[vms.VolumeData]; got.ID != data.ID || got.State != vms.VolumeAttached {
				t.Errorf("the other server's volume = %+v", got)
			}
		})
	}
}

// secondDetach is a byVolume that says when the volume with the id volume is
// asked to be detached a second time.
type secondDetach struct {
	byVolume
	volume string
	calls  atomic.Int32
	second chan struct{}
}

func (p *secondDetach) Call(ctx context.Context, req providers.Request) (providers.Response, error) {
	if req.Mode == providers.ModeVolumeDetach && req.Volume.ID == p.volume && p.calls.Add(1) == 2 {
		close(p.second)
	}
	return p.byVolume.Call(ctx, req)
}

// pausedFailure is a provider's error that holds up the request it failed
// from when recorded says that the failure is recorded until resume closes.
type pausedFailure struct {
	recorded       func() bool
	paused, resume chan struct{}
	once           sync.Once
}

func (p *pausedFailure) Error() string { return "the first detach failed" }

// Is is asked on the request's way out, after the failure was recorded.
func (p *pausedFailure) Is(error) bool {
	if p.recorded() {
		p.once.Do(func() {
			close(p.paused)
			select {
			case <-p.resume:
			case <-time.After(30 * time.Second):
			}
		})
	}
	return false
}

// An owner's detach that is done at the provider but not recorded yet keeps
// the terminate from starting its own, during which a create could take the
// volume. The terminate goes on once the owner's ended, however it did.
func TestTerminateWaitsForTheOwnersDetach(t *testing.T) {
	t.Parallel()
	const waiting = "waiting for the owner's detach of a volume to end"
	for name, c := range map[string]struct {
		// taken has a new server take the volume before the terminate goes on,
		// and retried has the detach be a second one, which began before the
		// request of a first that failed returned.
		taken, retried, cancelled, unrecorded, restarted bool
		// detaches is how many the provider is asked for in the end.
		detaches int32
	}{
		"taken":      {taken: true, detaches: 1},
		"retried":    {taken: true, retried: true, detaches: 1},
		"failed":     {cancelled: true, detaches: 2},
		"unrecorded": {unrecorded: true, detaches: 2},
		"restarted":  {unrecorded: true, restarted: true, detaches: 2},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			fake := &providertest.Fake{Name: "fake", Volumes: true}
			p := &secondDetach{byVolume: byVolume{fake}, second: make(chan struct{})}
			e := newEnvWith(t, p)
			e.fake = fake
			e.stopped() // has the home
			first, data := e.detachedData()
			e.terminated(first.ID)
			v, _ := e.detachedData()
			if _, err := e.svc.AttachVolume(e.ctx, data.ID, v.ID); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(e.ctx)
			defer cancel() // lets a held call go when the test fails
			returns := func() {}
			if c.retried {
				failure := &pausedFailure{paused: make(chan struct{}), resume: make(chan struct{}), recorded: func() bool {
					vol, err := e.svc.GetVolume(e.ctx, data.ID)
					return err == nil && vol.Error != ""
				}}
				resume := sync.OnceFunc(func() { close(failure.resume) })
				defer resume()
				fake.FailNext(providers.ModeVolumeDetach, failure)
				failed := make(chan error, 1)
				go func() {
					_, err := e.svc.DetachVolume(ctx, data.ID)
					failed <- err
				}()
				recv(t, failure.paused, "the wait for the failed detach")
				returns = func() {
					resume()
					if err := recv(t, failed, "the failed detach"); err == nil {
						t.Error("the first detach worked")
					}
				}
			}
			p.volume = data.ProviderVolumeID
			owner, detached := fake.HangOn(providers.ModeVolumeDetach), make(chan error, 1)
			go func() {
				_, err := e.svc.DetachVolume(ctx, data.ID)
				detached <- err
			}()
			recv(t, owner.Started, "the wait for the owner's detach")
			returns()
			// One that is refused meanwhile doesn't end the first.
			if _, err := e.svc.DetachVolume(ctx, data.ID); !errors.Is(err, vms.ErrVolumeState) {
				t.Errorf("a second detach = %v", err)
			}
			job := e.terminating(v.ID)
			drop := func() {}
			if c.unrecorded {
				drop = e.fault("UPDATE OF state ON volumes", "NEW.state = 'available'")
			}
			status, ended, got := fake.HangOn(providers.ModeStatus), make(chan error, 1), error(nil)
			ask := sync.OnceFunc(status.Release)
			defer ask() // also when the test fails
			go func() { ended <- e.run(job) }()
			recv(t, status.Started, "the wait for the terminate's status")
			// The owner's detach can't be recorded while this has the
			// database's writer.
			if err := e.st.Tx(e.ctx, func(*sql.Tx) error {
				if c.cancelled {
					cancel()
				} else {
					owner.Release()
				}
				ask()
				select {
				case got = <-ended:
				case <-p.second:
					return errors.New("the terminate asked for a second detach")
				case <-time.After(30 * time.Second):
					return errors.New("the terminate didn't answer")
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			if got == nil || !strings.Contains(got.Error(), waiting) {
				t.Fatalf("terminate during the owner's detach = %v", got)
			}
			if err := recv(t, detached, "the owner's detach"); (err != nil) != (c.cancelled || c.unrecorded) {
				t.Errorf("the owner's detach = %v", err)
			}
			drop()
			if c.restarted {
				if err := e.svc.RecoverVolumes(e.ctx); err != nil {
					t.Fatal(err)
				}
			}
			var next vms.VM
			if c.taken {
				var create jobs.Job
				next, create = e.create(vms.CreateRequest{Name: first.Name})
				e.runOK(create)
				next, _ = e.svc.Get(e.ctx, next.ID)
			}
			e.runOK(job)
			e.wantState(v.ID, vms.StateTerminated)
			if n := p.calls.Load(); n != c.detaches {
				t.Errorf("%d detaches of the volume, want %d", n, c.detaches)
			}
			if fv, _ := fake.Volume(p.volume); fv.Instance != next.InstanceID {
				t.Errorf("the provider has the volume on %q, want %q", fv.Instance, next.InstanceID)
			}
			if name == "unrecorded" {
				// Nobody gets it before the next start puts it right.
				if vol, _ := e.svc.GetVolume(e.ctx, data.ID); vol.State != vms.VolumeDetaching {
					t.Errorf("the volume after the terminate = %+v", vol)
				}
				if err := e.svc.RecoverVolumes(e.ctx); err != nil {
					t.Fatal(err)
				}
			}
			want := vms.VolumeAvailable
			if next.ID != "" {
				want = vms.VolumeAttached
			}
			if vol, _ := e.svc.GetVolume(e.ctx, data.ID); vol.State != want || vol.AttachedVMID != next.ID {
				t.Errorf("the volume in the end = %+v, want it %s", vol, want)
			}
		})
	}
}

// perProvider has an own Fake for each provider, by id.
type perProvider map[string]*providertest.Fake

func (p perProvider) Call(ctx context.Context, req providers.Request) (providers.Response, error) {
	return p[req.ProviderID].Call(ctx, req)
}

// hiddenEnv is an env with a server of a database provider, own, that the
// configuration file then declares another provider of the same name over.
func hiddenEnv(t *testing.T) (e *env, v vms.VM, own, declared *providertest.Fake) {
	t.Helper()
	own, declared = &providertest.Fake{Name: "aws", Volumes: true}, &providertest.Fake{Name: "aws", Volumes: true}
	fakes := perProvider{"config:fake": {Name: "fake", Volumes: true}, "DBAWS": own, "config:aws": declared}
	e = newEnvWith(t, fakes)
	e.fake = own
	(*e.cfg).Storage.DataDir = t.TempDir()
	e.databaseProvider("DBAWS", "aws")
	tpl := e.template("onaws", `{"provider": "aws", "image": "x", "size": "small", "regions": ["local"]}`)
	v, job := e.create(vms.CreateRequest{Template: tpl.ID, Name: "web"})
	e.runOK(job)
	v, _ = e.svc.Get(e.ctx, v.ID)
	(*e.cfg).Providers = append((*e.cfg).Providers, config.Provider{Name: "AWS", Type: config.ProviderTypeScript,
		Script: config.ProviderScript{Path: "/aws.sh"}})
	return e, v, own, declared
}

// The state of a server whose provider a declared one of the same name
// hides stays when the server ends: it was the declared one that was asked,
// so the state may be all that leads to the instance.
func TestHiddenProviderKeepsItsState(t *testing.T) {
	t.Parallel()
	e, v, _, _ := hiddenEnv(t)
	job := e.terminating(v.ID)
	e.foundGone(job)
	e.runOK(job)
	e.wantState(v.ID, vms.StateTerminated)
	if n := e.count(`SELECT count(*) FROM provider_state WHERE resource_key = 'DBAWS/vm:' || ?`, v.ID); n != 1 {
		t.Errorf("%d states of the server left, want 1", n)
	}
}

// needsState is a Fake that says nothing of an instance's state as it
// destroys it, and answers no call for one it isn't handed the state of.
type needsState struct{ *providertest.Fake }

func (p needsState) Call(ctx context.Context, req providers.Request) (providers.Response, error) {
	ends := req.Mode == providers.ModeDestroy || req.Mode == providers.ModeStatus
	if ends && len(req.State) == 0 {
		return providers.Response{}, &providers.Error{Provider: "fake", Mode: req.Mode, Kind: providers.KindExit, Err: errors.New("no state for the instance")}
	}
	resp, err := p.Fake.Call(ctx, req)
	if ends {
		resp.State = providers.StateChange{}
	}
	return resp, err
}

// A job that ends a server and fails as it records the end keeps the
// provider's state, which the next attempt needs, and deletes it with the
// end.
func TestStateIsKeptToTheEnd(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		volumes     bool
		job         func(e *env) jobs.Job
		event, when string
	}{
		"terminate": {false, func(e *env) jobs.Job { return e.terminating(e.running().ID) }, "UPDATE OF state ON vms", "NEW.state = 'terminated'"},
		"claim": {true, func(e *env) jobs.Job {
			_, job := e.claimed()
			return job
		}, "UPDATE OF instance_id ON vms", "NEW.instance_id IS NULL"},
		"cleanup": {false, func(e *env) jobs.Job {
			v := e.running()
			e.failStop(v)
			return e.jobsOf(v.ID, vms.KindCleanup)[0]
		}, "UPDATE OF instance_id ON vms", "NEW.instance_id IS NULL"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			fake := &providertest.Fake{Name: "fake", Volumes: c.volumes, NoAttach: c.volumes}
			e := newEnvWith(t, needsState{fake})
			e.fake = fake
			job := c.job(e)
			drop := e.fault(c.event, c.when)
			if err := e.run(job); err == nil || !strings.Contains(err.Error(), "injected") {
				t.Fatalf("with the database failing = %v", err)
			}
			drop()
			if err := e.run(job); err != nil {
				t.Errorf("the next attempt = %v", err)
			}
			if n := e.count(`SELECT count(*) FROM provider_state WHERE resource_key LIKE '%/vm:%'`); n != 0 {
				t.Errorf("%d states left", n)
			}
		})
	}
}

// databaseProvider records a provider of the database with the id and name.
func (e *env) databaseProvider(id, name string) {
	e.t.Helper()
	dir := providers.ScriptDir((*e.cfg).Storage.DataDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		e.t.Fatal(err)
	}
	exectest.Write(e.t, filepath.Join(dir, "p.sh"), "#!/bin/sh\n")
	now := e.clock.Now().UTC()
	e.exec(`INSERT INTO providers (id, name, type, script_path, timeout, env, created_at, updated_at) VALUES (?, ?, 'script', 'p.sh', 0, '', ?, ?)`,
		id, name, now, now)
}

// A provider of the database can't be deleted while a server, a volume or a
// snapshot needs it, hidden or not, and the refusal names them.
func TestDeleteOfANeededProvider(t *testing.T) {
	t.Parallel()
	e, v, own, _ := hiddenEnv(t)
	own.Snapshots = true
	declared := (*e.cfg).Providers
	vols := e.volumesOf(v.ID)
	// The snapshot is taken by its own provider.
	(*e.cfg).Providers = declared[:1]
	n := e.snapshot(vols[vms.VolumeData].ID)
	needs := func(when string, want providers.Needs) {
		t.Helper()
		for name, list := range map[string]config.Providers{"hidden": declared, "not hidden": declared[:1]} {
			(*e.cfg).Providers = list
			err := e.Providers.Delete(e.ctx, "DBAWS")
			ue, ok := errors.AsType[*providers.InUseError](err)
			if !ok || !reflect.DeepEqual(ue.Needs, want) || ue.Hidden != (name == "hidden") {
				t.Errorf("%s, %s: delete = %v, want %+v", when, name, err, want)
			}
		}
		// Its own calls reach it from here.
		(*e.cfg).Providers = declared[:1]
	}
	home, data := "ada/home in local ("+vols[vms.VolumeHome].ID+")", "ada/web in local ("+vols[vms.VolumeData].ID+")"
	both := []string{home, data}
	slices.SortFunc(both, func(a, b string) int { return strings.Compare(a[strings.Index(a, "("):], b[strings.Index(b, "("):]) })
	snap := "ada/" + n.ID
	needs("running", providers.Needs{Servers: []string{"ada/web"}, Volumes: both, Snapshots: []string{snap}})
	// What it can't delete still needs it while the server has it.
	e.exec(`UPDATE volumes SET error = ? WHERE id = ?`, vms.ErrorDeleteUnsupported, vols[vms.VolumeData].ID)
	needs("undeletable but attached", providers.Needs{Servers: []string{"ada/web"}, Volumes: both, Snapshots: []string{snap}})
	e.exec(`UPDATE volumes SET error = NULL`)
	e.terminated(v.ID)
	needs("terminated", providers.Needs{Volumes: both, Snapshots: []string{snap}})

	// The provider can't delete the data volume and the snapshot: they no
	// longer need it, but do again while a delete is tried once more.
	e.without(providers.ModeVolumeDelete)
	e.without(providers.ModeSnapshotDelete)
	deletes := func() {
		t.Helper()
		if _, err := e.svc.DeleteSnapshot(e.ctx, n.ID); err != nil {
			t.Fatal(err)
		}
		if _, err := e.svc.DeleteVolume(e.ctx, vols[vms.VolumeData].ID); err != nil {
			t.Fatal(err)
		}
	}
	deletes()
	needs("asked to delete", providers.Needs{Volumes: both, Snapshots: []string{snap}})
	e.runKind(vms.KindSnapshotDelete)
	e.runKind(vms.KindVolumeDelete)
	needs("undeletable", providers.Needs{Volumes: []string{home}, Left: []string{"snapshot " + snap, "volume " + data}})
	deletes()
	needs("asked again", providers.Needs{Volumes: both, Snapshots: []string{snap}})
	e.without(providers.ModeVolumeDelete)
	e.without(providers.ModeSnapshotDelete)
	e.runKind(vms.KindSnapshotDelete)
	e.runKind(vms.KindVolumeDelete)
	if _, err := e.svc.DeleteVolume(e.ctx, vols[vms.VolumeHome].ID); err != nil {
		t.Fatal(err)
	}
	e.runKind(vms.KindVolumeDelete)
	// A read that fails isn't an empty answer.
	e.exec(`ALTER TABLE snapshots RENAME TO away`)
	if err := e.Providers.Delete(e.ctx, "DBAWS"); err == nil || !strings.Contains(err.Error(), "what needs a provider") {
		t.Errorf("delete without an answer = %v", err)
	}
	e.exec(`ALTER TABLE away RENAME TO snapshots`)
	if err := e.Providers.Delete(e.ctx, "DBAWS"); err != nil {
		t.Errorf("delete with only what it can't delete = %v", err)
	}
}

// What can't be read, in a row or after one, is an error and not the end.
func TestNeedingProviderReadFails(t *testing.T) {
	t.Parallel()
	e := newEnvKnown(t)
	e.exec(`INSERT INTO jobs (id, kind, state, payload, max_attempts, next_run_at, created_at, updated_at)
		VALUES ('j', ?, 'pending', '{"provider_id": "P"}', 0, 0, 0, 0)`, vms.KindInstanceDestroy)
	if _, err := vms.NeedingProvider(e.ctx, e.st.DB(), "P"); err == nil || !strings.Contains(err.Error(), "reading what needs a provider") {
		t.Errorf("a row that can't be read = %v", err)
	}
	// The second row fails as it is made, after the first was read.
	e.exec(`UPDATE jobs SET payload = '{"provider_id": "P", "instance_id": "i-1"}'`)
	if n, err := vms.NeedingProvider(e.ctx, failing{e.st.DB()}, "P"); err == nil || !strings.Contains(err.Error(), "reading what needs a provider") {
		t.Errorf("rows that end early = %+v, %v", n, err)
	}
}

// failing is a Querier whose rows fail after the query's own.
type failing struct{ providers.Querier }

func (f failing) QueryContext(ctx context.Context, q string, args ...any) (*sql.Rows, error) {
	return f.Querier.QueryContext(ctx, `SELECT 'server', 'ada/a', 0, '' UNION ALL SELECT 'server', abs(-9223372036854775807 - 1), 0, ''`)
}

// A provider of the database that is deleted after a create, a refill of a
// warm pool or an adoption looked it up gets no server.
func TestNoServerAtADeletedProvider(t *testing.T) {
	t.Parallel()
	const gone = "the template's provider doesn't exist"
	for name, c := range map[string]struct {
		// trigger is the write in the operation after its lookup that
		// deletes the provider.
		spec, trigger string
		run           func(e *env, tpl string) error
		servers       int
	}{
		"create": {trigger: "INSERT ON activity_events", run: func(e *env, tpl string) error {
			(*e.cfg).Quotas.ConcurrentVMs = config.CountQuota{Limit: 0, Action: "warn"}
			_, _, err := e.svc.Create(e.ctx, e.ada, vms.CreateRequest{Template: tpl})
			return err
		}},
		// The pool's second server.
		"pool": {spec: `, "pool": {"mode": "fixed", "size": 2}`, trigger: "INSERT ON jobs", run: func(e *env, _ string) error {
			return e.svc.Refill(e.ctx)
		}, servers: 1},
		"adopt": {run: func(e *env, tpl string) error {
			_, err := e.svc.Adopt(e.ctx, vms.AdoptRequest{ProviderID: "DBAWS", InstanceID: "i-9", Owner: "ada", Template: tpl, Name: "back",
				Guard: func(ctx context.Context, tx *sql.Tx) error {
					_, err := tx.ExecContext(ctx, `DELETE FROM providers`)
					return err
				}})
			return err
		}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newEnvWith(t, nil)
			(*e.cfg).Storage.DataDir = t.TempDir()
			e.databaseProvider("DBAWS", "aws")
			tpl := e.template("onaws", `{"provider": "aws", "image": "x", "regions": ["local"]`+c.spec+`}`)
			if c.trigger != "" {
				e.exec(`CREATE TRIGGER race AFTER ` + c.trigger + ` BEGIN DELETE FROM providers; END`)
			}
			if err := c.run(e, tpl.ID); err == nil || !strings.Contains(err.Error(), gone) {
				t.Errorf("error = %v, want %s", err, gone)
			}
			if n := e.count(`SELECT count(*) FROM vms`); n != c.servers {
				t.Errorf("%d servers, want %d", n, c.servers)
			}
		})
	}
}

// A claimed server that was stopped before its claim job ran has its
// volumes at no instance: they aren't moved until its next start attaches
// them.
func TestVolumesStayDuringAClaim(t *testing.T) {
	t.Parallel()
	e := volEnv(t, false)
	// The claim takes the data volume of an earlier server of its name.
	first, job := e.create(vms.CreateRequest{Name: "quick"})
	e.runOK(job)
	e.terminated(first.ID)
	v, claim := e.claimed()
	_, stop, err := e.svc.Stop(e.ctx, v.ID)
	if err != nil {
		t.Fatal(err)
	}
	e.runOK(claim)
	e.runOK(stop)
	data := e.volumesOf(v.ID)[vms.VolumeData]
	const says = "the volumes of quick are attached when it starts; start it first"
	if _, err := e.svc.DetachVolume(e.ctx, data.ID); err == nil || !strings.Contains(err.Error(), says) {
		t.Errorf("detach = %v", err)
	}
	// Nor is one attached to it.
	e.exec(`UPDATE volumes SET attached_vm_id = NULL, state = 'available' WHERE id = ?`, data.ID)
	if _, err := e.svc.AttachVolume(e.ctx, data.ID, v.ID); err == nil || !strings.Contains(err.Error(), says) {
		t.Errorf("attach = %v", err)
	}
	if fv, _ := e.fake.Volume(data.ProviderVolumeID); fv.Instance != "" {
		t.Errorf("the volume is at %s", fv.Instance)
	}
}

// A provider that the configuration file no longer declares holds a
// terminate up, which says what to do, and goes on once it is back.
func TestTerminateWithoutItsDeclaredProvider(t *testing.T) {
	t.Parallel()
	e := newEnvKnown(t)
	v := e.running()
	job := e.terminating(v.ID)
	declared := (*e.cfg).Providers
	(*e.cfg).Providers = nil
	if err := e.run(job); err == nil || !strings.Contains(err.Error(), "no longer declares the provider fake; declare it again") {
		t.Errorf("without its provider = %v", err)
	}
	e.wantState(v.ID, vms.StateTerminating)
	(*e.cfg).Providers = declared
	e.runOK(job)
	e.wantState(v.ID, vms.StateTerminated)
}

// What a provider said it can't delete stays when the provider is deleted.
// A user who asks for a change to it, or a restore of it, is told why it
// can't be, and no job is queued that could never end.
func TestNothingIsAskedOfADeletedProvider(t *testing.T) {
	t.Parallel()
	e, v, own, _ := hiddenEnv(t)
	(*e.cfg).Providers = (*e.cfg).Providers[:1]
	own.Snapshots = true
	vols := e.volumesOf(v.ID)
	home, data := vols[vms.VolumeHome].ID, vols[vms.VolumeData].ID
	n := e.snapshot(data)
	e.terminated(v.ID)
	if err := e.tpls.Delete(e.ctx, v.TemplateID); err != nil {
		t.Fatal(err)
	}
	e.without(providers.ModeSnapshotDelete)
	if _, err := e.svc.DeleteSnapshot(e.ctx, n.ID); err != nil {
		t.Fatal(err)
	}
	e.runKind(vms.KindSnapshotDelete)
	for _, id := range []string{home, data} {
		e.without(providers.ModeVolumeDelete)
		if _, err := e.svc.DeleteVolume(e.ctx, id); err != nil {
			t.Fatal(err)
		}
		e.runKind(vms.KindVolumeDelete)
	}
	if err := e.Providers.Delete(e.ctx, v.ProviderID); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		what string
		run  func() error
	}{
		"restore": {"snapshot", func() error {
			_, err := e.svc.RestoreSnapshot(e.ctx, n.ID, vms.RestoreRequest{Name: "other"})
			return err
		}},
		"snapshot":        {"volume", func() error { _, err := e.svc.TakeSnapshot(e.ctx, data); return err }},
		"snapshot delete": {"snapshot", func() error { _, err := e.svc.DeleteSnapshot(e.ctx, n.ID); return err }},
		"volume delete":   {"volume", func() error { _, err := e.svc.DeleteVolume(e.ctx, home); return err }},
	} {
		err := c.run()
		if !errors.Is(err, vms.ErrVolumeState) || !strings.Contains(err.Error(), "the provider of the "+c.what+" was deleted") {
			t.Errorf("%s = %v", name, err)
		}
	}
	if jobs := e.count(`SELECT count(*) FROM jobs WHERE state = 'pending'`); jobs != 0 {
		t.Errorf("%d jobs queued", jobs)
	}
	// A read that fails isn't a provider that is gone.
	e.exec(`ALTER TABLE providers RENAME TO away`)
	if _, err := e.svc.DeleteVolume(e.ctx, home); err == nil || !strings.Contains(err.Error(), "looking for a provider") {
		t.Errorf("without an answer = %v", err)
	}
}
