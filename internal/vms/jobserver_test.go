package vms_test

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/activity"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/homesync"
	"github.com/josegonzalez/tidepool/internal/jobs"
	"github.com/josegonzalez/tidepool/internal/quotas"
	"github.com/josegonzalez/tidepool/internal/vms"
	"github.com/josegonzalez/tidepool/internal/vms/vmstest"
)

// A job's server is made as any other, but for its quotas, its volumes
// and its home (§7.31).
func TestCreateJob(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.fake.SetHourlyCents(10)
	get := func(id string) vms.VM {
		t.Helper()
		v, err := e.svc.Get(e.ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	e.template("nethome", networkSpec("fail"))
	e.template("attached", `{"provider": "fake", "image": "img", "size": "small", "regions": ["local"],
		"jobs": {"attach_volumes": true}}`)

	// The job's own rows are written with the server's, or not at all.
	var hooked vms.VM
	var maxRuntime config.Duration
	hook := func(_ *sql.Tx, _ activity.RecordFunc, v vms.VM, set config.TemplateSettings) error {
		hooked, maxRuntime = v, set.Jobs.MaxRuntime
		return nil
	}
	v, job, err := e.svc.CreateJob(e.ctx, e.ada, vms.CreateRequest{Name: "job-one", Template: "nethome"}, hook)
	if err != nil {
		t.Fatal(err)
	}
	if !v.Job || !v.Bare || hooked.ID != v.ID || !hooked.Job || maxRuntime.Std() != 2*time.Hour {
		t.Errorf("CreateJob() = %+v, hook got %+v and %s", v, hooked, maxRuntime.Std())
	}
	if got, err := e.svc.Get(e.ctx, v.ID); err != nil || !got.Job || !got.Bare {
		t.Errorf("Get() = %+v, %v", got, err)
	}
	failing := errors.New("no job")
	_, _, err = e.svc.CreateJob(e.ctx, e.ada, vms.CreateRequest{Name: "job-two", Template: "go-dev"},
		func(*sql.Tx, activity.RecordFunc, vms.VM, config.TemplateSettings) error { return failing })
	if !errors.Is(err, failing) || e.count(`SELECT count(*) FROM vms WHERE name = 'job-two'`) != 0 {
		t.Errorf("a hook that fails: %v", err)
	}

	// Its home is its own disk's, whatever the template's: nothing of the
	// network home is mounted.
	e.runOK(job)
	p, err := e.svc.Plan(e.ctx, v.ID, e.AgentSerial(v.ID))
	if err != nil || p.NetworkHome != nil {
		t.Errorf("the job server's plan mounts %+v, %v", p.NetworkHome, err)
	}
	if err := e.Bootstrap(v.ID); err != nil {
		t.Fatal(err)
	}
	if ts, err := e.svc.TimersOf(e.ctx, get(v.ID)); err != nil {
		t.Errorf("TimersOf() = %+v, %v", ts, err)
	}
	// A template whose jobs attach volumes makes an ordinary home.
	if v, _, err := e.svc.CreateJob(e.ctx, e.ada, vms.CreateRequest{Template: "attached"}, nil); err != nil || !v.Job || v.Bare {
		t.Errorf("CreateJob() with volumes = %+v, %v", v, err)
	}

	// The job quotas are checked, not the server ones.
	e.Config.Quotas.ConcurrentVMs = config.CountQuota{Limit: 1, Action: "block"}
	if _, _, err := e.svc.CreateJob(e.ctx, e.ada, vms.CreateRequest{Template: "go-dev"}, nil); err != nil {
		t.Errorf("a job past the server quota: %v", err)
	}
	e.Config.Quotas.ConcurrentJobs = config.CountQuota{Limit: 0, Action: "block"}
	_, _, err = e.svc.CreateJob(e.ctx, e.ada, vms.CreateRequest{Template: "go-dev"}, nil)
	if qe, ok := errors.AsType[*quotas.ExceededError](err); !ok || qe.Quota.Name != quotas.ConcurrentJobs {
		t.Errorf("a job past the job quota: %v", err)
	}
	// And a job's server doesn't count as a server.
	if _, _, err := e.svc.Create(e.ctx, e.ada, vms.CreateRequest{Template: "go-dev"}); err != nil {
		t.Errorf("a server beside the jobs: %v", err)
	}

	// Kept, it is an ordinary server from then on: its hours so far were
	// a job's.
	e.clock.Advance(time.Hour)
	keep := func(id string) (refused string, err error) {
		err = e.Store.Tx(e.ctx, func(tx *sql.Tx) error {
			refused, err = e.svc.KeepJobTx(e.ctx, tx, func(activity.Entry) error { return nil }, id)
			return err
		})
		return refused, err
	}
	// A server quota of the owner's that one more server would go past
	// refuses the keep, and nothing changes.
	e.Config.Quotas.ConcurrentVMs = config.CountQuota{Limit: 1, Action: "block"}
	if refused, err := keep(v.ID); err != nil || !strings.Contains(refused, "concurrent servers") || !get(v.ID).Job {
		t.Errorf("a keep past the server quota = %q, %v; the server %+v", refused, err, get(v.ID))
	}
	e.Config.Quotas.ConcurrentVMs = config.CountQuota{Limit: 3, Action: "block"}
	if refused, err := keep(v.ID); err != nil || refused != "" {
		t.Fatalf("KeepJobTx() = %q, %v", refused, err)
	}
	if got := get(v.ID); got.Job || got.State != vms.StateRunning {
		t.Errorf("the kept server = %+v", got)
	}
	e.clock.Advance(2 * time.Hour)
	if _, job, err = e.svc.Stop(e.ctx, v.ID); err != nil {
		t.Fatal(err)
	}
	e.runOK(job)
	if c := e.cents(`SELECT sum(estimate_cents) FROM cost_ledger WHERE vm_id = ? AND job = 1`, v.ID); c != 10 {
		t.Errorf("%v cents as a job, want 10", c)
	}
	if c := e.cents(`SELECT sum(estimate_cents) FROM cost_ledger WHERE vm_id = ? AND job = 0`, v.ID); c != 20 {
		t.Errorf("%v cents as a server, want 20", c)
	}
	// A server that isn't a job's, or isn't there, isn't kept.
	for _, id := range []string{"nope", v.ID} {
		if _, err := keep(id); !errors.Is(err, vms.ErrNotFound) {
			t.Errorf("KeepJobTx(%s) = %v", id, err)
		}
	}
}

// A job's server that is being terminated, or was, can't be kept, and no
// quota is asked about it.
func TestKeepJobServerThatGoes(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	v, job, err := e.svc.CreateJob(e.ctx, e.ada, vms.CreateRequest{Template: "go-dev"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	e.runOK(job)
	e.Config.Quotas.ConcurrentVMs = config.CountQuota{Limit: 0, Action: "block"}
	if _, job, err = e.svc.TerminateFor(e.ctx, v.ID, "test"); err != nil {
		t.Fatal(err)
	}
	for _, want := range []vms.State{vms.StateTerminating, vms.StateTerminated} {
		if want == vms.StateTerminated {
			e.runOK(job)
		}
		var refused string
		err := e.Store.Tx(e.ctx, func(tx *sql.Tx) (err error) {
			refused, err = e.svc.KeepJobTx(e.ctx, tx, func(activity.Entry) error { return nil }, v.ID)
			return err
		})
		got, gerr := e.svc.Get(e.ctx, v.ID)
		if gerr != nil || got.State != want {
			t.Fatalf("the server is %s, %v, want %s", got.State, gerr, want)
		}
		if !errors.Is(err, vms.ErrNotFound) || refused != "" || !got.Job {
			t.Errorf("%s: KeepJobTx() = %q, %v; still a job's %v", want, refused, err, got.Job)
		}
	}
}

// jobWriter makes a running job's server that holds its owner's sync home,
// whose pushes fail; the job is in state.
func (e *syncEnv) jobWriter(state string) vms.VM {
	e.t.Helper()
	v := e.written(e.jobServer(state))
	if !v.Job {
		e.t.Fatalf("the server = %+v", v)
	}
	e.failPushes()
	return v
}

// jobBootstrapping is jobWriter for a server that restored the home and
// still bootstraps.
func (e *syncEnv) jobBootstrapping(state string) vms.VM {
	e.t.Helper()
	v := e.jobServer(state)
	e.lease(v.ID, true)
	if _, err := e.syncOp(v.ID, homesync.OpRestore, e.t.TempDir()); err != nil {
		e.t.Fatal(err)
	}
	e.wantState(v.ID, vms.StateBootstrapping)
	e.failPushes()
	return v
}

// jobServer makes the bootstrapping server, with its owner's sync home, of
// a job in state.
func (e *syncEnv) jobServer(state string) vms.VM {
	e.t.Helper()
	tpl := e.template("synced-jobs", strings.TrimSuffix(syncSpec, "}")+`, "jobs": {"attach_volumes": true}}`)
	v, job, err := e.svc.CreateJob(e.ctx, e.ada, vms.CreateRequest{Template: tpl.ID}, nil)
	if err != nil {
		e.t.Fatal(err)
	}
	e.runOK(job)
	e.exec(`INSERT INTO run_jobs (id, seq, user_id, vm_id, template_id, command, max_runtime_seconds, token, state, created_at)
		VALUES ('job', 1, ?, ?, ?, 'make', 60, 't', ?, ?)`, vmstest.Ada, v.ID, tpl.ID, state, e.clock.Now())
	return v
}

// putBack runs a terminate whose pushes fail until the server comes back.
func (e *syncEnv) putBack(job jobs.Job, err error) {
	e.t.Helper()
	if err != nil {
		e.t.Fatal(err)
	}
	if err := e.run(job); err == nil {
		e.t.Fatal("the first attempt finished")
	}
	e.clock.Advance(vms.FinalPushLimit + time.Second)
	e.runOK(job)
}

// The server of a job that ended comes back from a terminate that
// couldn't push its home as an ordinary one: it counts toward its owner's
// quotas and caps, which don't hold it back, and says why it is there.
func TestJobServerPutBack(t *testing.T) {
	t.Parallel()
	byOwner := func(e *syncEnv, id string) (vms.VM, jobs.Job, error) { return e.svc.Terminate(e.ctx, id) }
	for name, c := range map[string]struct {
		server    func(e *syncEnv, state string) vms.VM
		terminate func(e *syncEnv, id string) (vms.VM, jobs.Job, error)
		want      vms.State
	}{
		"by its owner":                      {(*syncEnv).jobWriter, byOwner, vms.StateRunning},
		"by its owner, while it bootstraps": {(*syncEnv).jobBootstrapping, byOwner, vms.StateBootstrapping},
		"by the system": {(*syncEnv).jobWriter, func(e *syncEnv, id string) (vms.VM, jobs.Job, error) {
			return e.svc.TerminateJob(e.ctx, id, "job_errored")
		}, vms.StateStopped},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newSyncEnv(t)
			v := c.server(e, "errored")
			var told []string
			e.svc.SetRefresh(func(_ context.Context, id string) error { told = append(told, e.plan(id).Run); return nil })
			run := e.plan(v.ID).Run
			e.Config.Quotas.ConcurrentVMs = config.CountQuota{Limit: 1, Action: "block"}
			_, job, err := c.terminate(e, v.ID)
			e.putBack(job, err)
			e.wantState(v.ID, c.want)
			got, _ := e.svc.Get(e.ctx, v.ID)
			if got.Job {
				t.Error("it is still a job's")
			}
			if st, _ := e.svc.SyncStatusOf(e.ctx, got); !strings.Contains(st.Attention, "its job ended, so it is an ordinary server of yours now") {
				t.Errorf("attention = %q", st.Attention)
			} else if strings.Contains(st.Attention, "server quotas once you start it") != (c.want == vms.StateStopped) {
				t.Errorf("attention of a %s server = %q", c.want, st.Attention)
			}
			// A bootstrapping one's agent hears of a new run, which pushes
			// what the server holds rather than restore over it.
			if p := e.plan(v.ID); c.want != vms.StateBootstrapping {
				if len(told) != 0 {
					t.Errorf("the agent was told of %q", told)
				}
			} else if !p.Bootstrap || p.Run == run || !slices.Equal(told, []string{p.Run}) || !e.unpushed() {
				t.Errorf("the agent was told of %q; the plan's run is %q, was %q; unpushed %v", told, p.Run, run, e.unpushed())
			}
			if !strings.Contains(e.eventLog(v.ID), "put back after its job ended") {
				t.Errorf("events: %s", e.eventLog(v.ID))
			}
			// A cap stops it while it runs, as any server.
			var capped []string
			e.Quotas.OnStop(func(_ context.Context, id string) error { capped = append(capped, id); return nil })
			e.Config.Quotas.VMHours = config.AmountQuota{Limit: 0, Action: "stop"}
			if _, err := e.Quotas.Sweep(e.ctx); err != nil || slices.Contains(capped, v.ID) != (c.want != vms.StateStopped) {
				t.Errorf("the cap stopped %q, %v", capped, err)
			}
			e.Config.Quotas.VMHours = config.AmountQuota{Limit: config.Unlimited}
			// Nothing takes it for a job's any more.
			if _, _, err := e.svc.TerminateJob(e.ctx, v.ID, "job_errored"); err != nil {
				t.Errorf("TerminateJob() = %v", err)
			}
			e.wantState(v.ID, c.want)
			_, _, err = e.svc.Create(e.ctx, e.ada, vms.CreateRequest{Template: "go-dev"})
			if full := errors.As(err, new(*quotas.ExceededError)); full != (c.want != vms.StateStopped) {
				t.Errorf("another server beside it: %v", err)
			}
		})
	}
}

// One whose job still runs stays the job's, which terminates it again as
// it ends.
func TestJobServerPutBackWhileItsJobRuns(t *testing.T) {
	t.Parallel()
	e := newSyncEnv(t)
	v := e.jobWriter("running")
	_, job, err := e.svc.Terminate(e.ctx, v.ID)
	e.putBack(job, err)
	e.wantState(v.ID, vms.StateRunning)
	if got, _ := e.svc.Get(e.ctx, v.ID); !got.Job {
		t.Error("it isn't the job's any more")
	}
}

// Starting the stopped server of a job that ended makes it an ordinary
// one, within its owner's quotas.
func TestStartAJobServer(t *testing.T) {
	t.Parallel()
	e := newSyncEnv(t)
	v := e.jobWriter("errored")
	e.stopUnpushed(v.ID)
	e.Config.Quotas.ConcurrentVMs = config.CountQuota{Limit: 0, Action: "block"}
	if _, _, err := e.svc.Start(e.ctx, v.ID); !errors.As(err, new(*quotas.ExceededError)) {
		t.Errorf("a start past the quota = %v", err)
	}
	if got, _ := e.svc.Get(e.ctx, v.ID); !got.Job || got.State != vms.StateStopped {
		t.Errorf("after a refused start: %+v", got)
	}
	e.Config.Quotas.ConcurrentVMs = config.CountQuota{Limit: 1, Action: "block"}
	started, _, err := e.svc.Start(e.ctx, v.ID)
	if err != nil || started.Job {
		t.Fatalf("Start() = %+v, %v", started, err)
	}
	if got, _ := e.svc.Get(e.ctx, v.ID); got.Job || got.State != vms.StateBootstrapping {
		t.Errorf("the started server = %+v", got)
	}
	if _, _, err := e.svc.Create(e.ctx, e.ada, vms.CreateRequest{Template: "go-dev"}); !errors.As(err, new(*quotas.ExceededError)) {
		t.Errorf("another server beside it: %v", err)
	}
}
