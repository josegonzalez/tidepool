package runs

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/activity"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/jobrun"
	"github.com/josegonzalez/tidepool/internal/jobs"
	"github.com/josegonzalez/tidepool/internal/recording/archive"
	"github.com/josegonzalez/tidepool/internal/vms"
	"github.com/josegonzalez/tidepool/internal/vms/vmstest"
)

// flaky is servers whose next calls fail.
type flaky struct {
	Servers
	mu                    sync.Mutex
	getErr, termErr, keep []error
}

func take(mu *sync.Mutex, errs *[]error) error {
	mu.Lock()
	defer mu.Unlock()
	if len(*errs) == 0 {
		return nil
	}
	err := (*errs)[0]
	*errs = (*errs)[1:]
	return err
}

func (f *flaky) Get(ctx context.Context, id string) (vms.VM, error) {
	if err := take(&f.mu, &f.getErr); err != nil {
		return vms.VM{}, err
	}
	return f.Servers.Get(ctx, id)
}

func (f *flaky) TerminateJob(ctx context.Context, id, reason string) (vms.VM, jobs.Job, error) {
	if err := take(&f.mu, &f.termErr); err != nil {
		return vms.VM{}, jobs.Job{}, err
	}
	return f.Servers.TerminateJob(ctx, id, reason)
}

func (f *flaky) KeepJobTx(ctx context.Context, tx *sql.Tx, record activity.RecordFunc, id string) (string, error) {
	if err := take(&f.mu, &f.keep); err != nil {
		return "", err
	}
	return f.Servers.KeepJobTx(ctx, tx, record, id)
}

// Servers that fail for a moment don't fail the job.
func TestServerCallsFail(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	f := &flaky{Servers: e.Service, getErr: []error{errors.New("busy")}, termErr: []error{errors.New("busy")},
		keep: []error{errors.New("busy")}}
	e.svc.o.Servers = f
	j, c := e.running(StartRequest{})
	c.end(result(j, jobrun.StateExited, 0), 0)
	if j = e.done(j.ID); j.State != StatePassed {
		t.Errorf("the job ended as %+v", j)
	}
	// The terminate that failed is logged, and done again by the sweep.
	if !strings.Contains(e.Logs.String(), "terminating a job's server") || e.vm(j.VMID).State != vms.StateRunning {
		t.Errorf("the server is %s; logs: %s", e.vm(j.VMID).State, e.Logs.String())
	}
	e.svc.reap(t.Context())
	if v := e.vm(j.VMID); v.State != vms.StateTerminating {
		t.Errorf("after the sweep the server is %s", v.State)
	}
	// A keep that fails leaves the job as it was, with its server a
	// job's: the end is tried again, and then keeps it.
	j, c = e.running(StartRequest{KeepOnFailure: true})
	c.end(result(j, jobrun.StateExited, 1), 0)
	e.check(e.Logs.WaitFor(t.Context(), "trying again"))
	if got, _ := e.svc.get(t.Context(), j.ID); got.State != StateRunning || !e.vm(j.VMID).Job {
		t.Errorf("after a keep that failed the job is %+v", got)
	}
	e.next().end(result(j, jobrun.StateExited, 1), 0)
	if j = e.done(j.ID); j.State != StateFailed || !j.ServerKept || e.vm(j.VMID).Job || e.vm(j.VMID).State != vms.StateRunning {
		t.Errorf("the job ended as %+v, its server %+v", j, e.vm(j.VMID))
	}
}

// A job whose runner is gone, as after a restart, is still canceled.
func TestCancelWithoutARunner(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	j := e.start(StartRequest{})
	e.svc = e.service()
	if _, err := e.svc.Cancel(e.Ctx, j.ID); err != nil {
		t.Fatal(err)
	}
	if j = e.done(j.ID); j.State != StateCanceled {
		t.Errorf("the job ended as %+v", j)
	}
	// A service that stopped starts no runners.
	other := e.start(StartRequest{})
	e.stop()
	e.svc.Wait()
	e.svc.spawn(other.ID)
	e.svc.mu.Lock()
	n := len(e.svc.runners)
	e.svc.mu.Unlock()
	if n != 0 {
		t.Errorf("%d runners after the service stopped", n)
	}
}

// The job's files can't be written, or its user can't be read.
func TestFilesAndUsersFail(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	// The jobs' folder is a file.
	e.check(os.WriteFile(filepath.Join(e.Config.Storage.DataDir, Dir), nil, 0o600))
	j := e.start(StartRequest{})
	e.boot(j)
	if j = e.done(j.ID); j.State != StateErrored || !strings.Contains(j.Error, "couldn't be followed") {
		t.Errorf("the job ended as %+v", j)
	}
	e.check(os.Remove(filepath.Join(e.Config.Storage.DataDir, Dir)))

	// The output is a folder.
	j = e.start(StartRequest{})
	e.check(os.MkdirAll(filepath.Join(e.svc.dir(j.ID), outputName), 0o700))
	if _, err := e.svc.ReadOutput(j.ID, 0, 10); err == nil {
		t.Error("ReadOutput of a folder is no error")
	}
	e.boot(j)
	if j = e.done(j.ID); j.State != StateErrored {
		t.Errorf("the job ended as %+v", j)
	}

	// The artifacts can't be written where a folder is.
	j, c := e.running(StartRequest{ArtifactPath: "dist"})
	e.check(os.MkdirAll(filepath.Join(e.svc.dir(j.ID), artifactsName, "x"), 0o700))
	c.end(result(j, jobrun.StateExited, 0), 0)
	e.next()
	if j = e.done(j.ID); j.State != StatePassed || j.Artifacts.State != ArtifactsFailed {
		t.Errorf("the job ended as %+v", j)
	}

	// The user is gone.
	j = e.start(StartRequest{})
	e.exec(`UPDATE run_jobs SET user_id = 'gone' WHERE id = ?`, j.ID)
	e.boot(j)
	if j = e.done(j.ID); j.State != StateErrored || !strings.Contains(j.Error, "reading the job's user") {
		t.Errorf("the job ended as %+v", j)
	}
}

func TestReadFailures(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	for _, c := range []struct {
		name, break_ string
		call         func(e *env, j Job) error
	}{
		{"get", `ALTER TABLE run_jobs RENAME TO gone`, func(e *env, j Job) error { _, err := e.svc.Get(ctx, j.ID); return err }},
		{"sessions", `ALTER TABLE sessions RENAME TO gone`, func(e *env, j Job) error { _, err := e.svc.Get(ctx, j.ID); return err }},
		{"list", `ALTER TABLE run_jobs RENAME TO gone`, func(e *env, _ Job) error { _, err := e.svc.List(ctx, Filter{}); return err }},
		{"recover", `ALTER TABLE run_jobs RENAME TO gone`, func(e *env, _ Job) error { return e.svc.Recover(ctx) }},
		{"cancel user", `ALTER TABLE run_jobs RENAME TO gone`, func(e *env, _ Job) error {
			_, err := e.svc.CancelUser(ctx, vmstest.Bob)
			return err
		}},
		{"files", `ALTER TABLE run_job_files RENAME TO gone`, func(e *env, j Job) error { _, err := e.svc.Files(ctx, j.ID); return err }},
		{"sweep", `ALTER TABLE run_jobs RENAME TO gone`, func(e *env, _ Job) error { _, err := e.svc.Sweep(ctx); return err }},
		{"start", `CREATE TRIGGER fault BEFORE INSERT ON run_jobs BEGIN SELECT RAISE(ABORT, 'injected'); END`, func(e *env, _ Job) error {
			_, err := e.svc.Start(e.Ctx, bob, StartRequest{Command: "true"})
			return err
		}},
		{"start audit", `CREATE TRIGGER fault BEFORE INSERT ON audit_events BEGIN SELECT RAISE(ABORT, 'injected'); END`,
			func(e *env, _ Job) error {
				_, err := e.svc.Start(e.Ctx, bob, StartRequest{Command: "true"})
				return err
			}},
		{"cancel", `CREATE TRIGGER fault BEFORE UPDATE ON run_jobs BEGIN SELECT RAISE(ABORT, 'injected'); END`, func(e *env, j Job) error {
			_, err := e.svc.Cancel(e.Ctx, j.ID)
			return err
		}},
		{"cancel user's job", `CREATE TRIGGER fault BEFORE UPDATE ON run_jobs BEGIN SELECT RAISE(ABORT, 'injected'); END`,
			func(e *env, _ Job) error {
				_, err := e.svc.CancelUser(ctx, vmstest.Bob)
				return err
			}},
		{"download audit", `CREATE TRIGGER fault BEFORE INSERT ON audit_events BEGIN SELECT RAISE(ABORT, 'injected'); END`,
			func(e *env, j Job) error { return e.svc.AuditDownload(e.Ctx, j) }},
		{"artifacts", `ALTER TABLE run_jobs RENAME TO gone`, func(e *env, j Job) error {
			_, _, err := e.svc.OpenArtifacts(ctx, j.ID)
			return err
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t)
			j := e.start(StartRequest{})
			// The runner is out of the way of the fault.
			e.stop()
			e.svc.Wait()
			e.exec(c.break_)
			if err := c.call(e, j); err == nil {
				t.Error("no error")
			}
		})
	}
}

// Writes that fail while a job runs are logged, and leave the job for
// the next runner.
func TestWriteFailures(t *testing.T) {
	t.Parallel()
	t.Run("end", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t)
		j, c := e.running(StartRequest{})
		e.exec(`CREATE TRIGGER fault BEFORE INSERT ON audit_events BEGIN SELECT RAISE(ABORT, 'injected'); END`)
		c.end(result(j, jobrun.StateExited, 0), 0)
		e.check(e.Logs.WaitFor(t.Context(), "trying again"))
		if got, _ := e.svc.get(t.Context(), j.ID); got.State != StateRunning || got.outcome != StatePassed {
			t.Errorf("the job is %+v", got)
		}
		// The runner follows the job again, and its server's runner
		// reports the same end.
		e.exec(`DROP TRIGGER fault`)
		e.next().end(result(j, jobrun.StateExited, 0), 0)
		if j = e.done(j.ID); j.State != StatePassed {
			t.Errorf("the job ended as %+v", j)
		}
	})
	t.Run("artifacts", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t)
		j, c := e.running(StartRequest{ArtifactPath: "dist"})
		e.exec(`ALTER TABLE run_job_files RENAME TO gone`)
		c.end(result(j, jobrun.StateExited, 0), 0)
		c = e.next()
		c.write(string(tarOf(map[string]string{"app": "x"}, "app")))
		c.end("", 0)
		if j = e.done(j.ID); j.State != StatePassed || j.Artifacts.State != ArtifactsNone ||
			!strings.Contains(e.Logs.String(), "recording a job's artifacts") {
			t.Errorf("the job ended as %+v", j)
		}
		// The sweep's deletes fail too, and say so.
		e.Clock.Advance(31 * 24 * time.Hour)
		if _, err := e.svc.Sweep(t.Context()); err == nil {
			t.Error("Sweep without the files table is no error")
		}
	})
	t.Run("output", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t)
		j, c := e.running(StartRequest{})
		e.exec(`CREATE TRIGGER fault BEFORE UPDATE OF output_bytes ON run_jobs BEGIN SELECT RAISE(ABORT, 'injected'); END`)
		c.write("x")
		c.end(result(j, jobrun.StateExited, 0), 0)
		e.check(e.Logs.WaitFor(t.Context(), "trying again"))
		e.exec(`DROP TRIGGER fault`)
		e.next().end(result(j, jobrun.StateExited, 0), 0)
		if j = e.done(j.ID); j.State != StatePassed {
			t.Errorf("the job ended as %+v", j)
		}
	})
}

func TestNewDefaults(t *testing.T) {
	t.Parallel()
	s := New(t.Context(), Options{Config: func() *config.Config { return config.Default() }})
	if s.clock == nil || s.log == nil || s.o.Executable != Executable {
		t.Errorf("New() = %+v", s)
	}
	if _, err := s.archive(); !errors.Is(err, archive.ErrNoBackend) {
		t.Errorf("archive() = %v", err)
	}
}

// The server of a job that ended isn't terminated any more once it is an
// ordinary one, as when it came back with a home it couldn't push.
func TestReapLeavesOrdinaryServers(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	f := &flaky{Servers: e.Service, termErr: []error{errors.New("busy")}}
	e.svc.o.Servers = f
	j, c := e.running(StartRequest{})
	c.end(result(j, jobrun.StateExited, 0), 0)
	j = e.done(j.ID)
	_, err := e.Store.DB().Exec(`UPDATE vms SET is_job = 0 WHERE id = ?`, j.VMID)
	e.check(err)
	e.svc.reap(t.Context())
	// Nor when it became one after it was listed.
	e.svc.terminate(t.Context(), j.VMID, string(j.State))
	if v := e.vm(j.VMID); v.State != vms.StateRunning {
		t.Errorf("the server is %s", v.State)
	}
}
