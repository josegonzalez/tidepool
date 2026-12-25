package quotas_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/quotas"
	"github.com/josegonzalez/tidepool/internal/vms"
	"github.com/josegonzalez/tidepool/internal/vms/vmstest"
)

// job creates a running job server for bob.
func (e *env) job() (vms.VM, error) {
	v, job, err := e.Service.CreateJob(e.Ctx, e.creator(vmstest.Bob, "bob"), vms.CreateRequest{}, nil)
	if err == nil {
		e.RunOK(job)
		e.check(e.Bootstrap(v.ID))
	}
	return v, err
}

// A job's server counts toward the job quotas, and a job-hours cap with
// the stop action has the user's jobs canceled (§7.31).
func TestJobQuotas(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	var stopped []string
	e.Quotas.OnStopJobs(func(_ context.Context, user string) (int, error) {
		stopped = append(stopped, user)
		return 1, errors.New("one couldn't be canceled")
	})
	e.Quotas.OnStop(func(context.Context, string) error {
		t.Error("a job-hours cap stopped a server")
		return nil
	})
	e.set(quotas.SubjectUser, vmstest.Bob, quotas.JobHours, "2", quotas.ActionStop)
	e.running("a")
	_, err := e.job()
	e.check(err)
	e.Clock.Advance(108 * time.Minute)
	if u := e.usage(vmstest.Bob); !near(u.JobHours, 1.8) || !near(u.VMHours, 1.8) || u.ConcurrentVMs != 1 {
		t.Errorf("usage = %+v", u)
	}
	v, err := e.job()
	e.check(err)
	if len(v.Warnings) != 1 || !strings.Contains(v.Warnings[0], "1.8 of your 2 job hours this month (past 80%)") {
		t.Errorf("warnings past warn_at = %q", v.Warnings)
	}
	e.Clock.Advance(6 * time.Minute)
	_, err = e.job()
	qe, ok := errors.AsType[*quotas.ExceededError](err)
	if !ok || qe.Quota.Name != quotas.JobHours || qe.Message() != "you have used 2 of your 2 job hours this month" {
		t.Fatalf("a job past the job hours cap: %v", err)
	}
	// A server isn't refused by it.
	e.running("b")
	if n, err := e.Quotas.Sweep(context.Background()); err != nil || n != 0 || len(stopped) != 1 || stopped[0] != vmstest.Bob {
		t.Errorf("Sweep() = %d, %v; jobs stopped for %v", n, err, stopped)
	}

	// Concurrent jobs count the jobs, and a warn quota warns.
	e.set(quotas.SubjectUser, vmstest.Bob, quotas.JobHours, "unlimited", "")
	e.set(quotas.SubjectUser, vmstest.Bob, quotas.ConcurrentJobs, "1", quotas.ActionWarn)
	e.exec(`INSERT INTO run_jobs (id, seq, user_id, vm_id, template_id, command, max_runtime_seconds, token, state, created_at)
		VALUES ('j1', 1, ?, 'v', 't', 'true', 60, 'k', 'running', ?), ('j2', 2, ?, 'v', 't', 'true', 60, 'k', 'passed', ?)`,
		vmstest.Bob, vmstest.Start, vmstest.Bob, vmstest.Start)
	if u := e.usage(vmstest.Bob); u.ConcurrentJobs != 1 {
		t.Errorf("concurrent jobs = %d", u.ConcurrentJobs)
	}
	v, err = e.job()
	e.check(err)
	if len(v.Warnings) != 1 || !strings.Contains(v.Warnings[0], "concurrent jobs") {
		t.Errorf("warnings past a warn quota = %q", v.Warnings)
	}
	// A page explains the warning after the fact, leaving the job out.
	if warns, err := e.Quotas.ExplainJob(e.Ctx, vmstest.Bob, "v"); err != nil || len(warns) != 0 {
		t.Errorf("ExplainJob() without the job = %q, %v", warns, err)
	}
	if warns, err := e.Quotas.ExplainJob(e.Ctx, vmstest.Bob, ""); err != nil || len(warns) != 1 || !strings.Contains(warns[0], "concurrent jobs") {
		t.Errorf("ExplainJob() = %q, %v", warns, err)
	}
	e.set(quotas.SubjectUser, vmstest.Bob, quotas.ConcurrentJobs, "1", quotas.ActionBlock)
	_, err = e.job()
	if qe, ok := errors.AsType[*quotas.ExceededError](err); !ok ||
		qe.Message() != "you have 1 of your 1 concurrent jobs running or starting; wait for one to end, or cancel one" {
		t.Errorf("a job past the concurrent jobs quota: %v", err)
	}
}
