package vms_test

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/homesync"
	"github.com/josegonzalez/tidepool/internal/vms"
)

// TestStopSaysItEndedARun: a run of the owner's dotfiles, and a refresh
// of the secrets, that is under way as the server stops ends in the
// progress log, with the reason, before the server's new state: the
// agent's own word of it comes too late to count.
func TestStopSaysItEndedARun(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		do   func(e *env, id string) error
		why  string
	}{
		{"stop", func(e *env, id string) error { _, _, err := e.svc.Stop(e.ctx, id); return err }, "the server is stopping"},
		{"terminate", func(e *env, id string) error { _, _, err := e.svc.Terminate(e.ctx, id); return err }, "the server is terminating"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t)
			agent := &dotAgent{answer: vms.DotfilesStarted}
			e.DotfilesRun, e.SecretsRefresh = agent.run, agent.run
			v := e.running()
			run, err := e.svc.RunDotfiles(e.ctx, v.ID)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := e.svc.RefreshSecrets(e.ctx, v.ID); err != nil {
				t.Fatal(err)
			}
			if err := tc.do(e, v.ID); err != nil {
				t.Fatal(err)
			}
			if err := e.svc.ReportDotfiles(e.ctx, v.ID, vms.DotfilesReport{Run: run.EventID, Status: vms.StatusFailed, Detail: "late"}); err != nil {
				t.Fatal(err)
			}
			evs, err := e.svc.Events(t.Context(), v.ID)
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, ev := range evs {
				if ev.ID > run.EventID && (ev.Kind == "state" || ev.Status == vms.StatusFailed) {
					got = append(got, ev.Step+": "+ev.Detail)
				}
			}
			want := []string{vms.StepDotfiles + ": the dotfiles run was ended: " + tc.why,
				vms.StepSecrets + ": the secrets weren't refreshed: " + tc.why}
			if len(got) < 3 || !slices.Equal(got[:2], want) {
				t.Errorf("lines = %q", got)
			}
			// Only a run under way is said to have ended.
			if n := e.count(`SELECT count(*) FROM vm_events WHERE vm_id = ? AND detail LIKE '%ended: the server%'`, v.ID); n != 1 {
				t.Errorf("%d lines of an ended run", n)
			}
		})
	}
}

// TestSyncTerminateBackToBootstrapping: a server that was bootstrapping
// as a terminate whose push kept failing began goes back to it with a run
// of its own, whose restore pushes the changes the server holds instead
// of writing the stored home over them.
func TestSyncTerminateBackToBootstrapping(t *testing.T) {
	t.Parallel()
	e := newSyncEnv(t)
	v := e.server()
	first := e.plan(v.ID).Run
	e.lease(v.ID, true)
	if _, err := e.syncOp(v.ID, homesync.OpRestore, t.TempDir()); err != nil {
		t.Fatal(err)
	}
	e.SyncPush = func(context.Context, string) error { return errors.New("network down") }
	_, job, err := e.svc.Terminate(e.ctx, v.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.run(job); err == nil {
		t.Fatal("the first push succeeded")
	}
	e.clock.Advance(vms.FinalPushLimit + time.Second)
	// The agent is told at once, and reads a plan that names the run.
	told := ""
	e.svc.SetRefresh(func(_ context.Context, id string) error {
		if p := e.plan(id); id == v.ID && p.Bootstrap {
			told = p.Run
		}
		return errors.New("no tunnel")
	})
	e.runOK(job)
	e.wantState(v.ID, vms.StateBootstrapping)
	if p := e.plan(v.ID); told == "" || told != p.Run {
		t.Errorf("the agent was told of the run %q, not %q", told, p.Run)
	}
	if p := e.plan(v.ID); !p.Bootstrap || p.Run == "" || p.Run == first {
		t.Errorf("the plan's run = %q, was %q", p.Run, first)
	}
	if l := e.lease(v.ID, true); l.Role != vms.SyncWriter || !l.Ready || !l.Unpushed {
		t.Errorf("lease = %+v", l)
	}
}

// TestStopRunLineFaults: a stop whose line of a run it ends can't be
// written doesn't happen, and leaves the run as it was. A server that
// failed says so.
func TestStopRunLineFaults(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	agent := &dotAgent{answer: vms.DotfilesStarted}
	e.DotfilesRun, e.SecretsRefresh = agent.run, agent.run
	v := e.running()
	if _, err := e.svc.RunDotfiles(e.ctx, v.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.RefreshSecrets(e.ctx, v.ID); err != nil {
		t.Fatal(err)
	}
	for _, step := range []string{vms.StepDotfiles, vms.StepSecrets} {
		drop := e.fault("INSERT ON vm_events", "NEW.step = '"+step+"'")
		if _, _, err := e.svc.Stop(e.ctx, v.ID); err == nil {
			t.Errorf("a stop whose %s line can't be written", step)
		}
		drop()
	}
	e.wantState(v.ID, vms.StateRunning)
	if n := e.count(`SELECT count(*) FROM vms WHERE id = ? AND dotfiles_run_at IS NOT NULL AND secrets_refresh_at IS NOT NULL`, v.ID); n != 1 {
		t.Error("a stop that failed ended the runs")
	}
}

// TestStopSaysNothingOfARunLongOver: a run or a refresh whose end never
// came, as the agent restarted during it, isn't said to have ended with a
// stop that comes when it is long over.
func TestStopSaysNothingOfARunLongOver(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name  string
		after time.Duration
		want  []string
	}{
		{"under way", 3 * time.Minute, []string{vms.StepDotfiles, vms.StepSecrets}},
		{"the refresh over", 5 * time.Minute, []string{vms.StepDotfiles}},
		{"both over", 13 * time.Minute, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t)
			agent := &dotAgent{answer: vms.DotfilesStarted}
			e.DotfilesRun, e.SecretsRefresh = agent.run, agent.run
			v := e.running()
			run, err := e.svc.RunDotfiles(e.ctx, v.ID)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := e.svc.RefreshSecrets(e.ctx, v.ID); err != nil {
				t.Fatal(err)
			}
			e.clock.Advance(tc.after)
			if _, _, err := e.svc.Stop(e.ctx, v.ID); err != nil {
				t.Fatal(err)
			}
			evs, err := e.svc.Events(t.Context(), v.ID)
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, ev := range evs {
				if ev.ID > run.EventID && ev.Status == vms.StatusFailed {
					got = append(got, ev.Step)
				}
			}
			if !slices.Equal(got, tc.want) {
				t.Errorf("ended = %q, want %q", got, tc.want)
			}
		})
	}
}
