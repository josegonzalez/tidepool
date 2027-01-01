package runs

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/agent"
	"github.com/josegonzalez/tidepool/internal/gateway"
	"github.com/josegonzalez/tidepool/internal/jobrun"
	"github.com/josegonzalez/tidepool/internal/vms"
)

// timedOut waits until the job is timed out, and checks that it was at
// its deadline and no later, and that its server goes.
func (e *env) timedOut(j Job, at time.Time) {
	e.t.Helper()
	j = e.done(j.ID)
	if j.State != StateTimedOut || j.ExitCode != nil || !j.EndedAt.Equal(at) {
		e.t.Errorf("the job ended %s (%s) at %s, want timed_out at %s", j.State, j.Error, j.EndedAt, at)
	}
	if v := e.vm(j.VMID); v.State != vms.StateTerminating {
		e.t.Errorf("the job's server is %s", v.State)
	}
	if n := e.count(`SELECT count(*) FROM audit_events WHERE action = 'job.end' AND target_id = ?`, j.ID); n != 1 {
		e.t.Errorf("%d job.end entries", n)
	}
}

// A running job is timed out at its deadline whatever its server does:
// its owner, who has root there, can keep the agent away but for a
// heartbeat now and then.
func TestDeadlineHoldsWithoutASession(t *testing.T) {
	t.Parallel()
	offline := &gateway.Refusal{Code: gateway.CodeAgentOffline, Message: offlineMsg}
	t.Run("agent offline", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t)
		j, c := e.running(StartRequest{})
		// A second before, the waits for the agent are cut short.
		e.Clock.Advance(j.deadline().Add(-PollInterval / 2).Sub(e.Clock.Now()))
		e.failOpens(offline)
		c.refuse(gateway.CodeAgentOffline, offlineMsg)
		e.timedOut(j, j.deadline())
	})
	t.Run("agent back now and then", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t)
		j, c := e.running(StartRequest{})
		for e.Clock.Now().Before(j.deadline().Add(-20 * time.Minute)) {
			c.write("x")
			c.drop()
			e.failOpens(offline, offline, offline)
			c = e.next()
			e.Clock.Advance(10 * time.Minute)
		}
		// Once the session is dropped the runner waits, and only timedOut
		// moves the clock.
		e.Clock.Advance(j.deadline().Add(-time.Second).Sub(e.Clock.Now()))
		c.drop()
		e.timedOut(j, j.deadline())
	})
	t.Run("sessions fail", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t)
		j, c := e.running(StartRequest{})
		e.Clock.Advance(j.deadline().Add(-12 * time.Second).Sub(e.Clock.Now()))
		e.failOpens(errRoute, errRoute, errRoute)
		c.drop()
		e.timedOut(j, j.deadline())
	})
	t.Run("a session that never opens", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t)
		j, c := e.running(StartRequest{})
		opening := e.hang()
		c.drop()
		e.Clock.Advance(<-e.waits)
		<-opening
		e.Clock.Advance(j.deadline().Sub(e.Clock.Now()))
		e.timedOut(j, j.deadline())
	})
	t.Run("the server can't be read", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t)
		f := &flaky{Servers: e.Service}
		e.svc.o.Servers = f
		j, c := e.running(StartRequest{})
		e.Clock.Advance(j.deadline().Add(-3 * PollInterval).Sub(e.Clock.Now()))
		f.mu.Lock()
		for range 10 {
			f.getErr = append(f.getErr, errors.New("busy"))
		}
		f.mu.Unlock()
		c.drop()
		if j = e.done(j.ID); j.State != StateTimedOut || j.EndedAt.After(j.deadline().Add(PollInterval)) {
			t.Errorf("the job ended %s (%s) at %s", j.State, j.Error, j.EndedAt)
		}
	})
	t.Run("the end can't be saved at first", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t)
		j, c := e.running(StartRequest{})
		e.exec(`CREATE TRIGGER fault BEFORE UPDATE OF outcome ON run_jobs BEGIN SELECT RAISE(ABORT, 'injected'); END`)
		e.Clock.Advance(j.deadline().Add(-time.Second).Sub(e.Clock.Now()))
		c.drop()
		e.until("timing out a job; trying again")
		e.exec(`DROP TRIGGER fault`)
		if j = e.done(j.ID); j.State != StateTimedOut {
			t.Errorf("the job ended as %+v", j)
		}
	})
}

// hang makes the next sessions wait to open until their context ends,
// and returns a channel that is closed once one waits.
func (e *env) hang() <-chan struct{} {
	opening := make(chan struct{})
	e.mu.Lock()
	defer e.mu.Unlock()
	e.opening = opening
	return opening
}

// A cancel ends a session that hangs while it opens, and wins over the
// deadline.
func TestCancelBeforeTheDeadline(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	j, c := e.running(StartRequest{})
	opening := e.hang()
	c.drop()
	e.Clock.Advance(<-e.waits)
	<-opening
	if _, err := e.svc.Cancel(e.Ctx, j.ID); err != nil {
		t.Fatal(err)
	}
	e.next().end("", 0)
	if j = e.done(j.ID); j.State != StateCanceled {
		t.Errorf("the job ended as %+v", j)
	}

	// Both at once, after a restart.
	j, _ = e.running(StartRequest{})
	e.stop()
	e.svc.Wait()
	e.Clock.Advance(j.deadline().Add(time.Hour).Sub(e.Clock.Now()))
	e.exec(`UPDATE run_jobs SET cancel_requested = 1 WHERE id = ?`, j.ID)
	e.svc = e.service()
	e.check(e.svc.Recover(t.Context()))
	e.next().end("", 0)
	if j = e.done(j.ID); j.State != StateCanceled {
		t.Errorf("the job ended as %+v", j)
	}
}

// A control server that was down when a job's time was up looks for the
// command's result for a moment before it times the job out.
func TestLastLook(t *testing.T) {
	t.Parallel()
	ended := func(j Job, at time.Time) string {
		r := jobrun.Result{State: jobrun.StateExited, StartedAt: j.StartedAt, EndedAt: at}
		return signed(j, r)
	}
	offline := &gateway.Refusal{Code: gateway.CodeAgentOffline, Message: offlineMsg}
	for name, c := range map[string]struct {
		// late is when the control server is back, after the deadline.
		late time.Duration
		// opens fail first; answer, when set, answers the session after.
		opens  []error
		answer func(j Job, c *call)
		want   State
		// after is when the job ends, after the control server is back.
		after time.Duration
	}{
		"ended in time": {late: 3 * time.Hour, want: StatePassed,
			answer: func(j Job, c *call) { c.end(ended(j, j.deadline().Add(-time.Second)), 0) }},
		"ended in time, the agent late": {late: time.Hour, opens: []error{offline, offline, offline}, want: StatePassed,
			answer: func(j Job, c *call) { c.end(ended(j, j.StartedAt.Add(time.Minute)), 0) }, after: 3 * PollInterval},
		"ended in time, back just before": {late: -time.Second, opens: []error{offline, offline}, want: StatePassed,
			answer: func(j Job, c *call) { c.end(ended(j, j.StartedAt.Add(time.Minute)), 0) }, after: 2 * PollInterval},
		"ended in time, the agent back after its longest wait": {late: time.Hour, opens: many(offline, int(ReconnectWait/PollInterval)),
			want: StatePassed, answer: func(j Job, c *call) { c.end(ended(j, j.StartedAt.Add(time.Minute)), 0) }, after: ReconnectWait},
		"ended late": {late: time.Hour, want: StateTimedOut,
			answer: func(j Job, c *call) { c.end(ended(j, j.deadline().Add(time.Second)), 0) }},
		"still running":    {late: time.Hour, want: StateTimedOut, answer: func(Job, *call) {}, after: LastLook},
		"agent offline":    {late: time.Hour, opens: many(offline, 64), want: StateTimedOut, after: LastLook},
		"can't be reached": {late: time.Hour, opens: many(errRoute, 9), want: StateTimedOut, after: LastLook},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t)
			j, _ := e.running(StartRequest{})
			e.stop()
			e.svc.Wait()
			e.Clock.Advance(j.deadline().Add(c.late).Sub(e.Clock.Now()))
			back := e.Clock.Now()
			e.failOpens(c.opens...)
			e.svc = e.service()
			e.check(e.svc.Recover(t.Context()))
			if c.answer != nil {
				call := e.next()
				if starts(call) {
					t.Fatalf("the last session runs %q", call.req.Command)
				}
				c.answer(j, call)
				if c.after == LastLook {
					e.Clock.Advance(LastLook)
				}
			}
			j = e.done(j.ID)
			if j.State != c.want || !j.EndedAt.Equal(back.Add(c.after)) || (j.ExitCode != nil) != (c.want == StatePassed) {
				t.Errorf("the job ended %s (%s), exit %v, %s after the control server was back; want %s after %s", j.State, j.Error,
					j.ExitCode, j.EndedAt.Sub(back), c.want, c.after)
			}
			if v := e.vm(j.VMID); v.State != vms.StateTerminating {
				t.Errorf("the job's server is %s", v.State)
			}
		})
	}
}

// A command that was never sent isn't started once its time is up.
func TestLastLookStartsNothing(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	j := e.start(StartRequest{})
	e.failOpens(many(&gateway.Refusal{Code: gateway.CodeAgentOffline, Message: offlineMsg}, 64)...)
	e.boot(j)
	e.until("waiting for its agent")
	e.stop()
	e.svc.Wait()
	j, err := e.svc.get(context.Background(), j.ID)
	e.check(err)
	e.Clock.Advance(j.deadline().Add(time.Hour).Sub(e.Clock.Now()))
	e.mu.Lock()
	e.openErr = nil
	e.mu.Unlock()
	e.svc = e.service()
	back := e.Clock.Now()
	e.check(e.svc.Recover(t.Context()))
	e.timedOut(j, back)
	if n := len(e.calls); n != 0 {
		t.Errorf("%d sessions were opened", n)
	}
}

// A job timed out without a session still has its artifacts read.
func TestDeadlineCollectsArtifacts(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	j, c := e.running(StartRequest{ArtifactPath: "dist"})
	e.Clock.Advance(j.deadline().Add(-time.Second).Sub(e.Clock.Now()))
	c.refuse(gateway.CodeAgentOffline, offlineMsg)
	c = e.next()
	if !c.req.Artifacts {
		t.Fatalf("the session after the deadline runs %q", c.req.Command)
	}
	c.write(oneFile)
	c.end("", 0)
	if j = e.done(j.ID); j.State != StateTimedOut || j.Artifacts.State != ArtifactsCollected {
		t.Errorf("the job ended %s with artifacts %+v", j.State, j.Artifacts)
	}
}

// The tries to read the artifacts of a job that is past its deadline are
// spaced and counted like any other job's.
func TestArtifactTriesPastTheDeadline(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		// left is how long before the deadline end ends the command's
		// session.
		left time.Duration
		end  func(e *env, j Job, c *call)
		want State
	}{
		"a session open at the deadline": {0, func(*env, Job, *call) {}, StateTimedOut},
		"ended just before the deadline": {time.Second, func(_ *env, j Job, c *call) {
			c.end(result(j, jobrun.StateExited, 0), 0)
		}, StatePassed},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t)
			j, call := e.running(StartRequest{ArtifactPath: "dist"})
			e.Clock.Advance(j.deadline().Add(-c.left).Sub(e.Clock.Now()))
			c.end(e, j, call)
			from := e.Clock.Now()
			for i := range MaxAttachFailures {
				call = e.next()
				if !call.req.Artifacts {
					t.Fatalf("session %d runs %q", i+1, call.req.Command)
				}
				call.drop()
			}
			j = e.done(j.ID)
			if took := e.Clock.Now().Sub(from); j.State != c.want || j.Artifacts.State != ArtifactsFailed || took != 195*time.Second {
				t.Errorf("the job ended %s with artifacts %+v after %s", j.State, j.Artifacts, took)
			}
			if n := strings.Count(e.Logs.String(), "reading a job's artifacts; trying again"); n != MaxAttachFailures-1 {
				t.Errorf("%d tries were logged", n)
			}
			if n := len(e.calls); n != 0 {
				t.Errorf("%d more sessions were opened", n)
			}
		})
	}
}

// The last look outlasts the longest wait of an agent that connects
// again.
func TestLastLookOutlastsReconnects(t *testing.T) {
	t.Parallel()
	if ReconnectWait != agent.DefaultBackoff.Max || LastLook <= ReconnectWait {
		t.Errorf("ReconnectWait = %s and LastLook = %s, with an agent that waits up to %s", ReconnectWait, LastLook,
			agent.DefaultBackoff.Max)
	}
}

// A job without a longest runtime has no deadline.
func TestNoDeadline(t *testing.T) {
	t.Parallel()
	if d := (Job{StartedAt: time.Now()}).deadline(); !d.IsZero() {
		t.Errorf("deadline() = %s", d)
	}
	if (&tries{}).expired(time.Now()) {
		t.Error("a job without a deadline is out of time")
	}
}
