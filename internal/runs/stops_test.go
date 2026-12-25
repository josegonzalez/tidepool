package runs

import (
	"context"
	"errors"
	"testing"

	"github.com/josegonzalez/tidepool/internal/gateway"
)

// until advances the clock past the runners' waits until the logs hold
// the text.
func (e *env) until(text string) {
	e.t.Helper()
	found := make(chan error, 1)
	ctx, cancel := context.WithTimeout(e.t.Context(), stuck)
	defer cancel()
	go func() { found <- e.Logs.WaitFor(ctx, text) }()
	for {
		select {
		case d := <-e.waits:
			e.Clock.Advance(d)
		case err := <-found:
			if err != nil {
				e.t.Fatalf("the logs never held %q: %s", text, e.Logs.String())
			}
			return
		}
	}
}

// A service that stops leaves its jobs as they are, for the next one to
// follow: while it waits for an agent, between tries, and while it reads
// artifacts.
func TestStopLeavesJobs(t *testing.T) {
	t.Parallel()
	many := func(err error) []error {
		out := make([]error, 64)
		for i := range out {
			out[i] = err
		}
		return out
	}
	for name, c := range map[string]struct {
		opens []error
		log   string
	}{
		"waiting for the agent": {many(&gateway.Refusal{Code: gateway.CodeAgentOffline, Message: "not connected"}), "waiting for its agent"},
		"between tries":         {many(errors.New("no route"))[:MaxAttachFailures-1], "trying again"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t)
			j := e.start(StartRequest{})
			e.failOpens(c.opens...)
			e.boot(j)
			e.until(c.log)
			e.stop()
			e.svc.Wait()
			if got, err := e.svc.get(context.Background(), j.ID); err != nil || got.State != StateRunning {
				t.Errorf("the job is %+v, %v", got, err)
			}
			select {
			case <-e.svc.Done():
			default:
				t.Error("a stopped service isn't done")
			}
		})
	}
	t.Run("collecting", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t)
		j, c := e.collecting(0)
		e.stop()
		e.svc.Wait()
		c.drop()
		if got, err := e.svc.get(context.Background(), j.ID); err != nil || got.State != StateCollecting {
			t.Errorf("the job is %+v, %v", got, err)
		}
	})
}

// A job that can't be read any more loses its runner, and the sweep says
// what it couldn't do.
func TestStoreGone(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	_, c := e.running(StartRequest{})
	e.exec(`ALTER TABLE run_jobs RENAME TO gone`)
	c.drop()
	e.until("runs: reading a job")
	e.stop()
	e.svc.Wait()

	e.svc = e.service()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		e.svc.Run(ctx)
	}()
	for _, want := range []string{"deleting expired job output", "finding ended jobs' servers", "following the jobs that run"} {
		e.check(e.Logs.WaitFor(t.Context(), want))
	}
	cancel()
	<-done
}
