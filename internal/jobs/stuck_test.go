package jobs

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/store/storetest"
)

func TestStuckAfterFailures(t *testing.T) {
	t.Parallel()
	h := newHarness(t, nil, nil, Options{InitialBackoff: time.Second, MaxBackoff: time.Second})
	errs := make([]error, StuckAfter+1)
	for i := range errs {
		errs[i] = errBoom
	}
	rec := newRecorder(h.clock, errs...)
	h.q.Register("cleanup", rec.handle)
	h.q.Register("limited", rec.handle)
	stuck := make(chan Job, 10)
	h.q.OnStuck(func(_ context.Context, j Job) { stuck <- j })
	j := h.enqueue("cleanup", nil, RetryForever())
	h.run()
	for i := 1; i < StuckAfter; i++ {
		recv(t, rec.calls)
		h.waitFor(0, time.Second)
		if got := h.get(j.ID); !got.StuckAt.IsZero() {
			t.Fatalf("stuck after %d attempts", i)
		}
		h.clock.Advance(time.Second)
	}
	recv(t, rec.calls)
	if got := recv(t, stuck); got.ID != j.ID || got.Attempts != StuckAfter {
		t.Errorf("OnStuck got %+v", got)
	}
	h.waitFor(0, time.Second)
	list, err := h.q.Stuck(t.Context())
	if err != nil || len(list) != 1 || list[0].ID != j.ID || list[0].StuckAt.IsZero() {
		t.Fatalf("Stuck = %+v, %v", list, err)
	}
	// Another failure doesn't tell OnStuck again.
	h.clock.Advance(time.Second)
	recv(t, rec.calls)
	h.waitFor(0, time.Second)
	noRecv(t, stuck)
	// RetryNow runs it at once, keeping its attempts; it succeeds and
	// leaves the list.
	if err := h.q.RetryNow(t.Context(), j.ID); err != nil {
		t.Fatal(err)
	}
	if c := recv(t, rec.calls); c.job.Attempts != StuckAfter+2 {
		t.Errorf("retried attempt = %d", c.job.Attempts)
	}
	h.waitFor(0, testPoll)
	if list, _ := h.q.Stuck(t.Context()); len(list) != 0 {
		t.Errorf("Stuck after success = %+v", list)
	}
	if err := h.q.RetryNow(t.Context(), j.ID); !errors.Is(err, ErrNotStuck) {
		t.Errorf("RetryNow of a succeeded job = %v", err)
	}
	if err := h.q.RetryNow(t.Context(), "nope"); !errors.Is(err, ErrNotFound) {
		t.Errorf("RetryNow of an unknown job = %v", err)
	}
	defer func() {
		if recover() == nil {
			t.Error("OnStuck after Run didn't panic")
		}
	}()
	h.q.OnStuck(func(context.Context, Job) {})
}

func TestStuckPermanent(t *testing.T) {
	t.Parallel()
	h := newHarness(t, nil, nil, Options{})
	rec := newRecorder(h.clock, Permanent(errBoom), Permanent(errBoom))
	h.q.Register("cleanup", rec.handle)
	stuck := make(chan Job, 10)
	h.q.OnStuck(func(_ context.Context, j Job) { stuck <- j })
	j := h.enqueue("cleanup", nil, RetryForever())
	limited := h.enqueue("cleanup", nil, MaxAttempts(1))
	h.run()
	recv(t, rec.calls)
	recv(t, rec.calls)
	if got := recv(t, stuck); got.ID != j.ID || got.State != StateFailed {
		t.Errorf("OnStuck got %+v", got)
	}
	h.waitFor(0, testPoll)
	noRecv(t, stuck)
	list, err := h.q.Stuck(t.Context())
	if err != nil || len(list) != 1 || list[0].ID != j.ID {
		t.Fatalf("Stuck = %+v, %v (a job with attempts isn't a cleanup: %s)", list, err, limited.ID)
	}
	// RetryNow of a failed job retries it from the start.
	if err := h.q.RetryNow(t.Context(), j.ID); err != nil {
		t.Fatal(err)
	}
	if c := recv(t, rec.calls); c.job.Attempts != 1 {
		t.Errorf("retried attempt = %d", c.job.Attempts)
	}
	h.waitFor(0, testPoll)
	if got := h.get(j.ID); got.State != StateSucceeded {
		t.Errorf("job = %+v", got)
	}
	// A dismissed failed job isn't stuck.
	if err := h.q.Dismiss(t.Context(), limited.ID); err != nil {
		t.Fatal(err)
	}
}

func TestStuckByLeaseExpiries(t *testing.T) {
	t.Parallel()
	st := storetest.New(t)
	fake := clock.NewFake(epoch)
	ctx := context.Background()
	crashed := newHarness(t, st, fake, Options{InitialBackoff: time.Second, MaxBackoff: time.Second})
	crashed.q.Register("cleanup", func(context.Context, Job) error { return nil })
	j := crashed.enqueue("cleanup", nil, RetryForever())
	h := newHarness(t, st, fake, Options{InitialBackoff: time.Second, MaxBackoff: time.Second})
	h.q.Register("cleanup", func(context.Context, Job) error { return nil })
	stuck := make(chan Job, 10)
	h.q.OnStuck(func(_ context.Context, j Job) { stuck <- j })
	// Each claim is cut short: the job's lease expires StuckAfter times.
	for i := 0; i < StuckAfter; i++ {
		got, _, err := crashed.q.claim(ctx, ctx, 1)
		if err != nil || len(got) != 1 {
			t.Fatalf("claim %d = %d jobs, %v", i, len(got), err)
		}
		crashed.q.mu.Lock()
		delete(crashed.q.running, j.ID)
		crashed.q.mu.Unlock()
		fake.Advance(DefaultLease + time.Second)
		if _, _, err := h.q.claim(ctx, ctx, 0); err != nil {
			t.Fatal(err)
		}
		fake.Advance(time.Second)
	}
	if got := recv(t, stuck); got.ID != j.ID || got.LeaseExpiries != StuckAfter {
		t.Errorf("OnStuck got %+v", got)
	}
}
