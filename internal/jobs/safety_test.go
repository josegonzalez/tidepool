package jobs

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/store/storetest"
)

// handlerUntilCancelled reports each start and returns the context's
// cause once it ends.
func handlerUntilCancelled(started chan<- Job) Handler {
	return func(ctx context.Context, job Job) error {
		started <- job
		<-ctx.Done()
		return context.Cause(ctx)
	}
}

func TestFailingRenewalsGiveUpTheJob(t *testing.T) {
	t.Parallel()
	st := storetest.New(t)
	fake := clock.NewFake(epoch)
	lease := 30 * time.Second

	owner := newHarness(t, st, fake, Options{Workers: 1, Lease: lease})
	started := make(chan Job, 1)
	owner.q.Register("k", handlerUntilCancelled(started))
	j := owner.enqueue("k", nil)
	owner.run()
	recv(t, started)

	other := newHarness(t, st, fake, Options{Lease: lease})
	stolen := make(chan Job, 1)
	other.q.Register("k", func(_ context.Context, job Job) error { stolen <- job; return nil })
	other.run()
	other.waitFor(0, lease)

	// Renewals fail; results still write.
	if _, err := st.DB().Exec(`CREATE TRIGGER no_renewals BEFORE UPDATE OF lease_expires_at ON jobs
		WHEN NEW.lease_expires_at IS NOT NULL BEGIN SELECT RAISE(ABORT, 'no renewals'); END`); err != nil {
		t.Fatal(err)
	}
	fake.Advance(lease / 3)
	owner.waitLog("jobs: renewing lease", 1)
	owner.blockUntil(4)
	// With one interval of the lease left, the owner gives the job up
	// before the lease expires.
	fake.Advance(lease / 3)
	owner.waitLog("renewing lease keeps failing", 1)
	owner.waitFor(0, 0)
	got := owner.get(j.ID)
	if got.State != StatePending || got.Error != errLeaseLost.Error() || got.Attempts != 1 ||
		!got.RunAt.Equal(epoch.Add(20*time.Second+DefaultInitialBackoff)) {
		t.Errorf("job = %+v, want pending after the given-up attempt", got)
	}
	noRecv(t, stolen)
}

func TestAttemptTimeout(t *testing.T) {
	t.Parallel()
	h := newHarness(t, nil, nil, Options{Lease: 10 * time.Minute})
	started := make(chan Job, 2)
	h.q.Register("k", handlerUntilCancelled(started), AttemptTimeout(time.Minute))
	j := h.enqueue("k", nil)
	h.run()
	recv(t, started)
	h.clock.Advance(time.Minute)
	h.waitFor(0, DefaultInitialBackoff)
	got := h.get(j.ID)
	if got.State != StatePending || got.Error != "jobs: the attempt timed out after 1m0s" {
		t.Errorf("job = %+v, want pending after a timeout", got)
	}
}

func TestDefaultAttemptTimeout(t *testing.T) {
	t.Parallel()
	h := newHarness(t, nil, nil, Options{})
	h.q.Register("k", func(context.Context, Job) error { return nil })
	if got := h.q.handlers["k"].timeout; got != DefaultAttemptTimeout || DefaultAttemptTimeout != 30*time.Minute {
		t.Errorf("timeout = %v, want 30m", got)
	}
}

func TestConcurrencyCap(t *testing.T) {
	t.Parallel()
	h := newHarness(t, nil, nil, Options{Workers: 4})
	slow, fast := newBlocking(), newBlocking()
	h.q.Register("slow", slow.handle, Concurrency(1))
	h.q.Register("fast", fast.handle)
	for range 3 {
		h.enqueue("slow", nil)
	}
	for range 2 {
		h.enqueue("fast", nil)
	}
	h.run()
	recv(t, slow.started)
	recv(t, fast.started)
	recv(t, fast.started)
	h.waitFor(3, 0)
	noRecv(t, slow.started)
	slow.release <- nil
	recv(t, slow.started)
	noRecv(t, slow.started)
	slow.release <- nil
	recv(t, slow.started)
	slow.release <- nil
	fast.release <- nil
	fast.release <- nil
	h.waitFor(0, testPoll)
}

func TestRegisterOptionPanics(t *testing.T) {
	t.Parallel()
	for name, f := range map[string]func(){
		"AttemptTimeout": func() { AttemptTimeout(0) },
		"Concurrency":    func() { Concurrency(0) },
	} {
		func() {
			defer func() {
				if r := recover(); r == nil {
					t.Errorf("%s(0) did not panic", name)
				}
			}()
			f()
		}()
	}
}

func TestShutdownHardBound(t *testing.T) {
	t.Parallel()
	h := newHarness(t, nil, nil, Options{Workers: 1, ShutdownTimeout: 7 * time.Second})
	started := make(chan struct{})
	release := make(chan struct{})
	h.q.Register("k", func(context.Context, Job) error {
		close(started)
		<-release // ignores its context
		return nil
	})
	h.enqueue("k", nil)
	stop := h.run()
	<-started
	stopped := make(chan struct{})
	go func() { stop(); close(stopped) }()
	h.waitFor(1, 7*time.Second)
	h.clock.Advance(7 * time.Second)
	h.waitFor(1, 7*time.Second)
	noRecv(t, stopped)
	h.clock.Advance(7 * time.Second)
	recv(t, stopped)
	h.wantLog("did not return after cancellation")
	close(release)
}

func TestRetryForeverLeaseExpiry(t *testing.T) {
	t.Parallel()
	st := storetest.New(t)
	fake := clock.NewFake(epoch)
	ctx := context.Background()
	crashed := newHarness(t, st, fake, Options{})
	crashed.q.Register("cleanup", func(context.Context, Job) error { return nil })
	j := crashed.enqueue("cleanup", nil, RetryForever())
	if got, _, err := crashed.q.claim(ctx, ctx, 1); err != nil || len(got) != 1 {
		t.Fatalf("claim = %d, %v", len(got), err)
	}

	h := newHarness(t, st, fake, Options{})
	rec := newRecorder(fake)
	h.q.Register("cleanup", rec.handle)
	h.run()
	h.waitFor(0, DefaultLease)
	fake.Advance(DefaultLease)
	// Back to pending after its backoff, without running at once.
	h.waitFor(0, DefaultInitialBackoff)
	got := h.get(j.ID)
	if got.State != StatePending || got.Error != leaseExpiredMsg || got.LeaseExpiries != 1 ||
		!got.RunAt.Equal(epoch.Add(DefaultLease+DefaultInitialBackoff)) {
		t.Errorf("job after its lease expired = %+v", got)
	}
	noRecv(t, rec.calls)
	fake.Advance(DefaultInitialBackoff)
	if c := recv(t, rec.calls); c.job.Attempts != 2 || c.job.LeaseExpiries != 1 {
		t.Errorf("rerun = %+v", c.job)
	}
	h.waitFor(0, testPoll)
	if got := h.get(j.ID); got.State != StateSucceeded || got.LeaseExpiries != 0 {
		t.Errorf("job = %+v", got)
	}
}

func TestCancelBetweenClaimAndStart(t *testing.T) {
	t.Parallel()
	h := newHarness(t, nil, nil, Options{})
	ctx := context.Background()
	called := make(chan Job, 1)
	h.q.Register("k", func(_ context.Context, job Job) error { called <- job; return nil })
	j := h.enqueue("k", nil)
	got, _, err := h.q.claim(ctx, ctx, 1)
	if err != nil || len(got) != 1 {
		t.Fatalf("claim = %d, %v", len(got), err)
	}
	if err := h.q.Cancel(ctx, j.ID); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(context.Cause(got[0].ctx), errCancelled) {
		t.Fatalf("claimed context cause = %v, want errCancelled", context.Cause(got[0].ctx))
	}
	done := make(chan struct{}, 1)
	h.q.start(got[0], done)
	recv(t, done)
	noRecv(t, called)
	if got := h.get(j.ID); got.State != StateCancelled {
		t.Errorf("state = %s, want cancelled", got.State)
	}
	h.q.mu.Lock()
	n := len(h.q.running)
	h.q.mu.Unlock()
	if n != 0 {
		t.Errorf("running = %d, want 0", n)
	}
}

func TestFailedClaimForgetsJobs(t *testing.T) {
	t.Parallel()
	h := newHarness(t, nil, nil, Options{})
	ctx := context.Background()
	h.q.Register("k", func(context.Context, Job) error { return nil })
	h.enqueue("k", nil, RunAt(epoch.Add(-time.Minute)))
	second := h.enqueue("k", nil)
	if _, err := h.st.DB().Exec(`CREATE TRIGGER no_second BEFORE UPDATE ON jobs WHEN NEW.id = '` + second.ID +
		`' BEGIN SELECT RAISE(ABORT, 'no'); END`); err != nil {
		t.Fatal(err)
	}
	if _, _, err := h.q.claim(ctx, ctx, 2); err == nil {
		t.Fatal("claim succeeded")
	}
	h.q.mu.Lock()
	n := len(h.q.running)
	h.q.mu.Unlock()
	if n != 0 {
		t.Errorf("running = %d after a failed claim, want 0", n)
	}
}

func TestStoredError(t *testing.T) {
	t.Parallel()
	logs := newSyncBuffer()
	q := New(storetest.New(t), Options{Logger: slog.New(slog.NewTextHandler(logs, nil))})
	long := strings.Repeat("x", maxStoredError-1) + "é and more"
	for _, tt := range []struct {
		name string
		err  error
		want string
	}{
		{"unsafe", errors.New("token=hunter2"), genericError},
		{"safe", Safe(errors.New("provider said no")), "provider said no"},
		{"safe inside permanent", Permanent(Safe(errors.New("bad"))), "bad"},
		{"permanent inside safe", Safe(Permanent(errors.New("bad"))), "bad"},
		{"panic", &panicError{value: "secret=1"}, "handler panicked"},
		{"long", Safe(errors.New(long)), strings.Repeat("x", maxStoredError-1)},
	} {
		got := q.storedError(q.log, tt.err)
		if got != tt.want {
			t.Errorf("%s: stored %.40q, want %.40q", tt.name, got, tt.want)
		}
		if len(got) > maxStoredError || !utf8.ValidString(got) {
			t.Errorf("%s: stored %d bytes, valid UTF-8 %v", tt.name, len(got), utf8.ValidString(got))
		}
	}
	if !strings.Contains(logs.String(), "secret=1") {
		t.Error("the panic value was not logged")
	}
	if Safe(nil) != nil {
		t.Error("Safe(nil) is not nil")
	}
}

func TestEnqueueLimitsAndWarnings(t *testing.T) {
	t.Parallel()
	h := newHarness(t, nil, nil, Options{})
	ctx := context.Background()
	_, _, err := h.q.Enqueue(ctx, "k", strings.Repeat("x", MaxPayloadSize))
	if !errors.Is(err, ErrPayloadTooLarge) {
		t.Errorf("large payload: Enqueue = %v, want ErrPayloadTooLarge", err)
	}
	h.wantLogAbsent("no handler")
	a, deduped, err := h.q.Enqueue(ctx, "k", nil, DedupeKey("x"))
	if err != nil || deduped {
		t.Fatalf("first Enqueue = %v, deduped %v", err, deduped)
	}
	h.wantLog("enqueued a kind with no handler in this process")
	b, deduped, err := h.q.Enqueue(ctx, "k", nil, DedupeKey("x"))
	if err != nil || !deduped || b.ID != a.ID {
		t.Errorf("second Enqueue = %s, deduped %v, %v; want %s deduped", b.ID, deduped, err, a.ID)
	}
}

func TestPruneBatches(t *testing.T) {
	t.Parallel()
	h := newHarness(t, nil, nil, Options{Retention: time.Hour})
	h.q.pruneBatch = 2
	for range 5 {
		j := h.enqueue("k", nil)
		if err := h.q.Cancel(context.Background(), j.ID); err != nil {
			t.Fatal(err)
		}
	}
	h.enqueue("k", nil) // pending: kept
	h.clock.Advance(2 * time.Hour)
	if n, err := h.q.Prune(context.Background()); err != nil || n != 5 {
		t.Errorf("Prune = %d, %v, want 5", n, err)
	}
}
