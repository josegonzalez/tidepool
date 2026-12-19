package jobs

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/store/storetest"
)

func TestRunSucceeds(t *testing.T) {
	t.Parallel()
	h := newHarness(t, nil, nil, Options{})
	rec := newRecorder(h.clock)
	h.q.Register("k", rec.handle)
	j := h.enqueue("k", map[string]int{"n": 1})
	h.run()
	c := recv(t, rec.calls)
	if c.job.ID != j.ID || c.job.State != StateRunning || c.job.Attempts != 1 || string(c.job.Payload) != `{"n":1}` {
		t.Errorf("handler got %+v", c.job)
	}
	h.waitFor(0, testPoll)
	got := h.get(j.ID)
	if got.State != StateSucceeded || got.Attempts != 1 || !got.FinishedAt.Equal(epoch) || got.Error != "" {
		t.Errorf("job = %+v", got)
	}
	var token any
	if err := h.st.ReadDB().QueryRow(`SELECT lease_token FROM jobs WHERE id = ?`, j.ID).Scan(&token); err != nil || token != nil {
		t.Errorf("lease_token = %v, %v, want NULL", token, err)
	}
}

func TestRunTwice(t *testing.T) {
	t.Parallel()
	h := newHarness(t, nil, nil, Options{})
	h.run()
	h.waitFor(0, 0)
	if err := h.q.Run(context.Background()); !errors.Is(err, ErrStarted) {
		t.Errorf("second Run = %v, want ErrStarted", err)
	}
}

func TestUnregisteredKindsWait(t *testing.T) {
	t.Parallel()
	h := newHarness(t, nil, nil, Options{})
	rec := newRecorder(h.clock)
	h.q.Register("known", rec.handle)
	other := h.enqueue("unknown", nil)
	h.run()
	h.waitFor(0, testPoll)
	if got := h.get(other.ID); got.State != StatePending {
		t.Errorf("unknown kind job state = %s, want pending", got.State)
	}
}

func TestRetryBackoff(t *testing.T) {
	t.Parallel()
	h := newHarness(t, nil, nil, Options{})
	rec := newRecorder(h.clock, errBoom, errBoom, errBoom, errBoom, errors.New("last"))
	h.q.Register("k", rec.handle)
	j := h.enqueue("k", nil)
	h.run()

	at := epoch
	for attempt, wait := range []time.Duration{15 * time.Second, 30 * time.Second, time.Minute, 2 * time.Minute, 0} {
		c := recv(t, rec.calls)
		if c.job.Attempts != attempt+1 || !c.at.Equal(at) {
			t.Fatalf("attempt %d at %v, want %d at %v", c.job.Attempts, c.at, attempt+1, at)
		}
		if wait == 0 {
			break
		}
		if attempt > 0 && c.job.Error != "boom" {
			t.Errorf("attempt %d sees error %q, want boom", c.job.Attempts, c.job.Error)
		}
		h.waitFor(0, wait)
		if got := h.get(j.ID); got.State != StatePending || !got.RunAt.Equal(at.Add(wait)) || got.Error != "boom" {
			t.Fatalf("job after attempt %d = %+v", attempt+1, got)
		}
		h.clock.Advance(wait - time.Nanosecond)
		noRecv(t, rec.calls)
		h.clock.Advance(time.Nanosecond)
		at = at.Add(wait)
	}
	h.waitFor(0, testPoll)
	got := h.get(j.ID)
	if got.State != StateFailed || got.Attempts != 5 || got.Error != genericError || !got.FinishedAt.Equal(epoch.Add(225*time.Second)) {
		t.Errorf("job = %+v, want failed after 5 attempts at 3m45s", got)
	}
	h.wantLog("will retry")
	h.wantLog("job failed")
}

func TestPermanentAndPanic(t *testing.T) {
	t.Parallel()
	h := newHarness(t, nil, nil, Options{})
	rec := newRecorder(h.clock, Permanent(errBoom))
	h.q.Register("perm", rec.handle)
	panics := make(chan int, 10)
	h.q.Register("panic", func(_ context.Context, job Job) error {
		panics <- job.Attempts
		panic("kaboom")
	})
	perm := h.enqueue("perm", nil)
	pan := h.enqueue("panic", nil, MaxAttempts(2))
	h.run()
	recv(t, rec.calls)
	recv(t, panics)
	h.waitFor(0, 15*time.Second)
	h.wantLog("panic=kaboom")
	if got := h.get(perm.ID); got.State != StateFailed || got.Attempts != 1 || got.Error != "boom" {
		t.Errorf("permanent job = %+v", got)
	}
	if got := h.get(pan.ID); got.State != StatePending || got.Error != "handler panicked" {
		t.Errorf("panicking job = %+v", got)
	}
	h.clock.Advance(15 * time.Second)
	if n := recv(t, panics); n != 2 {
		t.Errorf("second attempt = %d", n)
	}
	h.waitFor(0, testPoll)
	if got := h.get(pan.ID); got.State != StateFailed || got.Attempts != 2 {
		t.Errorf("panicking job after 2 attempts = %+v", got)
	}
}

func TestInitialBackoffPerJob(t *testing.T) {
	t.Parallel()
	h := newHarness(t, nil, nil, Options{MaxBackoff: 5 * time.Second})
	rec := newRecorder(h.clock, errBoom, errBoom, errBoom)
	h.q.Register("k", rec.handle)
	j := h.enqueue("k", nil, MaxAttempts(4), InitialBackoff(2*time.Second))
	if j.InitialBackoff != 2*time.Second {
		t.Fatalf("enqueued job's InitialBackoff = %v", j.InitialBackoff)
	}
	h.run()
	for _, wait := range []time.Duration{2 * time.Second, 4 * time.Second, 5 * time.Second} {
		c := recv(t, rec.calls)
		if c.job.InitialBackoff != 2*time.Second {
			t.Errorf("handler sees InitialBackoff %v", c.job.InitialBackoff)
		}
		h.waitFor(0, wait)
		h.clock.Advance(wait - time.Nanosecond)
		noRecv(t, rec.calls)
		h.clock.Advance(time.Nanosecond)
	}
	if c := recv(t, rec.calls); c.job.Attempts != 4 {
		t.Errorf("last call = %+v", c.job)
	}
	h.waitFor(0, testPoll)
	if got := h.get(j.ID); got.State != StateSucceeded {
		t.Errorf("state = %s, want succeeded", got.State)
	}
}

func TestRetryForeverIsCapped(t *testing.T) {
	t.Parallel()
	h := newHarness(t, nil, nil, Options{InitialBackoff: time.Second, MaxBackoff: 3 * time.Second})
	rec := newRecorder(h.clock, errBoom, errBoom, errBoom, errBoom, errBoom, errBoom)
	h.q.Register("cleanup", rec.handle)
	j := h.enqueue("cleanup", nil, RetryForever())
	h.run()
	for _, wait := range []time.Duration{time.Second, 2 * time.Second, 3 * time.Second, 3 * time.Second, 3 * time.Second, 3 * time.Second} {
		recv(t, rec.calls)
		h.waitFor(0, wait)
		h.clock.Advance(wait)
	}
	if c := recv(t, rec.calls); c.job.Attempts != 7 || c.job.MaxAttempts != 0 {
		t.Errorf("last call = %+v", c.job)
	}
	h.waitFor(0, testPoll)
	if got := h.get(j.ID); got.State != StateSucceeded {
		t.Errorf("state = %s, want succeeded", got.State)
	}
}

func TestScheduledRunAt(t *testing.T) {
	t.Parallel()
	h := newHarness(t, nil, nil, Options{})
	rec := newRecorder(h.clock)
	h.q.Register("k", rec.handle)
	past := h.enqueue("k", "past", RunAt(epoch.Add(-time.Hour)))
	future := h.enqueue("k", "future", RunAt(epoch.Add(time.Hour)))
	h.run()
	if c := recv(t, rec.calls); c.job.ID != past.ID {
		t.Errorf("first run %s, want the past job", c.job.Payload)
	}
	h.waitFor(0, time.Hour)
	h.clock.Advance(time.Hour - time.Second)
	noRecv(t, rec.calls)
	h.clock.Advance(time.Second)
	if c := recv(t, rec.calls); c.job.ID != future.ID || !c.at.Equal(epoch.Add(time.Hour)) {
		t.Errorf("second run %s at %v", c.job.Payload, c.at)
	}
}

func TestCrashRecovery(t *testing.T) {
	t.Parallel()
	st := storetest.New(t)
	fake := clock.NewFake(epoch)
	ctx := context.Background()

	// A queue claims two jobs and stops without finishing them.
	crashed := newHarness(t, st, fake, Options{})
	crashed.q.Register("k", func(context.Context, Job) error { return nil })
	again := crashed.enqueue("k", "again")
	last := crashed.enqueue("k", "last", MaxAttempts(1))
	got, _, err := crashed.q.claim(ctx, ctx, 10)
	if err != nil || len(got) != 2 {
		t.Fatalf("claim = %d jobs, %v", len(got), err)
	}

	h := newHarness(t, st, fake, Options{})
	rec := newRecorder(fake)
	h.q.Register("k", rec.handle)
	expired := make(chan struct{}, 10)
	h.q.OnExpire(func(context.Context) { expired <- struct{}{} })
	h.run()
	h.waitFor(0, DefaultLease)
	select {
	case <-expired:
		t.Fatal("OnExpire ran before a lease expired")
	default:
	}
	noRecv(t, rec.calls)
	fake.Advance(DefaultLease)
	c := recv(t, rec.calls)
	if c.job.ID != again.ID || c.job.Attempts != 2 || c.job.LeaseExpiries != 1 {
		t.Errorf("recovered %+v, want job %s on attempt 2 after 1 lease expiry", c.job, again.ID)
	}
	h.waitFor(0, testPoll)
	if j := h.get(again.ID); j.State != StateSucceeded || j.Attempts != 2 || j.LeaseExpiries != 0 {
		t.Errorf("recovered job = %+v", j)
	}
	if j := h.get(last.ID); j.State != StateFailed || j.Attempts != 1 || j.Error != leaseExpiredMsg || j.LeaseExpiries != 1 {
		t.Errorf("job whose last attempt was cut short = %+v", j)
	}
	// The claim that failed the last job told OnExpire, once.
	if len(expired) != 1 {
		t.Errorf("OnExpire ran %d times", len(expired))
	}
	noRecv(t, rec.calls)
	defer func() {
		if recover() == nil {
			t.Error("OnExpire after Run didn't panic")
		}
	}()
	h.q.OnExpire(func(context.Context) {})
}

func TestHeartbeatKeepsLease(t *testing.T) {
	t.Parallel()
	st := storetest.New(t)
	fake := clock.NewFake(epoch)
	lease := 30 * time.Second

	owner := newHarness(t, st, fake, Options{Workers: 1, Lease: lease})
	b := newBlocking()
	owner.q.Register("k", b.handle)
	j := owner.enqueue("k", nil)
	owner.run()
	recv(t, b.started)

	other := newHarness(t, st, fake, Options{Lease: lease})
	stolen := make(chan Job, 1)
	other.q.Register("k", func(_ context.Context, job Job) error { stolen <- job; return nil })
	other.run()
	other.waitFor(0, lease)

	// The owner's heartbeat, attempt timeout and dispatcher, and the
	// other's dispatcher, each have a timer.
	for range 12 {
		fake.Advance(lease / 3)
		owner.blockUntil(4)
	}
	noRecv(t, stolen)
	b.release <- nil
	owner.waitFor(0, 0)
	if got := owner.get(j.ID); got.State != StateSucceeded || got.Attempts != 1 {
		t.Errorf("job = %+v", got)
	}
}

func TestLostLease(t *testing.T) {
	t.Parallel()
	h := newHarness(t, nil, nil, Options{Workers: 1, Lease: 30 * time.Second})
	causes := make(chan error, 1)
	started := make(chan struct{})
	h.q.Register("k", func(ctx context.Context, _ Job) error {
		close(started)
		<-ctx.Done()
		causes <- context.Cause(ctx)
		return ctx.Err()
	})
	j := h.enqueue("k", nil)
	h.run()
	<-started
	// Another worker takes the job.
	if _, err := h.st.DB().Exec(`UPDATE jobs SET lease_token = 'theirs' WHERE id = ?`, j.ID); err != nil {
		t.Fatal(err)
	}
	h.clock.Advance(10 * time.Second)
	if err := recv(t, causes); !errors.Is(err, errLeaseLost) {
		t.Errorf("cause = %v, want errLeaseLost", err)
	}
	h.waitFor(0, 0)
	var token string
	var state State
	if err := h.st.ReadDB().QueryRow(`SELECT lease_token, state FROM jobs WHERE id = ?`, j.ID).Scan(&token, &state); err != nil {
		t.Fatal(err)
	}
	if token != "theirs" || state != StateRunning {
		t.Errorf("job = %s, %s; the old worker's result was written", token, state)
	}
	h.wantLog("lost lease")
}

func TestCancelRunning(t *testing.T) {
	t.Parallel()
	h := newHarness(t, nil, nil, Options{})
	b := newBlocking()
	h.q.Register("k", b.handle)
	j := h.enqueue("k", nil)
	h.run()
	recv(t, b.started)
	if err := h.q.Cancel(context.Background(), j.ID); err != nil {
		t.Fatal(err)
	}
	h.waitFor(0, 0)
	if got := h.get(j.ID); got.State != StateCancelled || got.Error != "" {
		t.Errorf("job = %+v, want cancelled without an error", got)
	}
}

func TestCancelFromAnotherQueue(t *testing.T) {
	t.Parallel()
	st := storetest.New(t)
	fake := clock.NewFake(epoch)
	h := newHarness(t, st, fake, Options{Workers: 1, Lease: 30 * time.Second})
	causes := make(chan error, 1)
	started := make(chan struct{})
	h.q.Register("k", func(ctx context.Context, _ Job) error {
		close(started)
		<-ctx.Done()
		causes <- context.Cause(ctx)
		return ctx.Err()
	})
	j := h.enqueue("k", nil)
	h.run()
	<-started

	other := New(st, Options{Clock: fake})
	if err := other.Cancel(context.Background(), j.ID); err != nil {
		t.Fatal(err)
	}
	fake.Advance(10 * time.Second)
	if err := recv(t, causes); !errors.Is(err, errLeaseLost) {
		t.Errorf("cause = %v, want errLeaseLost", err)
	}
	h.waitFor(0, 0)
	if got := h.get(j.ID); got.State != StateCancelled {
		t.Errorf("state = %s, want cancelled", got.State)
	}
}

func TestShutdownWaitsForHandlers(t *testing.T) {
	t.Parallel()
	h := newHarness(t, nil, nil, Options{Workers: 1, ShutdownTimeout: 7 * time.Second})
	b := newBlocking()
	h.q.Register("k", b.handle)
	j := h.enqueue("k", nil)
	stop := h.run()
	recv(t, b.started)
	stopped := make(chan struct{})
	go func() { stop(); close(stopped) }()
	h.waitFor(1, 7*time.Second)
	noRecv(t, stopped)
	b.release <- nil
	recv(t, stopped)
	if got := h.get(j.ID); got.State != StateSucceeded {
		t.Errorf("state = %s, want succeeded", got.State)
	}
}

func TestShutdownTimeoutRequeues(t *testing.T) {
	t.Parallel()
	st := storetest.New(t)
	fake := clock.NewFake(epoch)
	h := newHarness(t, st, fake, Options{Workers: 1, ShutdownTimeout: 7 * time.Second})
	b := newBlocking()
	h.q.Register("k", b.handle)
	j := h.enqueue("k", nil, MaxAttempts(1))
	stop := h.run()
	recv(t, b.started)
	stopped := make(chan struct{})
	go func() { stop(); close(stopped) }()
	h.waitFor(1, 7*time.Second)
	fake.Advance(7 * time.Second)
	recv(t, stopped)
	got := h.get(j.ID)
	if got.State != StatePending || got.Attempts != 0 || got.Error != errShutdown.Error() || !got.RunAt.Equal(epoch.Add(7*time.Second)) {
		t.Fatalf("job after shutdown = %+v", got)
	}
	h.wantLog("shutdown timeout passed")

	// The next start runs it, on its one attempt.
	next := newHarness(t, st, fake, Options{})
	rec := newRecorder(fake)
	next.q.Register("k", rec.handle)
	next.run()
	if c := recv(t, rec.calls); c.job.ID != j.ID || c.job.Attempts != 1 {
		t.Errorf("rerun = %+v", c.job)
	}
	next.waitFor(0, testPoll)
	if got := next.get(j.ID); got.State != StateSucceeded {
		t.Errorf("state = %s, want succeeded", got.State)
	}
}

func TestConcurrentWorkers(t *testing.T) {
	t.Parallel()
	st := storetest.New(t)
	fake := clock.NewFake(epoch)
	const total = 60

	var (
		mu   sync.Mutex
		runs = map[string]int{}
		wg   sync.WaitGroup
	)
	wg.Add(total)
	count := func(_ context.Context, job Job) error {
		mu.Lock()
		runs[job.ID]++
		mu.Unlock()
		wg.Done()
		return nil
	}
	queues := make([]*harness, 2)
	for i := range queues {
		queues[i] = newHarness(t, st, fake, Options{Workers: 3})
		queues[i].q.Register("k", count)
	}
	stops := make([]func(), len(queues))
	for i, h := range queues {
		stops[i] = h.run()
	}
	ids := make([]string, 0, total)
	for i := range total {
		ids = append(ids, queues[i%2].enqueue("k", i).ID)
	}
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	recv(t, done)
	// Stopping waits for every handler's result to be written.
	for _, stop := range stops {
		stop()
	}
	mu.Lock()
	defer mu.Unlock()
	for _, id := range ids {
		if runs[id] != 1 {
			t.Errorf("job %s ran %d times, want 1", id, runs[id])
		}
	}
	var n int
	if err := st.ReadDB().QueryRow(`SELECT COUNT(*) FROM jobs WHERE state = 'succeeded'`).Scan(&n); err != nil || n != total {
		t.Errorf("succeeded jobs = %d, %v, want %d", n, err, total)
	}
}

func TestWorkerLimit(t *testing.T) {
	t.Parallel()
	h := newHarness(t, nil, nil, Options{Workers: 2})
	b := newBlocking()
	h.q.Register("k", b.handle)
	for i := range 3 {
		h.enqueue("k", i)
	}
	h.run()
	recv(t, b.started)
	recv(t, b.started)
	h.waitFor(2, 0)
	noRecv(t, b.started)
	b.release <- nil
	recv(t, b.started)
	b.release <- nil
	b.release <- nil
	h.waitFor(0, testPoll)
}

func TestStoreErrorsWhileRunning(t *testing.T) {
	t.Parallel()
	st := openStore(t)
	h := newHarness(t, st, nil, Options{Workers: 1, Lease: 30 * time.Second, PruneInterval: time.Hour})
	b := newBlocking()
	h.q.Register("k", b.handle)
	h.enqueue("k", nil)
	h.run()
	recv(t, b.started)
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	// One failed renewal, with most of the lease left, keeps the handler.
	h.clock.Advance(10 * time.Second)
	h.waitLog("jobs: renewing lease", 1)
	b.release <- nil
	// The result write fails and is tried twice more, a second apart: the
	// dispatcher and the retry wait each have a timer.
	for try := 1; try < finishTries; try++ {
		h.waitLog("trying again", try)
		h.blockUntil(2)
		h.clock.Advance(finishRetryWait)
	}
	h.waitLog("the job will run again once its lease expires", 1)
	h.waitFor(0, time.Hour-12*time.Second)
	h.wantLog("claiming jobs")
	h.clock.Advance(time.Hour - 12*time.Second)
	h.waitFor(0, time.Hour)
	h.wantLog("jobs: pruning")
}
