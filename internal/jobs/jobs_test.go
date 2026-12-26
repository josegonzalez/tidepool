package jobs

import (
	"context"
	"database/sql"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/store/storetest"
)

func TestNewDefaults(t *testing.T) {
	t.Parallel()
	q := New(storetest.New(t), Options{Workers: -1})
	o := q.opts
	if _, ok := o.Clock.(clock.Real); !ok {
		t.Errorf("Clock = %T, want clock.Real", o.Clock)
	}
	if o.Logger != slog.Default() {
		t.Error("Logger is not slog.Default()")
	}
	want := Options{
		Clock: o.Clock, Logger: o.Logger,
		Workers: DefaultWorkers, MaxAttempts: DefaultMaxAttempts,
		InitialBackoff: DefaultInitialBackoff, MaxBackoff: DefaultMaxBackoff,
		Lease: DefaultLease, PollInterval: DefaultPollInterval, ShutdownTimeout: DefaultShutdownTimeout,
		Retention: DefaultRetention, PruneInterval: DefaultPruneInterval,
	}
	if o != want {
		t.Errorf("options = %+v, want %+v", o, want)
	}
	if DefaultMaxAttempts != 5 || DefaultInitialBackoff != 15*time.Second || DefaultMaxBackoff != 15*time.Minute ||
		DefaultRetention != 30*24*time.Hour {
		t.Error("defaults differ from PRD §7.34.1")
	}
}

func TestRegisterPanics(t *testing.T) {
	t.Parallel()
	h := newHarness(t, nil, nil, Options{})
	ok := func(context.Context, Job) error { return nil }
	h.q.Register("a", ok)
	for _, tt := range []struct {
		name string
		kind string
		h    Handler
		want string
	}{
		{"empty kind", "", ok, "empty kind"},
		{"nil handler", "b", nil, "nil handler"},
		{"twice", "a", ok, "twice"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			defer func() {
				r := recover()
				if s, _ := r.(string); !strings.Contains(s, tt.want) {
					t.Errorf("panic = %v, want %q", r, tt.want)
				}
			}()
			h.q.Register(tt.kind, tt.h)
		})
	}
}

func TestRegisterAfterRun(t *testing.T) {
	t.Parallel()
	h := newHarness(t, nil, nil, Options{})
	h.run()
	h.waitFor(0, 0)
	defer func() {
		if s, _ := recover().(string); !strings.Contains(s, "after Run") {
			t.Errorf("panic = %q, want after Run", s)
		}
	}()
	h.q.Register("late", func(context.Context, Job) error { return nil })
}

func TestEnqueueAndGet(t *testing.T) {
	t.Parallel()
	h := newHarness(t, nil, nil, Options{})
	type payload struct{ Name string }
	j := h.enqueue("vm.provision", payload{"web"}, ForVM("vm1"))
	got := h.get(j.ID)
	if got.ID != j.ID || got.Kind != "vm.provision" || got.State != StatePending || got.VMID != "vm1" ||
		got.Attempts != 0 || got.MaxAttempts != DefaultMaxAttempts || got.DedupeKey != "" || got.Error != "" {
		t.Errorf("job = %+v", got)
	}
	for name, ts := range map[string]time.Time{"RunAt": got.RunAt, "CreatedAt": got.CreatedAt, "UpdatedAt": got.UpdatedAt} {
		if !ts.Equal(epoch) {
			t.Errorf("%s = %v, want %v", name, ts, epoch)
		}
	}
	if !got.FinishedAt.IsZero() || !got.DismissedAt.IsZero() {
		t.Errorf("FinishedAt, DismissedAt = %v, %v, want zero", got.FinishedAt, got.DismissedAt)
	}
	var p payload
	if err := got.Decode(&p); err != nil || p.Name != "web" {
		t.Errorf("Decode = %+v, %v", p, err)
	}
	if len(j.ID) != 32 {
		t.Errorf("ID %q is not 32 hex characters", j.ID)
	}

	later := epoch.Add(time.Hour).In(time.FixedZone("x", 3600))
	j = h.enqueue("k", nil, RunAt(later), MaxAttempts(2))
	got = h.get(j.ID)
	if !got.RunAt.Equal(later) || got.MaxAttempts != 2 || string(got.Payload) != "null" {
		t.Errorf("job = %+v", got)
	}
	j = h.enqueue("k", nil, RetryForever())
	if got := h.get(j.ID); got.MaxAttempts != 0 {
		t.Errorf("RetryForever MaxAttempts = %d, want 0", got.MaxAttempts)
	}

	if _, err := h.q.Get(context.Background(), "nope"); !errors.Is(err, ErrNotFound) {
		t.Errorf("Get(nope) = %v, want ErrNotFound", err)
	}
}

func TestEnqueueErrors(t *testing.T) {
	t.Parallel()
	h := newHarness(t, nil, nil, Options{})
	ctx := context.Background()
	for _, tt := range []struct {
		name    string
		kind    string
		payload any
		opts    []EnqueueOption
		want    string
	}{
		{"empty kind", "", nil, nil, "empty kind"},
		{"bad payload", "k", make(chan int), nil, "encoding k payload"},
		{"zero attempts", "k", nil, []EnqueueOption{MaxAttempts(0)}, "at least 1"},
		{"zero backoff", "k", nil, []EnqueueOption{InitialBackoff(0)}, "must be positive"},
	} {
		if _, _, err := h.q.Enqueue(ctx, tt.kind, tt.payload, tt.opts...); err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%s: Enqueue = %v, want %q", tt.name, err, tt.want)
		}
		err := h.st.Tx(ctx, func(tx *sql.Tx) error {
			_, _, err := h.q.EnqueueTx(ctx, tx, tt.kind, tt.payload, tt.opts...)
			return err
		})
		if err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%s: EnqueueTx = %v, want %q", tt.name, err, tt.want)
		}
	}
	var n int
	if err := h.st.ReadDB().QueryRow(`SELECT COUNT(*) FROM jobs`).Scan(&n); err != nil || n != 0 {
		t.Errorf("jobs = %d, %v, want 0", n, err)
	}
}

func TestEnqueueTx(t *testing.T) {
	t.Parallel()
	h := newHarness(t, nil, nil, Options{})
	ctx := context.Background()
	var rolledBack Job
	errRollback := errors.New("rollback")
	err := h.st.Tx(ctx, func(tx *sql.Tx) error {
		var err error
		rolledBack, _, err = h.q.EnqueueTx(ctx, tx, "k", 1)
		if err != nil {
			return err
		}
		return errRollback
	})
	if !errors.Is(err, errRollback) {
		t.Fatalf("Tx = %v", err)
	}
	if _, err := h.q.Get(ctx, rolledBack.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("rolled back job: Get = %v, want ErrNotFound", err)
	}

	rec := newRecorder(h.clock)
	h.q.Register("k", rec.handle)
	h.run()
	h.waitFor(0, testPoll)
	var committed Job
	err = h.st.Tx(ctx, func(tx *sql.Tx) error {
		var err error
		committed, _, err = h.q.EnqueueTx(ctx, tx, "k", 2)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if c := recv(t, rec.calls); c.job.ID != committed.ID {
		t.Errorf("ran %s, want %s", c.job.ID, committed.ID)
	}
	h.waitFor(0, testPoll)
	if got := h.get(committed.ID); got.State != StateSucceeded {
		t.Errorf("state = %s, want succeeded", got.State)
	}
}

func TestDedupe(t *testing.T) {
	t.Parallel()
	h := newHarness(t, nil, nil, Options{})
	a := h.enqueue("index", 1, DedupeKey("rec1"))
	if b := h.enqueue("index", 2, DedupeKey("rec1")); b.ID != a.ID || string(b.Payload) != "1" {
		t.Errorf("second enqueue = %+v, want job %s", b, a.ID)
	}
	if c := h.enqueue("archive", 1, DedupeKey("rec1")); c.ID == a.ID {
		t.Error("another kind with the same key was deduped")
	}
	if d := h.enqueue("index", 1, DedupeKey("rec2")); d.ID == a.ID {
		t.Error("another key was deduped")
	}

	// A running job holds its key too.
	b := newBlocking()
	h.q.Register("index", b.handle)
	h.run()
	recv(t, b.started)
	recv(t, b.started)
	if again := h.enqueue("index", 3, DedupeKey("rec1")); again.ID != a.ID {
		t.Errorf("enqueue while running = %s, want %s", again.ID, a.ID)
	}
	b.release <- nil
	b.release <- nil
	h.waitFor(0, 0)

	// A final job frees its key.
	if got := h.get(a.ID); got.State != StateSucceeded {
		t.Fatalf("state = %s, want succeeded", got.State)
	}
	if fresh := h.enqueue("index", 4, DedupeKey("rec1")); fresh.ID == a.ID {
		t.Error("finished job's key was still deduped")
	}
	// A handler still blocked at the end would have Run wait for its
	// shutdown timeout, on a clock that no longer moves.
	recv(t, b.started)
	b.release <- nil
}

func TestCancelPending(t *testing.T) {
	t.Parallel()
	h := newHarness(t, nil, nil, Options{})
	ctx := context.Background()
	j := h.enqueue("k", nil, DedupeKey("x"))
	h.clock.Advance(time.Minute)
	if err := h.q.Cancel(ctx, j.ID); err != nil {
		t.Fatal(err)
	}
	got := h.get(j.ID)
	if got.State != StateCancelled || !got.FinishedAt.Equal(epoch.Add(time.Minute)) {
		t.Errorf("job = %+v", got)
	}
	if err := h.q.Cancel(ctx, j.ID); !errors.Is(err, ErrFinished) {
		t.Errorf("second Cancel = %v, want ErrFinished", err)
	}
	if err := h.q.Cancel(ctx, "nope"); !errors.Is(err, ErrNotFound) {
		t.Errorf("Cancel(nope) = %v, want ErrNotFound", err)
	}
	if again := h.enqueue("k", nil, DedupeKey("x")); again.ID == j.ID {
		t.Error("cancelled job's key was still deduped")
	}
}

func TestRetryAndDismiss(t *testing.T) {
	t.Parallel()
	h := newHarness(t, nil, nil, Options{})
	ctx := context.Background()
	rec := newRecorder(h.clock, Permanent(errBoom))
	h.q.Register("k", rec.handle)
	h.run()
	h.waitFor(0, testPoll)
	j := h.enqueue("k", nil, DedupeKey("x"))
	recv(t, rec.calls)
	h.waitFor(0, testPoll)
	if got := h.get(j.ID); got.State != StateFailed || got.Error != "boom" || got.Attempts != 1 {
		t.Fatalf("job = %+v, want failed with boom", got)
	}

	// Dismissing keeps the first time.
	h.clock.Advance(time.Minute)
	if err := h.q.Dismiss(ctx, j.ID); err != nil {
		t.Fatal(err)
	}
	h.clock.Advance(time.Minute)
	if err := h.q.Dismiss(ctx, j.ID); err != nil {
		t.Fatal(err)
	}
	if got := h.get(j.ID); !got.DismissedAt.Equal(epoch.Add(time.Minute)) {
		t.Errorf("DismissedAt = %v, want %v", got.DismissedAt, epoch.Add(time.Minute))
	}

	// Retry is refused while another job holds the key.
	blocker := h.enqueue("k", nil, DedupeKey("x"), RunAt(epoch.Add(time.Hour)))
	h.waitFor(0, 58*time.Minute)
	if err := h.q.Retry(ctx, j.ID); !errors.Is(err, ErrDuplicate) {
		t.Errorf("Retry with the key taken = %v, want ErrDuplicate", err)
	}
	if err := h.q.Cancel(ctx, blocker.ID); err != nil {
		t.Fatal(err)
	}

	if err := h.q.Retry(ctx, j.ID); err != nil {
		t.Fatal(err)
	}
	c := recv(t, rec.calls)
	if c.job.ID != j.ID || c.job.Attempts != 1 || c.job.Error != "boom" {
		t.Errorf("retried job = %+v", c.job)
	}
	h.waitFor(0, testPoll)
	got := h.get(j.ID)
	if got.State != StateSucceeded || got.Error != "" || !got.DismissedAt.IsZero() {
		t.Errorf("job after retry = %+v", got)
	}

	for name, f := range map[string]func(context.Context, string) error{"Retry": h.q.Retry, "Dismiss": h.q.Dismiss} {
		if err := f(ctx, j.ID); !errors.Is(err, ErrNotFailed) {
			t.Errorf("%s(succeeded) = %v, want ErrNotFailed", name, err)
		}
		if err := f(ctx, "nope"); !errors.Is(err, ErrNotFound) {
			t.Errorf("%s(nope) = %v, want ErrNotFound", name, err)
		}
	}
}

func TestPrune(t *testing.T) {
	t.Parallel()
	h := newHarness(t, nil, nil, Options{Retention: 24 * time.Hour})
	ctx := context.Background()
	setState := func(id string, state State, finished, dismissed any) {
		t.Helper()
		if _, err := h.st.DB().Exec(`UPDATE jobs SET state = ?, finished_at = ?, dismissed_at = ? WHERE id = ?`,
			state, finished, dismissed, id); err != nil {
			t.Fatal(err)
		}
	}
	old, recent := epoch, epoch.Add(2*time.Hour)
	ids := map[string]bool{} // id -> pruned
	add := func(state State, finished, dismissed any, pruned bool) {
		j := h.enqueue("k", nil)
		setState(j.ID, state, finished, dismissed)
		ids[j.ID] = pruned
	}
	add(StateSucceeded, old, nil, true)
	add(StateCancelled, old, nil, true)
	add(StateFailed, old, old, true)
	add(StateFailed, old, nil, false)    // failed and not dismissed: kept
	add(StateFailed, old, recent, false) // dismissed recently
	add(StateSucceeded, recent, nil, false)
	add(StatePending, nil, nil, false)
	add(StateRunning, nil, nil, false)

	h.clock.Advance(25 * time.Hour)
	n, err := h.q.Prune(ctx)
	if err != nil || n != 3 {
		t.Fatalf("Prune = %d, %v, want 3", n, err)
	}
	for id, pruned := range ids {
		_, err := h.q.Get(ctx, id)
		if gone := errors.Is(err, ErrNotFound); gone != pruned {
			t.Errorf("job %s: pruned = %v, want %v (%v)", id, gone, pruned, err)
		}
	}
}

func TestRunPrunesPeriodically(t *testing.T) {
	t.Parallel()
	h := newHarness(t, nil, nil, Options{Retention: 2 * time.Hour, PruneInterval: time.Hour})
	j := h.enqueue("k", nil)
	if err := h.q.Cancel(context.Background(), j.ID); err != nil {
		t.Fatal(err)
	}
	h.run()
	h.waitFor(0, time.Hour)
	for range 2 {
		h.clock.Advance(time.Hour)
		h.waitFor(0, time.Hour)
		h.get(j.ID) // still there: not older than the retention yet
	}
	h.clock.Advance(time.Hour)
	h.waitFor(0, time.Hour)
	if _, err := h.q.Get(context.Background(), j.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("Get after retention = %v, want ErrNotFound", err)
	}
	h.wantLog("pruned finished jobs")
}

func TestClosedStore(t *testing.T) {
	t.Parallel()
	st := openStore(t)
	h := newHarness(t, st, nil, Options{})
	ctx := context.Background()
	j := h.enqueue("k", nil)
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	if _, _, err := h.q.Enqueue(ctx, "k", nil); err == nil {
		t.Error("Enqueue on a closed store succeeded")
	}
	if _, err := h.q.Get(ctx, j.ID); err == nil || errors.Is(err, ErrNotFound) {
		t.Errorf("Get on a closed store = %v", err)
	}
	for name, f := range map[string]func(context.Context, string) error{
		"Cancel": h.q.Cancel, "Retry": h.q.Retry, "Dismiss": h.q.Dismiss,
	} {
		if err := f(ctx, j.ID); err == nil {
			t.Errorf("%s on a closed store succeeded", name)
		}
	}
	if _, err := h.q.Prune(ctx); err == nil {
		t.Error("Prune on a closed store succeeded")
	}
}

func TestBackoff(t *testing.T) {
	t.Parallel()
	q := New(storetest.New(t), Options{})
	want := []time.Duration{15 * time.Second, 30 * time.Second, time.Minute, 2 * time.Minute, 4 * time.Minute,
		8 * time.Minute, 15 * time.Minute, 15 * time.Minute}
	for i, w := range want {
		if got := q.backoff(i+1, 0); got != w {
			t.Errorf("backoff(%d) = %v, want %v", i+1, got, w)
		}
	}
	if got := q.backoff(10000, 0); got != 15*time.Minute {
		t.Errorf("backoff(10000) = %v, want the cap", got)
	}
}

func TestPermanent(t *testing.T) {
	t.Parallel()
	if Permanent(nil) != nil {
		t.Error("Permanent(nil) is not nil")
	}
	err := Permanent(errBoom)
	if !errors.Is(err, errBoom) || err.Error() != "boom" {
		t.Errorf("Permanent(errBoom) = %v", err)
	}
	for _, s := range []State{StateSucceeded, StateFailed, StateCancelled} {
		if !s.Final() {
			t.Errorf("%s is not final", s)
		}
	}
	for _, s := range []State{StatePending, StateRunning} {
		if s.Final() {
			t.Errorf("%s is final", s)
		}
	}
}

func TestStatementErrors(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	exec := func(h *harness, query string, args ...any) {
		t.Helper()
		if _, err := h.st.DB().Exec(query, args...); err != nil {
			t.Fatal(err)
		}
	}
	wantErr := func(name string, err error, want string) {
		t.Helper()
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s = %v, want an error with %q", name, err, want)
		}
	}
	const noUpdates = `CREATE TRIGGER no_updates BEFORE UPDATE ON jobs BEGIN SELECT RAISE(ABORT, 'no updates'); END`
	ok := func(context.Context, Job) error { return nil }

	// Updates fail.
	h := newHarness(t, nil, nil, Options{})
	h.q.Register("k", ok)
	pending := h.enqueue("k", nil)
	failed := h.enqueue("k", nil)
	expired := h.enqueue("k", nil, MaxAttempts(1))
	exec(h, `UPDATE jobs SET state = 'failed' WHERE id = ?`, failed.ID)
	exec(h, `UPDATE jobs SET state = 'running', attempts = 1, lease_expires_at = ? WHERE id = ?`, epoch, expired.ID)
	exec(h, noUpdates)
	wantErr("Cancel", h.q.Cancel(ctx, pending.ID), "cancelling job")
	wantErr("Retry", h.q.Retry(ctx, failed.ID), "retrying job")
	wantErr("Dismiss", h.q.Dismiss(ctx, failed.ID), "dismissing job")
	_, _, err := h.q.claim(ctx, ctx, 1)
	wantErr("claim with an expired job", err, "failing expired jobs")

	h = newHarness(t, nil, nil, Options{})
	h.q.Register("k", ok)
	h.enqueue("k", nil)
	exec(h, noUpdates)
	_, _, err = h.q.claim(ctx, ctx, 1)
	wantErr("claim", err, "claiming job")

	h = newHarness(t, nil, nil, Options{})
	h.q.Register("k", ok)
	forever := h.enqueue("k", nil, RetryForever())
	exec(h, `UPDATE jobs SET state = 'running', attempts = 1, lease_expires_at = ? WHERE id = ?`, epoch, forever.ID)
	exec(h, noUpdates)
	_, _, err = h.q.claim(ctx, ctx, 1)
	wantErr("claim with an expired retry-forever job", err, "rescheduling expired job")

	// Reads fail.
	h = newHarness(t, nil, nil, Options{})
	h.q.Register("k", ok)
	exec(h, `DROP TABLE jobs`)
	_, _, err = h.q.Enqueue(ctx, "k", nil, DedupeKey("x"))
	wantErr("Enqueue with a dedupe key", err, "looking up k job")
	_, _, err = h.q.Enqueue(ctx, "k", nil)
	wantErr("Enqueue", err, "adding k job")
	wantErr("Cancel", h.q.Cancel(ctx, "x"), "reading job")
	wantErr("Retry", h.q.Retry(ctx, "x"), "reading job")
	_, _, err = h.q.claim(ctx, ctx, 1)
	wantErr("claim", err, "failing expired jobs")
}
