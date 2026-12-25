package jobs

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/store"
	"github.com/josegonzalez/tidepool/internal/store/storetest"
)

// epoch is where every test's fake clock starts.
var epoch = time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)

// guard bounds how long a test waits in real time for something the queue
// does on its own goroutines. It only matters when a test is broken.
const guard = 10 * time.Second

// Long intervals keep polling and pruning out of a test's way unless it
// sets them.
const (
	testPoll  = 24 * time.Hour
	testPrune = 48 * time.Hour
)

// syncBuffer is a bytes.Buffer safe for concurrent use, for logs, that
// tells waiters when it is written.
type syncBuffer struct {
	mu      sync.Mutex
	buf     bytes.Buffer
	changed chan struct{}
}

func newSyncBuffer() *syncBuffer {
	return &syncBuffer{changed: make(chan struct{})}
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	close(b.changed)
	b.changed = make(chan struct{})
	return b.buf.Write(p)
}

// waitFor waits until the buffer holds n occurrences of substr, and
// reports whether it did within the guard.
func (b *syncBuffer) waitFor(substr string, n int) bool {
	timeout := time.After(guard)
	for {
		b.mu.Lock()
		found := strings.Count(b.buf.String(), substr) >= n
		changed := b.changed
		b.mu.Unlock()
		if found {
			return true
		}
		select {
		case <-changed:
		case <-timeout:
			return false
		}
	}
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

type waitEvent struct {
	wait   time.Duration
	active int
}

// harness is a queue on a fake clock, with its waits and logs recorded.
type harness struct {
	t     *testing.T
	st    *store.Store
	clock *clock.Fake
	q     *Queue
	waits chan waitEvent
	logs  *syncBuffer
}

// newHarness makes a queue on st (a fresh database when nil) and fake (a
// new clock when nil), with opts' zero intervals set for tests.
func newHarness(t *testing.T, st *store.Store, fake *clock.Fake, opts Options) *harness {
	t.Helper()
	if st == nil {
		st = storetest.New(t)
	}
	if fake == nil {
		fake = clock.NewFake(epoch)
	}
	logs := newSyncBuffer()
	opts.Clock = fake
	opts.Logger = slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	if opts.PollInterval == 0 {
		opts.PollInterval = testPoll
	}
	if opts.PruneInterval == 0 {
		opts.PruneInterval = testPrune
	}
	h := &harness{t: t, st: st, clock: fake, q: New(st, opts), waits: make(chan waitEvent, 10000), logs: logs}
	h.q.waitHook = func(wait time.Duration, active int) {
		select {
		case h.waits <- waitEvent{wait, active}:
		default:
			panic("jobs test: wait events overflowed")
		}
	}
	return h
}

// openStore opens a database the test may close itself.
func openStore(t *testing.T) *store.Store {
	t.Helper()
	path := filepath.Join(t.TempDir(), "tidepool.db")
	storetest.Seed(t, path)
	st, err := store.Open(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

// run starts the queue and returns a function that stops it and waits for
// Run to return. The test's cleanup stops it too.
func (h *harness) run() (stop func()) {
	h.t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	errc := make(chan error, 1)
	go func() { errc <- h.q.Run(ctx) }()
	var once sync.Once
	stop = func() {
		once.Do(func() {
			cancel()
			select {
			case err := <-errc:
				if err != nil {
					h.t.Errorf("Run: %v", err)
				}
			case <-time.After(guard):
				h.t.Error("Run did not return")
			}
		})
	}
	h.t.Cleanup(stop)
	return stop
}

// waitFor reads the queue's waits in order until one has active handlers
// and the duration wait. A wait of 0 matches any duration.
func (h *harness) waitFor(active int, wait time.Duration) {
	h.t.Helper()
	timeout := time.After(guard)
	for {
		select {
		case e := <-h.waits:
			if e.active == active && (wait == 0 || e.wait == wait) {
				return
			}
		case <-timeout:
			h.t.Fatalf("queue never waited %v with %d running", wait, active)
		}
	}
}

func (h *harness) enqueue(kind string, payload any, opts ...EnqueueOption) Job {
	h.t.Helper()
	j, _, err := h.q.Enqueue(context.Background(), kind, payload, opts...)
	if err != nil {
		h.t.Fatalf("Enqueue: %v", err)
	}
	return j
}

func (h *harness) get(id string) Job {
	h.t.Helper()
	return mustGet(h.t, h.q, id)
}

func mustGet(t *testing.T, q *Queue, id string) Job {
	t.Helper()
	j, err := q.Get(context.Background(), id)
	if err != nil {
		t.Fatalf("Get(%s): %v", id, err)
	}
	return j
}

// blockUntil waits until n timers wait on the fake clock.
func (h *harness) blockUntil(n int) {
	h.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), guard)
	defer cancel()
	if err := h.clock.BlockUntil(ctx, n); err != nil {
		h.t.Fatalf("BlockUntil(%d): %v", n, err)
	}
}

// waitLog waits until the logs hold n occurrences of substr.
func (h *harness) waitLog(substr string, n int) {
	h.t.Helper()
	if !h.logs.waitFor(substr, n) {
		h.t.Fatalf("logs never had %q %d times:\n%s", substr, n, h.logs.String())
	}
}

func (h *harness) wantLog(substr string) {
	h.t.Helper()
	if !strings.Contains(h.logs.String(), substr) {
		h.t.Errorf("logs lack %q:\n%s", substr, h.logs.String())
	}
}

func (h *harness) wantLogAbsent(substr string) {
	h.t.Helper()
	if strings.Contains(h.logs.String(), substr) {
		h.t.Errorf("logs have %q:\n%s", substr, h.logs.String())
	}
}

// recv receives from ch within the guard.
func recv[T any](t *testing.T, ch <-chan T) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(guard):
		t.Fatal("timed out waiting on a channel")
	}
	var zero T
	return zero
}

// noRecv fails if ch has a value ready.
func noRecv[T any](t *testing.T, ch <-chan T) {
	t.Helper()
	select {
	case v := <-ch:
		t.Fatalf("unexpected value %v", v)
	default:
	}
}

// blocking is a handler that reports each call on started and returns what
// is sent on release, or the context's cause when it ends first.
type blocking struct {
	started chan Job
	release chan error
}

func newBlocking() *blocking {
	return &blocking{started: make(chan Job, 100), release: make(chan error)}
}

func (b *blocking) handle(ctx context.Context, job Job) error {
	b.started <- job
	select {
	case err := <-b.release:
		return err
	case <-ctx.Done():
		return context.Cause(ctx)
	}
}

// recorder is a handler that records each call's job and the fake time,
// and returns the next error from errs (nil once they run out).
type recorder struct {
	clock *clock.Fake
	mu    sync.Mutex
	errs  []error
	calls chan callRecord
}

type callRecord struct {
	job Job
	at  time.Time
}

func newRecorder(fake *clock.Fake, errs ...error) *recorder {
	return &recorder{clock: fake, errs: errs, calls: make(chan callRecord, 100)}
}

func (r *recorder) handle(_ context.Context, job Job) error {
	r.mu.Lock()
	var err error
	if len(r.errs) > 0 {
		err, r.errs = r.errs[0], r.errs[1:]
	}
	r.mu.Unlock()
	r.calls <- callRecord{job: job, at: r.clock.Now()}
	return err
}

// errBoom is an error whose message is stored.
var errBoom = Safe(errors.New("boom"))
