package jobs

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/store"
)

// State is where a job is in its life.
type State string

// The states of a job.
const (
	StatePending   State = "pending"
	StateRunning   State = "running"
	StateSucceeded State = "succeeded"
	StateFailed    State = "failed"
	StateCancelled State = "cancelled"
)

// Final reports whether s is a state a job never leaves.
func (s State) Final() bool {
	return s == StateSucceeded || s == StateFailed || s == StateCancelled
}

// The defaults of Options (PRD §7.34.1).
const (
	DefaultWorkers         = 4
	DefaultMaxAttempts     = 5
	DefaultInitialBackoff  = 15 * time.Second
	DefaultMaxBackoff      = 15 * time.Minute
	DefaultLease           = time.Minute
	DefaultPollInterval    = time.Minute
	DefaultShutdownTimeout = 30 * time.Second
	DefaultRetention       = 30 * 24 * time.Hour
	DefaultPruneInterval   = time.Hour
	DefaultAttemptTimeout  = 30 * time.Minute
)

var (
	// ErrNotFound means no job has the id.
	ErrNotFound = errors.New("jobs: job not found")
	// ErrFinished means the job is already succeeded, failed or cancelled.
	ErrFinished = errors.New("jobs: job already finished")
	// ErrStarted means Run was called on a queue that already ran.
	ErrStarted = errors.New("jobs: queue already started")
	// ErrPayloadTooLarge means a payload is over MaxPayloadSize.
	ErrPayloadTooLarge = errors.New("jobs: payload too large")
)

// MaxPayloadSize is the largest payload, as JSON, Enqueue accepts. A
// payload holds ids, not the data or secrets they refer to.
const MaxPayloadSize = 64 << 10

// pruneBatch is how many jobs Prune deletes per statement.
const pruneBatch = 500

// Job is a job as stored.
type Job struct {
	ID    string
	Kind  string
	State State
	// VMID is the server the job is for, or empty.
	VMID string
	// Payload is the JSON the job was enqueued with.
	Payload   json.RawMessage
	DedupeKey string
	// Attempts counts the attempts started so far, including a running
	// one, so a handler sees 1 on its first attempt.
	Attempts int
	// MaxAttempts is the attempt limit, or 0 when the job retries until
	// it succeeds.
	MaxAttempts int
	// RunAt is when the job is next due while it is pending.
	RunAt time.Time
	// Error is the last attempt's stored error, or empty: a message
	// marked Safe, or a generic one (see Safe).
	Error string
	// LeaseExpiries counts the attempts in a row whose worker stopped
	// before finishing.
	LeaseExpiries int
	// InitialBackoff is the job's wait before its first retry, doubling
	// for each one after; zero takes the queue's.
	InitialBackoff time.Duration
	// StuckAt is when a job that retries until it succeeds was found to
	// have failed StuckAfter attempts in a row, or zero (Stuck).
	StuckAt time.Time
	// HeldBy is the provider, lowercased, a pending job waits for (Hold),
	// or "".
	HeldBy    string
	CreatedAt time.Time
	UpdatedAt time.Time
	// FinishedAt is when the job reached a final state, or zero.
	FinishedAt time.Time
	// DismissedAt is when an admin dismissed the failed job, or zero.
	DismissedAt time.Time
}

// Decode unmarshals the job's payload into v.
func (j Job) Decode(v any) error {
	return json.Unmarshal(j.Payload, v)
}

// Handler runs one attempt of a job. It returns nil when the job is done,
// an error to retry it, or an error wrapped with Permanent to fail it at
// once. It must return soon after ctx is cancelled.
type Handler func(ctx context.Context, job Job) error

type permanentError struct{ err error }

func (e *permanentError) Error() string { return e.err.Error() }
func (e *permanentError) Unwrap() error { return e.err }

// Permanent wraps err so the job fails without further retries. It returns
// nil for a nil err.
func Permanent(err error) error {
	if err == nil {
		return nil
	}
	return &permanentError{err: err}
}

// IsPermanent reports whether err was wrapped with Permanent.
func IsPermanent(err error) bool {
	_, ok := errors.AsType[*permanentError](err)
	return ok
}

// IsTimeout reports whether err, such as context.Cause of a handler's
// context, is an attempt's timeout (AttemptTimeout), which counts as a
// failed attempt, rather than a cancel or the queue shutting down.
func IsTimeout(err error) bool { return errors.Is(err, errAttemptTimeout) }

type safeError struct{ err error }

func (e *safeError) Error() string { return e.err.Error() }
func (e *safeError) Unwrap() error { return e.err }

// Safe marks err's message as safe to show users: it is stored on the job
// (cut to 4 KiB) when the attempt fails. Without Safe the job stores a
// generic message and only the server log has err. Stored errors appear in
// the UI, the API and notices, so a Safe message must hold no secrets. It
// returns nil for a nil err, and combines with Permanent in either order.
func Safe(err error) error {
	if err == nil {
		return nil
	}
	return &safeError{err: err}
}

// Options configures a Queue. A zero or negative field takes its default.
type Options struct {
	// Clock tells the time and makes timers; the system clock by default.
	Clock clock.Clock
	// Logger gets the queue's logs; slog.Default() by default.
	Logger *slog.Logger
	// Workers is how many handlers run at once.
	Workers int
	// MaxAttempts is a job's attempt limit unless Enqueue sets one.
	MaxAttempts int
	// InitialBackoff is the wait before the first retry, doubling for
	// each one after.
	InitialBackoff time.Duration
	// MaxBackoff caps the wait between retries.
	MaxBackoff time.Duration
	// Lease is how long a claim lasts without being renewed.
	Lease time.Duration
	// PollInterval is how often Run checks for jobs when nothing is due.
	PollInterval time.Duration
	// ShutdownTimeout is how long Run waits for handlers when its context
	// ends before cancelling theirs.
	ShutdownTimeout time.Duration
	// Retention is how long succeeded and cancelled jobs, and failed jobs
	// once dismissed, are kept before Run prunes them.
	Retention time.Duration
	// PruneInterval is how often Run prunes.
	PruneInterval time.Duration
}

func (o Options) withDefaults() Options {
	if o.Clock == nil {
		o.Clock = clock.New()
	}
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	o.Workers = orDefault(o.Workers, DefaultWorkers)
	o.MaxAttempts = orDefault(o.MaxAttempts, DefaultMaxAttempts)
	o.InitialBackoff = orDefault(o.InitialBackoff, DefaultInitialBackoff)
	o.MaxBackoff = orDefault(o.MaxBackoff, DefaultMaxBackoff)
	o.Lease = orDefault(o.Lease, DefaultLease)
	o.PollInterval = orDefault(o.PollInterval, DefaultPollInterval)
	o.ShutdownTimeout = orDefault(o.ShutdownTimeout, DefaultShutdownTimeout)
	o.Retention = orDefault(o.Retention, DefaultRetention)
	o.PruneInterval = orDefault(o.PruneInterval, DefaultPruneInterval)
	return o
}

func orDefault[T int | time.Duration](v, def T) T {
	if v <= 0 {
		return def
	}
	return v
}

// Queue enqueues jobs and runs their handlers. It is safe for concurrent
// use.
type Queue struct {
	store *store.Store
	opts  Options
	clock clock.Clock
	log   *slog.Logger
	// wake tells Run to look for work again.
	wake chan struct{}

	mu       sync.Mutex
	handlers map[string]kindConfig
	started  bool
	// running holds the handlers this queue runs, by job id.
	running map[string]runEntry
	// pruneBatch is how many jobs Prune deletes per statement.
	pruneBatch int

	// onExpire are called after a claim failed jobs whose lease expired
	// on their last attempt (OnExpire).
	onExpire []func(context.Context)
	// onStuck are called when a job becomes stuck (OnStuck).
	onStuck []func(context.Context, Job)

	// waitHook, when set by a test, is called each time Run is about to
	// wait, with how long and how many handlers are running.
	waitHook func(wait time.Duration, active int)
}

// OnExpire adds fn, called after the queue fails jobs whose worker stopped
// during their last attempt, as after a crash: their handlers never
// returned, so whatever they were for may need cleaning up. It panics
// after Run has started.
func (q *Queue) OnExpire(fn func(context.Context)) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.started {
		panic("jobs: OnExpire after Run")
	}
	q.onExpire = append(q.onExpire, fn)
}

// New returns a Queue on s.
func New(s *store.Store, opts Options) *Queue {
	opts = opts.withDefaults()
	return &Queue{
		store:      s,
		opts:       opts,
		clock:      opts.Clock,
		log:        opts.Logger,
		wake:       make(chan struct{}, 1),
		handlers:   map[string]kindConfig{},
		running:    map[string]runEntry{},
		pruneBatch: pruneBatch,
	}
}

// kindConfig is a registered kind: its handler and limits.
type kindConfig struct {
	handler     Handler
	timeout     time.Duration
	concurrency int
}

// runEntry is a handler this queue runs.
type runEntry struct {
	kind   string
	cancel context.CancelCauseFunc
}

// RegisterOption changes how Register sets up a kind.
type RegisterOption func(*kindConfig)

// AttemptTimeout cancels an attempt's context after d, and counts the
// attempt as failed with a timeout error. The default is
// DefaultAttemptTimeout. It panics unless d is positive.
func AttemptTimeout(d time.Duration) RegisterOption {
	if d <= 0 {
		panic(fmt.Sprintf("jobs: AttemptTimeout(%v) must be positive", d))
	}
	return func(c *kindConfig) { c.timeout = d }
}

// Concurrency lets at most n jobs of the kind run at once in this queue,
// so one kind can't take every worker. By default a kind may use them
// all. It panics unless n is at least 1.
func Concurrency(n int) RegisterOption {
	if n < 1 {
		panic(fmt.Sprintf("jobs: Concurrency(%d) must be at least 1", n))
	}
	return func(c *kindConfig) { c.concurrency = n }
}

// Register sets the handler of a kind of job, with options for its attempt
// timeout and concurrency. It panics when kind is empty, h is nil, the kind
// already has a handler, or Run has started.
func (q *Queue) Register(kind string, h Handler, opts ...RegisterOption) {
	q.mu.Lock()
	defer q.mu.Unlock()
	switch {
	case kind == "":
		panic("jobs: Register with an empty kind")
	case h == nil:
		panic("jobs: Register " + kind + " with a nil handler")
	case q.handlers[kind].handler != nil:
		panic("jobs: Register " + kind + " twice")
	case q.started:
		panic("jobs: Register " + kind + " after Run")
	}
	c := kindConfig{handler: h, timeout: DefaultAttemptTimeout}
	for _, opt := range opts {
		opt(&c)
	}
	q.handlers[kind] = c
}

// EnqueueOption changes how Enqueue adds a job.
type EnqueueOption func(*enqueueOptions)

type enqueueOptions struct {
	runAt       time.Time
	dedupeKey   string
	pendingOnly bool
	vmID        string
	maxAttempts int
	backoff     time.Duration
	err         error
}

// RunAt makes the job due at t rather than now.
func RunAt(t time.Time) EnqueueOption {
	return func(o *enqueueOptions) { o.runAt = t }
}

// DedupeKey adds nothing when a job of the same kind and key is pending or
// running, and returns that job instead. Build keys from server-side ids
// scoped to their owner (such as a recording id), never from user input
// alone, so one user can't hold back another's job.
func DedupeKey(key string) EnqueueOption {
	return func(o *enqueueOptions) { o.dedupeKey = key }
}

// DedupePendingForVM adds nothing when a pending job of the same kind is
// for the same server (ForVM), and returns that job instead. Unlike
// DedupeKey, a running one doesn't count: it may have done its work too
// early, so another is added.
func DedupePendingForVM() EnqueueOption {
	return func(o *enqueueOptions) { o.pendingOnly = true }
}

// ForVM records the server the job is for.
func ForVM(id string) EnqueueOption {
	return func(o *enqueueOptions) { o.vmID = id }
}

// MaxAttempts sets the job's attempt limit, counting the first. n must be
// at least 1.
func MaxAttempts(n int) EnqueueOption {
	return func(o *enqueueOptions) {
		if n < 1 {
			o.err = fmt.Errorf("jobs: MaxAttempts(%d) must be at least 1", n)
			return
		}
		o.maxAttempts = n
	}
}

// InitialBackoff sets the job's wait before its first retry, doubling
// for each one after up to the queue's MaxBackoff, in place of the
// queue's InitialBackoff. d must be positive.
func InitialBackoff(d time.Duration) EnqueueOption {
	return func(o *enqueueOptions) {
		if d <= 0 {
			o.err = fmt.Errorf("jobs: InitialBackoff(%v) must be positive", d)
			return
		}
		o.backoff = d
	}
}

// RetryForever retries the job until it succeeds.
func RetryForever() EnqueueOption {
	return func(o *enqueueOptions) { o.maxAttempts = 0 }
}

// Enqueue adds a job of kind with payload, marshaled to JSON, and returns
// it. With DedupeKey it may return an existing job instead, and reports
// that with deduped. The payload holds ids, which the handler looks up at
// run time, never secrets, and is at most MaxPayloadSize.
func (q *Queue) Enqueue(ctx context.Context, kind string, payload any, opts ...EnqueueOption) (job Job, deduped bool, err error) {
	err = q.store.Tx(ctx, func(tx *sql.Tx) error {
		var err error
		job, deduped, err = q.enqueue(ctx, tx, kind, payload, opts)
		return err
	})
	if err != nil {
		return Job{}, false, err
	}
	q.enqueued(kind)
	return job, deduped, nil
}

// EnqueueTx is Enqueue inside tx, a write transaction from the queue's
// store, so the job is added only if tx commits. Run may look for the job
// before tx commits, but its claim waits for tx on the store's writer.
func (q *Queue) EnqueueTx(ctx context.Context, tx *sql.Tx, kind string, payload any, opts ...EnqueueOption) (job Job, deduped bool, err error) {
	job, deduped, err = q.enqueue(ctx, tx, kind, payload, opts)
	if err != nil {
		return Job{}, false, err
	}
	q.enqueued(kind)
	return job, deduped, nil
}

// enqueued wakes Run, and warns when no handler in this process runs kind,
// since such jobs wait until some process registers one.
func (q *Queue) enqueued(kind string) {
	q.mu.Lock()
	known := q.handlers[kind].handler != nil
	q.mu.Unlock()
	if !known {
		q.log.Warn("jobs: enqueued a kind with no handler in this process", "kind", kind)
	}
	q.notify()
}

func (q *Queue) enqueue(ctx context.Context, tx *sql.Tx, kind string, payload any, opts []EnqueueOption) (Job, bool, error) {
	o := enqueueOptions{maxAttempts: q.opts.MaxAttempts}
	for _, opt := range opts {
		opt(&o)
	}
	if o.err != nil {
		return Job{}, false, o.err
	}
	if kind == "" {
		return Job{}, false, errors.New("jobs: enqueue with an empty kind")
	}
	b, err := json.Marshal(payload)
	if err != nil {
		return Job{}, false, fmt.Errorf("jobs: encoding %s payload: %w", kind, err)
	}
	if len(b) > MaxPayloadSize {
		return Job{}, false, fmt.Errorf("%w: %s payload is %d bytes, over %d", ErrPayloadTooLarge, kind, len(b), MaxPayloadSize)
	}
	if o.dedupeKey != "" {
		job, err := scanJob(tx.QueryRowContext(ctx,
			`SELECT `+jobColumns+` FROM jobs WHERE kind = ? AND dedupe_key = ? AND state IN ('pending', 'running')`,
			kind, o.dedupeKey))
		if err == nil {
			return job, true, nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return Job{}, false, fmt.Errorf("jobs: looking up %s job %q: %w", kind, o.dedupeKey, err)
		}
	}
	if o.pendingOnly && o.vmID != "" {
		job, err := scanJob(tx.QueryRowContext(ctx, `SELECT `+jobColumns+` FROM jobs
			WHERE kind = ? AND vm_id = ? AND state = 'pending' ORDER BY created_at, rowid LIMIT 1`, kind, o.vmID))
		if err == nil {
			return job, true, nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return Job{}, false, fmt.Errorf("jobs: looking up %s job for %s: %w", kind, o.vmID, err)
		}
	}
	now := q.clock.Now().UTC()
	job := Job{
		ID:             newID(),
		Kind:           kind,
		State:          StatePending,
		VMID:           o.vmID,
		Payload:        b,
		DedupeKey:      o.dedupeKey,
		MaxAttempts:    o.maxAttempts,
		InitialBackoff: o.backoff,
		RunAt:          now,
		CreatedAt:      now,
		UpdatedAt:      now,
	}
	if !o.runAt.IsZero() {
		job.RunAt = o.runAt.UTC()
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO jobs
		(id, kind, state, vm_id, payload, dedupe_key, attempts, max_attempts, initial_backoff_ms, next_run_at, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, 0, ?, ?, ?, ?, ?)`,
		job.ID, job.Kind, job.State, nullString(job.VMID), string(job.Payload), nullString(job.DedupeKey),
		job.MaxAttempts, job.InitialBackoff.Milliseconds(), job.RunAt, job.CreatedAt, job.UpdatedAt)
	if err != nil {
		return Job{}, false, fmt.Errorf("jobs: adding %s job: %w", kind, err)
	}
	return job, false, nil
}

// Get returns the job with id, or ErrNotFound.
func (q *Queue) Get(ctx context.Context, id string) (Job, error) {
	job, err := scanJob(q.store.ReadDB().QueryRowContext(ctx, `SELECT `+jobColumns+` FROM jobs WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return Job{}, ErrNotFound
	}
	if err != nil {
		return Job{}, fmt.Errorf("jobs: reading job %s: %w", id, err)
	}
	return job, nil
}

// ActiveForVM returns the server's pending and running jobs, oldest
// first, and the ones whose handler this queue still runs although they
// were cancelled: a cancelled handler may not have returned yet.
func (q *Queue) ActiveForVM(ctx context.Context, vmID string) ([]Job, error) {
	q.mu.Lock()
	running := make([]string, 0, len(q.running))
	for id := range q.running {
		running = append(running, id)
	}
	q.mu.Unlock()
	rows, err := q.store.ReadDB().QueryContext(ctx, `SELECT `+jobColumns+` FROM jobs
		WHERE vm_id = ? AND (state IN ('pending', 'running') OR id IN (SELECT value FROM json_each(?)))
		ORDER BY created_at, rowid`, vmID, jsonList(running))
	if err != nil {
		return nil, fmt.Errorf("jobs: listing the jobs of %s: %w", vmID, err)
	}
	defer func() { _ = rows.Close() }()
	var out []Job
	for rows.Next() {
		// The columns are the table's, so Scan can't fail.
		j, _ := scanJob(rows)
		out = append(out, j)
	}
	return out, rows.Err()
}

// Cancel makes a pending or running job cancelled, and cancels the context
// of its handler if this queue runs it; another queue's handler is
// cancelled when it next renews its lease. It returns ErrNotFound for an
// unknown id and ErrFinished for a job already in a final state.
func (q *Queue) Cancel(ctx context.Context, id string) error {
	err := q.store.Tx(ctx, func(tx *sql.Tx) error {
		var state State
		err := tx.QueryRowContext(ctx, `SELECT state FROM jobs WHERE id = ?`, id).Scan(&state)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return fmt.Errorf("jobs: reading job %s: %w", id, err)
		}
		if state.Final() {
			return ErrFinished
		}
		now := q.clock.Now().UTC()
		if _, err := tx.ExecContext(ctx, `UPDATE jobs SET state = 'cancelled', lease_token = NULL,
			lease_expires_at = NULL, updated_at = ?, finished_at = ? WHERE id = ?`, now, now, id); err != nil {
			return fmt.Errorf("jobs: cancelling job %s: %w", id, err)
		}
		return nil
	})
	if err != nil {
		return err
	}
	q.mu.Lock()
	r, ok := q.running[id]
	q.mu.Unlock()
	if ok {
		r.cancel(errCancelled)
	}
	return nil
}

// notify wakes Run without blocking.
func (q *Queue) notify() {
	select {
	case q.wake <- struct{}{}:
	default:
	}
}

// jobColumns are the columns scanJob reads, in order.
const jobColumns = `id, kind, state, vm_id, payload, dedupe_key, attempts, max_attempts,
	next_run_at, error, lease_expiries, created_at, updated_at, finished_at, dismissed_at, initial_backoff_ms, stuck_at, held_by`

type scanner interface {
	Scan(dest ...any) error
}

func scanJob(row scanner) (Job, error) {
	var (
		j                      Job
		vmID, dedupe, errorMsg sql.NullString
		payload                string
		finished, dismissed    sql.NullTime
		stuck                  sql.NullTime
		backoffMS              int64
		held                   sql.NullString
	)
	if err := row.Scan(&j.ID, &j.Kind, &j.State, &vmID, &payload, &dedupe, &j.Attempts, &j.MaxAttempts,
		&j.RunAt, &errorMsg, &j.LeaseExpiries, &j.CreatedAt, &j.UpdatedAt, &finished, &dismissed, &backoffMS, &stuck, &held); err != nil {
		return Job{}, err
	}
	j.InitialBackoff, j.StuckAt, j.HeldBy = time.Duration(backoffMS)*time.Millisecond, stuck.Time, held.String
	j.VMID, j.DedupeKey, j.Error = vmID.String, dedupe.String, errorMsg.String
	j.Payload = json.RawMessage(payload)
	j.FinishedAt, j.DismissedAt = finished.Time, dismissed.Time
	return j, nil
}

func nullString(s string) sql.NullString {
	return sql.NullString{String: s, Valid: s != ""}
}

// newID returns a random 128-bit id in hex.
func newID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b) // never fails, per crypto/rand
	return hex.EncodeToString(b)
}
