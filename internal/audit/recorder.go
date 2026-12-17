package audit

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/store"
)

// The defaults of Options.
const (
	// DefaultRetention is how long entries are kept when Options.Retention
	// is nil or returns zero (PRD §7.25.1 retention.audit).
	DefaultRetention = 365 * 24 * time.Hour
	// DefaultPurgeInterval is how often Run deletes expired entries.
	DefaultPurgeInterval = time.Hour
	// DefaultPurgeBatch is how many entries one purge statement deletes.
	DefaultPurgeBatch = 1000
	// flushInterval is how often Run writes queued failures.
	flushInterval = time.Second
	// queueSize is how many failures wait for the writer before more are
	// dropped (and counted in an audit.dropped entry).
	queueSize = 1024
)

// Field caps, in bytes.
const (
	maxName    = 256
	maxIP      = 64
	maxShort   = 128
	maxRequest = 256
)

// Entry is one thing to record.
type Entry struct {
	// At is when it happened; the recorder's clock when zero.
	At time.Time
	// Actor overrides the actor in the context when set.
	Actor *Actor
	// Action names what was done, as <object>.<verb>, such as
	// user.update. Required.
	Action string
	// Outcome is OutcomeSuccess (the default) or OutcomeFailure.
	Outcome string
	Target  Target
	// Before and After are the object before and after the change, as
	// maps or structs; the entry keeps their difference (see Change).
	Before, After any
	// Details are extra facts, merged with the change. Secret keys are
	// dropped at any depth.
	Details map[string]any
	// Status is the HTTP status, for request entries.
	Status int
	// Code is the error code of a failure, such as not_found.
	Code string
}

// Event is a recorded entry, as Search and Export return it.
type Event struct {
	ID        int64
	At        time.Time
	Actor     Actor
	ClientIP  string
	RequestID string
	// Request is the method and route pattern of the request.
	Request string
	Action  string
	Outcome string
	Target  Target
	// Details is JSON, or "" when there are none.
	Details   string
	Status    int
	ErrorCode string
	// RepeatCount is how many identical failures the entry stands for:
	// 1, or more for a merged failure entry.
	RepeatCount int
	// LastAt is when the last merged failure happened, or zero.
	LastAt time.Time
}

// Options configures a Recorder.
type Options struct {
	// Store is the database the entries live in. Required.
	Store *store.Store
	// Clock stamps entries and drives Run; the system clock by default.
	Clock clock.Clock
	// Logger gets the recorder's warnings; slog.Default() by default.
	Logger *slog.Logger
	// Retention returns how long entries are kept, read at each purge so
	// a configuration reload applies to the next one. Nil, or a result of
	// zero or less, means DefaultRetention.
	Retention func() time.Duration
	// PurgeInterval is how often Run deletes expired entries.
	PurgeInterval time.Duration
	// PurgeBatch is how many entries one delete statement removes.
	PurgeBatch int
}

// Recorder writes and reads audit entries. It is safe for concurrent use.
type Recorder struct {
	store         *store.Store
	clock         clock.Clock
	log           *slog.Logger
	retention     func() time.Duration
	purgeInterval time.Duration
	purgeBatch    int

	queue chan queued
	dropN atomic.Int64
	aggMu sync.Mutex
	agg   *aggregator

	// exporting is held by the one export running at a time.
	exporting atomic.Bool
	// exportBatch and exportMax are ExportBatch and ExportMaxRows, which
	// tests lower.
	exportBatch int
	exportMax   int
}

// New returns a Recorder. Call Run to write failures and apply retention.
func New(o Options) *Recorder {
	if o.Store == nil {
		panic("audit: New without a store")
	}
	if o.Clock == nil {
		o.Clock = clock.New()
	}
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	if o.PurgeInterval <= 0 {
		o.PurgeInterval = DefaultPurgeInterval
	}
	if o.PurgeBatch <= 0 {
		o.PurgeBatch = DefaultPurgeBatch
	}
	return &Recorder{
		store:         o.Store,
		clock:         o.Clock,
		log:           o.Logger,
		retention:     o.Retention,
		purgeInterval: o.PurgeInterval,
		purgeBatch:    o.PurgeBatch,
		queue:         make(chan queued, queueSize),
		agg:           newAggregator(),
		exportBatch:   ExportBatch,
		exportMax:     ExportMaxRows,
	}
}

// Retention returns how long entries are kept now.
func (r *Recorder) Retention() time.Duration {
	if r.retention != nil {
		if d := r.retention(); d > 0 {
			return d
		}
	}
	return DefaultRetention
}

// ErrNoAction means an Entry has no Action.
var ErrNoAction = errors.New("audit: entry has no action")

// RecordTx writes e inside tx, a write transaction of the recorder's
// store, so it commits only with the change it describes. Return its
// error from the transaction, so a change is never committed without its
// entry. Inside a write request, it also tells Middleware the request is
// recorded.
func (r *Recorder) RecordTx(ctx context.Context, tx *sql.Tx, e Entry) error {
	ev, err := r.event(ctx, e)
	if err != nil {
		return err
	}
	if err := insert(ctx, tx, ev); err != nil {
		return err
	}
	markRecorded(ctx, e)
	return nil
}

// markRecorded tells Middleware the current write request has its entry.
func markRecorded(ctx context.Context, e Entry) {
	if p := pendingFrom(ctx); p != nil {
		p.mu.Lock()
		p.recorded = true
		p.annotate(e.Action, e.Target, nil)
		p.mu.Unlock()
	}
}

// Record writes e in a transaction of its own, for work that has none,
// such as automatic actions. A failure goes to the asynchronous failure
// writer, which merges repeats (see the package doc), and Record returns
// nil for it. Inside a write request, a written entry also tells
// Middleware the request is recorded.
func (r *Recorder) Record(ctx context.Context, e Entry) error {
	ev, err := r.event(ctx, e)
	if err != nil {
		return err
	}
	if ev.Outcome == OutcomeFailure {
		r.enqueueFailure(ev, failureKey(ev, ""))
		markRecorded(ctx, e)
		return nil
	}
	// The entry is written even when the caller's context has ended, so
	// work that finished isn't left unrecorded.
	wctx := context.WithoutCancel(ctx)
	if err := r.store.Tx(wctx, func(tx *sql.Tx) error {
		return insert(wctx, tx, ev)
	}); err != nil {
		return err
	}
	markRecorded(ctx, e)
	return nil
}

// event builds the row for e, taking the actor and request from ctx.
func (r *Recorder) event(ctx context.Context, e Entry) (Event, error) {
	if e.Action == "" {
		return Event{}, ErrNoAction
	}
	a := ActorFrom(ctx)
	if e.Actor != nil {
		a = *e.Actor
	}
	if e.At.IsZero() {
		e.At = r.clock.Now()
	}
	if e.Outcome == "" {
		e.Outcome = OutcomeSuccess
	}
	if e.Outcome != OutcomeSuccess && e.Outcome != OutcomeFailure {
		return Event{}, fmt.Errorf("audit: outcome %q is not %s or %s", e.Outcome, OutcomeSuccess, OutcomeFailure)
	}
	details := map[string]any{}
	for k, v := range e.Details {
		details[k] = v
	}
	for k, v := range Change(e.Before, e.After) {
		details[k] = v
	}
	return newEvent(e.At, a, RequestFrom(ctx), e.Action, e.Outcome, e.Target, details, e.Status, e.Code), nil
}

// newEvent builds an event, applying defaults and field caps.
func newEvent(at time.Time, a Actor, req Request, action, outcome string, t Target, details map[string]any, status int, code string) Event {
	if a.Kind == "" {
		a.Kind = KindAnonymous
	}
	if a.Name == "" {
		a.Name = a.Kind
	}
	return Event{
		At: at.UTC(),
		Actor: Actor{
			Kind:    cut(a.Kind, maxShort),
			ID:      cut(a.ID, maxName),
			Name:    cut(a.Name, maxName),
			TokenID: cut(a.TokenID, maxName),
		},
		ClientIP:    cut(req.ClientIP, maxIP),
		RequestID:   cut(req.ID, maxShort),
		Request:     cut(req.Pattern, maxRequest),
		Action:      cut(action, maxShort),
		Outcome:     outcome,
		Target:      Target{Type: cut(t.Type, maxShort), ID: cut(t.ID, maxName), Name: cut(t.Name, maxName)},
		Details:     encodeDetails(details),
		Status:      status,
		ErrorCode:   cut(code, maxShort),
		RepeatCount: 1,
	}
}

// insert writes ev with tx.
func insert(ctx context.Context, tx *sql.Tx, ev Event) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO audit_events
		(at, actor_kind, actor_id, actor_name, token_id, client_ip, request_id, request, action, outcome,
		 target_type, target_id, target_name, details, status, error_code, repeat_count, last_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		ev.At, ev.Actor.Kind, null(ev.Actor.ID), ev.Actor.Name, null(ev.Actor.TokenID), null(ev.ClientIP),
		null(ev.RequestID), null(ev.Request), ev.Action, ev.Outcome, null(ev.Target.Type), null(ev.Target.ID),
		null(ev.Target.Name), null(ev.Details), nullInt(ev.Status), null(ev.ErrorCode), ev.RepeatCount, nullTime(ev.LastAt))
	if err != nil {
		return fmt.Errorf("audit: recording %s: %w", ev.Action, err)
	}
	return nil
}

func null(s string) sql.NullString { return sql.NullString{String: s, Valid: s != ""} }

func nullInt(n int) sql.NullInt64 { return sql.NullInt64{Int64: int64(n), Valid: n != 0} }

func nullTime(t time.Time) sql.NullTime { return sql.NullTime{Time: t.UTC(), Valid: !t.IsZero()} }

// queued is a failure waiting for the writer, with its merge key.
type queued struct {
	ev  Event
	key string
}

// failureKey is the merge key of a failure: actor, request pattern,
// action, target, status and code. pattern overrides the event's request
// pattern when set.
func failureKey(ev Event, pattern string) string {
	if pattern == "" {
		pattern = ev.Request
	}
	who := "k:" + ev.Actor.Kind + ":" + ev.Actor.ID
	if ev.Actor.ID == "" {
		who = "ip:" + ev.ClientIP
	}
	return who + "\x00" + pattern + "\x00" + ev.Action + "\x00" + ev.Target.Type + "\x00" + ev.Target.ID +
		"\x00" + strconv.Itoa(ev.Status) + "\x00" + ev.ErrorCode
}

func (r *Recorder) enqueueFailure(ev Event, key string) {
	select {
	case r.queue <- queued{ev: ev, key: key}:
	default:
		r.dropN.Add(1)
	}
}

// Run writes queued failures every second and deletes expired entries
// every Options.PurgeInterval, starting with a purge, until ctx ends. It
// then writes every queued and merged failure before it returns, so call
// it before closing the store and wait for it.
func (r *Recorder) Run(ctx context.Context) {
	flush := r.clock.NewTicker(flushInterval)
	defer flush.Stop()
	purge := r.clock.NewTicker(r.purgeInterval)
	defer purge.Stop()
	r.purgeLogged(ctx)
	for {
		select {
		case <-ctx.Done():
			r.Flush()
			return
		case <-flush.C():
			r.process(false)
		case <-purge.C():
			r.purgeLogged(ctx)
		}
	}
}

func (r *Recorder) purgeLogged(ctx context.Context) {
	n, err := r.Purge(ctx)
	if err != nil && ctx.Err() == nil {
		r.log.Warn("audit: deleting expired entries failed", slog.String("error", err.Error()))
	}
	if n > 0 {
		r.log.Info("audit: deleted expired entries", slog.Int64("count", n))
	}
}

// Purge deletes the entries older than the retention, in batches of
// Options.PurgeBatch, each in its own transaction so other writes run
// between them. It returns how many it deleted.
func (r *Recorder) Purge(ctx context.Context) (int64, error) {
	cutoff := r.clock.Now().Add(-r.Retention()).UTC()
	var total int64
	for {
		var n int64
		err := r.store.Tx(ctx, func(tx *sql.Tx) error {
			res, err := tx.ExecContext(ctx, `DELETE FROM audit_events WHERE id IN
				(SELECT id FROM audit_events WHERE at < ? ORDER BY at LIMIT ?)`, cutoff, r.purgeBatch)
			if err != nil {
				return fmt.Errorf("audit: deleting expired entries: %w", err)
			}
			n, _ = res.RowsAffected() // the sqlite driver always reports it
			return nil
		})
		if err != nil {
			return total, err
		}
		total += n
		if n < int64(r.purgeBatch) {
			return total, nil
		}
	}
}

// Flush writes every queued failure and every merged failure entry now.
// Run calls it when it stops; tests call it before reading entries.
func (r *Recorder) Flush() {
	r.process(true)
}

// process moves queued failures through the aggregator and writes the
// entries it releases in one transaction. closeAll also releases every
// open merge window.
func (r *Recorder) process(closeAll bool) {
	r.aggMu.Lock()
	defer r.aggMu.Unlock()
	now := r.clock.Now()
	var evs []Event
drain:
	for {
		select {
		case q := <-r.queue:
			evs = append(evs, r.agg.add(q.ev, q.key, now)...)
		default:
			break drain
		}
	}
	evs = append(evs, r.agg.tick(now, closeAll)...)
	for _, ev := range evs {
		if ev.Action == suppressedAction {
			r.log.Warn("audit: failure entries suppressed", slog.String("details", ev.Details))
		}
	}
	if n := r.dropN.Swap(0); n > 0 {
		r.log.Warn("audit: failure entries dropped, the queue was full", slog.Int64("count", n))
		evs = append(evs, newEvent(now, System, Request{}, "audit.dropped", OutcomeFailure, Target{},
			map[string]any{"count": n}, 0, ""))
	}
	if len(evs) == 0 {
		return
	}
	err := r.store.Tx(context.Background(), func(tx *sql.Tx) error {
		for _, ev := range evs {
			if err := insert(context.Background(), tx, ev); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		r.log.Warn("audit: writing failure entries failed", slog.Int("entries", len(evs)), slog.String("error", err.Error()))
		return
	}
	r.log.Debug("audit: wrote failure entries", slog.Int("entries", len(evs)))
}
