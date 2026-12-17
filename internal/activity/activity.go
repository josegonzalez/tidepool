// Package activity is the activity feed (PRD §7.24, §14.2): one line for
// each thing that happened to a server, a session or a job, kept in the
// activity_events table and published on the events hub as it is
// recorded, so the home page and GET /api/events show it live.
//
// The feed is separate from the audit log (internal/audit). The audit log
// records every write request and failure, with request details, for
// admins; the feed is the short, human story of each user's servers, which
// every user reads, filtered by whose server it is.
//
// # Recording
//
// Record writes an entry and publishes it. A change that commits in a
// transaction records its entries with Tx, which publishes them only once
// the transaction commits, so the feed never shows a change that rolled
// back:
//
//	err := feed.Tx(ctx, func(tx *sql.Tx, record activity.RecordFunc) error {
//		...
//		return record(activity.Entry{Kind: activity.KindLifecycle, ...})
//	})
//
// # Reading
//
// List pages through entries newest first, filtered by Filter: whose
// activity (Mine or All, as the Viewer may see it) and kind. Matches
// applies the same filter to entries as they are published. A zero Viewer
// (nobody signed in) sees nothing; PreSignInViewer, which the server uses
// only until sign-in exists, sees everything.
package activity

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/events"
	"github.com/josegonzalez/tidepool/internal/store"
)

// EventType is the hub event type of a feed entry; its Data is an Entry.
const EventType = "activity"

// Kinds, the feed's kind filter (§14.2).
const (
	KindLifecycle = "lifecycle"
	KindSession   = "session"
	KindJob       = "job"
)

// Kinds lists the kinds in the order the kind filter shows them.
var Kinds = []string{KindSession, KindLifecycle, KindJob}

// Whose activity.
const (
	// WhoMine is entries on the viewer's own servers and jobs, or done by
	// the viewer.
	WhoMine = "mine"
	// WhoAll is every entry the viewer may see.
	WhoAll = "all"
)

// Page sizes: the home page's "Load more" shows DefaultLimit at a time.
const (
	DefaultLimit = 50
	MaxLimit     = 200
)

// The defaults of Options.
const (
	// DefaultRetention is how long entries are kept when
	// Options.Retention is nil or returns zero (PRD §7.25.1
	// retention.activity).
	DefaultRetention = 90 * 24 * time.Hour
	// DefaultPurgeInterval is how often Run deletes expired entries.
	DefaultPurgeInterval = time.Hour
	// purgeBatch is how many entries one delete statement removes.
	purgeBatch = 1000
)

// Field caps, in bytes.
const (
	maxShort   = 128
	maxName    = 256
	maxSummary = 512
)

var (
	// ErrInvalid means an Entry or a Filter has an invalid value.
	ErrInvalid = errors.New("activity: invalid")
	// ErrUnauthenticated is what a ViewerFunc returns for a request with
	// no valid session or token.
	ErrUnauthenticated = errors.New("activity: not signed in")
)

// Entry is one line of the feed.
type Entry struct {
	// ID is set when the entry is recorded.
	ID int64
	// At is when it happened; the feed's clock when zero.
	At time.Time
	// Kind is one of the Kind constants. Required.
	Kind string
	// Action names what happened as <object>.<verb>, such as vm.running
	// or session.end. Required.
	Action string
	// ActorID is the user who did it, or "" for the system.
	ActorID string
	// ActorName is shown as "by <name>" when the actor isn't the owner;
	// "system" when empty.
	ActorName string
	// OwnerID is the user whose server or job it is, or "" for none.
	OwnerID string
	// Target is what it happened to, such as a server.
	TargetType string
	TargetID   string
	TargetName string
	// Summary is the line shown after the target's name, such as
	// "running  go-dev v7". Required.
	Summary string
}

// Viewer is who is reading the feed. The zero Viewer is nobody, and sees
// no entries.
type Viewer struct {
	// ID is the signed-in user's id, or "" when nobody is signed in.
	ID string
	// Admin sees every entry.
	Admin bool
	// preSignIn is PreSignInViewer.
	preSignIn bool
}

// PreSignInViewer is the reader of a server without sign-in yet (#23):
// it sees every entry, with no "Mine". Only the server's wiring passes it,
// through PreSignIn, until sign-in supplies real viewers.
var PreSignInViewer = Viewer{preSignIn: true}

// SignedIn reports whether the viewer is a signed-in user.
func (v Viewer) SignedIn() bool { return v.ID != "" }

// PreSignIn reports whether v is PreSignInViewer.
func (v Viewer) PreSignIn() bool { return v.preSignIn && v.ID == "" }

// ViewerFunc returns who is making a request, or an error to refuse it:
// ErrUnauthenticated for a request with no valid session or token.
type ViewerFunc func(r *http.Request) (Viewer, error)

// PreSignIn is the ViewerFunc until sign-in exists: every request reads
// as PreSignInViewer.
func PreSignIn(*http.Request) (Viewer, error) { return PreSignInViewer, nil }

// Nobody is the ViewerFunc a feed route uses when it was given none: it
// refuses every request.
func Nobody(*http.Request) (Viewer, error) { return Viewer{}, ErrUnauthenticated }

// StreamKey names whose share of the open streams a request uses: the
// signed-in user, or the client address otherwise.
func StreamKey(v Viewer, clientIP string) string {
	if v.SignedIn() {
		return "user:" + v.ID
	}
	return "ip:" + clientIP
}

// Filter selects entries.
type Filter struct {
	// Viewer is who is reading. The zero Viewer sees nothing;
	// PreSignInViewer sees everything, and Who is ignored for it.
	Viewer Viewer
	// Who is WhoMine or WhoAll; "" means WhoAll.
	Who string
	// Kind is one of Kinds, or "" for every kind.
	Kind string
}

// Validate checks the filter's values.
func (f Filter) Validate() error {
	switch f.Who {
	case "", WhoMine, WhoAll:
	default:
		return fmt.Errorf("%w: whose activity must be %q or %q", ErrInvalid, WhoMine, WhoAll)
	}
	switch f.Kind {
	case "", KindLifecycle, KindSession, KindJob:
	default:
		return fmt.Errorf("%w: kind must be one of %s", ErrInvalid, strings.Join(Kinds, ", "))
	}
	return nil
}

// mine reports whether the filter is limited to the viewer's own
// entries: Mine, or All for a signed-in user who isn't an admin, who sees
// only their own servers and jobs until sharing exists (§7.17).
func (f Filter) mine() bool {
	return f.Viewer.SignedIn() && (f.Who == WhoMine || !f.Viewer.Admin)
}

// none reports whether the filter's viewer may see nothing: nobody signed
// in, outside the pre-sign-in mode.
func (f Filter) none() bool {
	return !f.Viewer.SignedIn() && !f.Viewer.PreSignIn()
}

// Matches reports whether e passes the filter, as List would select it.
func (f Filter) Matches(e Entry) bool {
	if f.none() || (f.Kind != "" && e.Kind != f.Kind) {
		return false
	}
	if f.mine() {
		return e.OwnerID == f.Viewer.ID || e.ActorID == f.Viewer.ID
	}
	return true
}

// MatchesEvent reports whether a hub event is a feed entry that passes the
// filter, for events.SubscribeOptions.Filter.
func (f Filter) MatchesEvent(ev events.Event) bool {
	e, ok := ev.Data.(Entry)
	return ok && ev.Type == EventType && f.Matches(e)
}

// Options configures a Feed.
type Options struct {
	// Store holds the entries. Required.
	Store *store.Store
	// Hub gets each entry as it is published. Required.
	Hub *events.Hub
	// Clock stamps entries and drives Run; the system clock by default.
	Clock clock.Clock
	// Logger gets purge errors; slog.Default() by default.
	Logger *slog.Logger
	// Retention returns how long entries are kept, read at each purge so
	// a configuration reload applies to the next one. Nil, or a result of
	// zero or less, means DefaultRetention.
	Retention func() time.Duration
	// PurgeInterval is how often Run deletes expired entries;
	// DefaultPurgeInterval when zero.
	PurgeInterval time.Duration
}

// Feed records and reads the activity feed. It is safe for concurrent
// use.
type Feed struct {
	store         *store.Store
	hub           *events.Hub
	clock         clock.Clock
	log           *slog.Logger
	retention     func() time.Duration
	purgeInterval time.Duration
}

// New returns a Feed. Call Run to delete expired entries.
func New(o Options) *Feed {
	if o.Store == nil || o.Hub == nil {
		panic("activity: New needs a store and a hub")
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
	return &Feed{store: o.Store, hub: o.Hub, clock: o.Clock, log: o.Logger, retention: o.Retention, purgeInterval: o.PurgeInterval}
}

// Hub returns the hub entries are published on.
func (f *Feed) Hub() *events.Hub { return f.hub }

// Record writes e and publishes it, and returns it with its ID. It opens
// its own transaction, so it must not be called inside a store
// transaction, which would wait for itself forever; use Tx there.
func (f *Feed) Record(ctx context.Context, e Entry) (Entry, error) {
	err := f.store.Tx(ctx, func(tx *sql.Tx) error {
		var err error
		e, err = f.RecordTx(ctx, tx, e)
		return err
	})
	if err != nil {
		return Entry{}, err
	}
	f.Publish(e)
	return e, nil
}

// RecordFunc records an entry inside Tx.
type RecordFunc func(Entry) error

// Tx runs fn in a store write transaction. The entries fn records with
// record are written in that transaction and published once it commits;
// when fn fails or the commit does, none are.
func (f *Feed) Tx(ctx context.Context, fn func(tx *sql.Tx, record RecordFunc) error) error {
	var recorded []Entry
	err := f.store.Tx(ctx, func(tx *sql.Tx) error {
		recorded = recorded[:0]
		return fn(tx, func(e Entry) error {
			e, err := f.RecordTx(ctx, tx, e)
			if err == nil {
				recorded = append(recorded, e)
			}
			return err
		})
	})
	if err != nil {
		return err
	}
	for _, e := range recorded {
		f.Publish(e)
	}
	return nil
}

// RecordTx writes e in tx and returns it with its ID. Publish it once tx
// commits, or use Tx, which does.
func (f *Feed) RecordTx(ctx context.Context, tx *sql.Tx, e Entry) (Entry, error) {
	if e.Kind != KindLifecycle && e.Kind != KindSession && e.Kind != KindJob {
		return Entry{}, fmt.Errorf("%w: entry kind %q", ErrInvalid, e.Kind)
	}
	if e.Action == "" || e.Summary == "" {
		return Entry{}, fmt.Errorf("%w: an entry needs an action and a summary", ErrInvalid)
	}
	if e.At.IsZero() {
		e.At = f.clock.Now()
	}
	e.At = e.At.UTC()
	if e.ActorName == "" {
		e.ActorName = "system"
	}
	e.Action = cut(e.Action, maxShort)
	e.ActorID = cut(e.ActorID, maxShort)
	e.ActorName = cut(e.ActorName, maxName)
	e.OwnerID = cut(e.OwnerID, maxShort)
	e.TargetType = cut(e.TargetType, maxShort)
	e.TargetID = cut(e.TargetID, maxShort)
	e.TargetName = cut(e.TargetName, maxName)
	e.Summary = cut(e.Summary, maxSummary)
	res, err := tx.ExecContext(ctx, `INSERT INTO activity_events
		(at, kind, action, actor_id, actor_name, owner_id, target_type, target_id, target_name, summary)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		e.At, e.Kind, e.Action, null(e.ActorID), e.ActorName, null(e.OwnerID),
		null(e.TargetType), null(e.TargetID), null(e.TargetName), e.Summary)
	if err != nil {
		return Entry{}, fmt.Errorf("activity: recording %s: %w", e.Action, err)
	}
	if e.ID, err = res.LastInsertId(); err != nil {
		return Entry{}, fmt.Errorf("activity: recording %s: %w", e.Action, err)
	}
	return e, nil
}

// Publish sends a recorded entry to the hub's subscribers.
func (f *Feed) Publish(e Entry) events.Event {
	return f.hub.Publish(EventType, e)
}

// Query is one page of the feed.
type Query struct {
	Filter
	// Before is the NextBefore of the previous page, or 0 for the first:
	// only entries with a smaller ID.
	Before int64
	// Limit is the page size: DefaultLimit when zero, at most MaxLimit.
	Limit int
}

// Page is a page of entries, newest first.
type Page struct {
	Entries []Entry
	// NextBefore is the Before of the next page, or 0 on the last page.
	NextBefore int64
}

// List returns a page of entries, newest first.
func (f *Feed) List(ctx context.Context, q Query) (Page, error) {
	if err := q.Validate(); err != nil {
		return Page{}, err
	}
	if q.Before < 0 || q.Limit < 0 || q.Limit > MaxLimit {
		return Page{}, fmt.Errorf("%w: before must be positive and limit at most %d", ErrInvalid, MaxLimit)
	}
	if q.Limit == 0 {
		q.Limit = DefaultLimit
	}
	var where []string
	var args []any
	if q.Before > 0 {
		where = append(where, "id < ?")
		args = append(args, q.Before)
	}
	if q.Kind != "" {
		where = append(where, "kind = ?")
		args = append(args, q.Kind)
	}
	if q.mine() {
		where = append(where, "(owner_id = ? OR actor_id = ?)")
		args = append(args, q.Viewer.ID, q.Viewer.ID)
	}
	if q.none() {
		return Page{}, nil
	}
	stmt := `SELECT id, at, kind, action, COALESCE(actor_id, ''), actor_name, COALESCE(owner_id, ''),
		COALESCE(target_type, ''), COALESCE(target_id, ''), COALESCE(target_name, ''), summary
		FROM activity_events`
	if len(where) > 0 {
		stmt += " WHERE " + strings.Join(where, " AND ")
	}
	stmt += " ORDER BY id DESC LIMIT ?"
	// One more than the page, to know whether there is a next one.
	args = append(args, q.Limit+1)
	rows, err := f.store.ReadDB().QueryContext(ctx, stmt, args...)
	if err != nil {
		return Page{}, fmt.Errorf("activity: listing: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var p Page
	for rows.Next() {
		var e Entry
		if err := rows.Scan(&e.ID, &e.At, &e.Kind, &e.Action, &e.ActorID, &e.ActorName, &e.OwnerID,
			&e.TargetType, &e.TargetID, &e.TargetName, &e.Summary); err != nil {
			return Page{}, fmt.Errorf("activity: listing: %w", err)
		}
		e.At = e.At.UTC()
		p.Entries = append(p.Entries, e)
	}
	if err := rows.Err(); err != nil {
		return Page{}, fmt.Errorf("activity: listing: %w", err)
	}
	if len(p.Entries) > q.Limit {
		p.Entries = p.Entries[:q.Limit]
		p.NextBefore = p.Entries[q.Limit-1].ID
	}
	return p, nil
}

// Run deletes entries older than the retention at once and then every
// purge interval, until ctx ends.
func (f *Feed) Run(ctx context.Context) {
	t := f.clock.NewTicker(f.purgeInterval)
	defer t.Stop()
	f.purgeLogged(ctx)
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C():
			f.purgeLogged(ctx)
		}
	}
}

// purgeLogged purges, and logs a failure that isn't the shutdown
// cancelling it.
func (f *Feed) purgeLogged(ctx context.Context) {
	n, err := f.Purge(ctx)
	if err != nil && ctx.Err() == nil {
		f.log.Error("purging the activity feed", slog.String("error", err.Error()), slog.Int64("deleted", n))
	}
}

// Purge deletes entries older than the retention, in batches, and returns
// how many it deleted.
func (f *Feed) Purge(ctx context.Context) (int64, error) {
	keep := DefaultRetention
	if f.retention != nil {
		if d := f.retention(); d > 0 {
			keep = d
		}
	}
	cutoff := f.clock.Now().Add(-keep).UTC()
	var total int64
	for {
		var n int64
		err := f.store.Tx(ctx, func(tx *sql.Tx) error {
			res, err := tx.ExecContext(ctx, `DELETE FROM activity_events WHERE id IN
				(SELECT id FROM activity_events WHERE at < ? ORDER BY id LIMIT ?)`, cutoff, purgeBatch)
			if err != nil {
				return err
			}
			n, err = res.RowsAffected()
			return err
		})
		if err != nil {
			return total, fmt.Errorf("activity: purging: %w", err)
		}
		total += n
		if n < purgeBatch {
			return total, nil
		}
	}
}

// null turns "" into a SQL NULL.
func null(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// cut shortens s to at most n bytes, on a rune boundary.
func cut(s string, n int) string {
	if len(s) <= n {
		return s
	}
	s = s[:n]
	for !utf8.ValidString(s) {
		s = s[:len(s)-1]
	}
	return s
}
