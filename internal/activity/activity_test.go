package activity

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/events"
	"github.com/josegonzalez/tidepool/internal/logtest"
	"github.com/josegonzalez/tidepool/internal/store"
	"github.com/josegonzalez/tidepool/internal/store/storetest"
)

var epoch = time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)

const guard = 10 * time.Second

// everything is the first page of every entry, as the pre-sign-in mode
// sees it.
// allViewer is an admin, who sees every entry under All.
var allViewer = Viewer{ID: "u-admin", Admin: true}

var everything = Query{Filter: Filter{Viewer: allViewer, Who: WhoAll}}

func newFeed(t *testing.T, o Options) (*Feed, *clock.Fake) {
	t.Helper()
	fc := clock.NewFake(epoch)
	if o.Store == nil {
		o.Store = storetest.New(t)
	}
	o.Hub = events.New(events.Options{Clock: fc})
	o.Clock = fc
	return New(o), fc
}

func record(t *testing.T, f *Feed, e Entry) Entry {
	t.Helper()
	e, err := f.Record(context.Background(), e)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func TestNewPanicsWithoutAStore(t *testing.T) {
	t.Parallel()
	defer func() {
		if recover() == nil {
			t.Error("New without a store didn't panic")
		}
	}()
	New(Options{})
}

func TestNewDefaults(t *testing.T) {
	t.Parallel()
	f := New(Options{Store: storetest.New(t), Hub: events.New(events.Options{})})
	if f.clock == nil || f.log == nil || f.purgeInterval != DefaultPurgeInterval || f.Hub() == nil {
		t.Errorf("defaults = %+v", f)
	}
}

func TestRecordPublishesAndStores(t *testing.T) {
	t.Parallel()
	f, _ := newFeed(t, Options{})
	sub, err := f.Hub().Subscribe(events.SubscribeOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer sub.Close()
	e := record(t, f, Entry{
		Kind: KindLifecycle, Action: "vm.running", OwnerID: "u1", TargetType: "vm", TargetID: "v1",
		TargetName: "brave-otter", Summary: "running  go-dev v7", ActorID: "u2", ActorName: "ana",
	})
	if e.ID == 0 || !e.At.Equal(epoch) {
		t.Errorf("recorded = %+v", e)
	}
	ev := <-sub.C()
	if ev.Type != EventType || ev.Data.(Entry) != e {
		t.Errorf("published %+v", ev)
	}
	p, err := f.List(context.Background(), everything)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Entries) != 1 || p.Entries[0] != e || p.NextBefore != 0 {
		t.Errorf("listed %+v, want %+v", p, e)
	}
}

func TestRecordDefaultsAndCaps(t *testing.T) {
	t.Parallel()
	f, _ := newFeed(t, Options{})
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.FixedZone("x", 3600))
	e := record(t, f, Entry{Kind: KindJob, Action: "job.done", Summary: strings.Repeat("é", 400), TargetName: strings.Repeat("n", 300), At: at})
	if e.ActorName != "system" || e.At.Location() != time.UTC || !e.At.Equal(at) {
		t.Errorf("entry = %+v", e)
	}
	if len(e.Summary) > MaxSummary || !strings.HasSuffix(e.Summary, "é...") || !strings.HasPrefix(e.Summary, "é") || len(e.TargetName) != maxName {
		t.Errorf("caps: summary %d bytes, target %d", len(e.Summary), len(e.TargetName))
	}
	p, _ := f.List(context.Background(), everything)
	if p.Entries[0].Summary != e.Summary {
		t.Error("the stored summary differs")
	}
}

func TestRecordRejectsInvalid(t *testing.T) {
	t.Parallel()
	f, _ := newFeed(t, Options{})
	for _, e := range []Entry{
		{Kind: "other", Action: "a", Summary: "s"},
		{Kind: KindJob, Summary: "s"},
		{Kind: KindJob, Action: "a"},
	} {
		if _, err := f.Record(context.Background(), e); !errors.Is(err, ErrInvalid) {
			t.Errorf("Record(%+v) = %v", e, err)
		}
	}
}

func TestRecordTxRollsBack(t *testing.T) {
	t.Parallel()
	st := storetest.New(t)
	f, _ := newFeed(t, Options{Store: st})
	boom := errors.New("boom")
	err := st.Tx(context.Background(), func(tx *sql.Tx) error {
		if _, err := f.RecordTx(context.Background(), tx, Entry{Kind: KindJob, Action: "a", Summary: "s"}); err != nil {
			return err
		}
		return boom
	})
	if !errors.Is(err, boom) {
		t.Fatal(err)
	}
	if p, _ := f.List(context.Background(), everything); len(p.Entries) != 0 {
		t.Errorf("a rolled-back entry was kept: %+v", p)
	}
}

func TestRecordFailsOnAClosedStore(t *testing.T) {
	t.Parallel()
	path := t.TempDir() + "/x.db"
	storetest.Seed(t, path)
	st, err := store.Open(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	f, _ := newFeed(t, Options{Store: st})
	_ = st.Close()
	if _, err := f.Record(context.Background(), Entry{Kind: KindJob, Action: "a", Summary: "s"}); err == nil {
		t.Error("Record on a closed store succeeded")
	}
	if _, err := f.List(context.Background(), everything); err == nil {
		t.Error("List on a closed store succeeded")
	}
	if _, err := f.Purge(context.Background()); err == nil {
		t.Error("Purge on a closed store succeeded")
	}
}

func TestRecordTxFailsInATxThatEnded(t *testing.T) {
	t.Parallel()
	st := storetest.New(t)
	f, _ := newFeed(t, Options{Store: st})
	var kept *sql.Tx
	_ = st.Tx(context.Background(), func(tx *sql.Tx) error { kept = tx; return nil })
	if _, err := f.RecordTx(context.Background(), kept, Entry{Kind: KindJob, Action: "a", Summary: "s"}); err == nil {
		t.Error("RecordTx on a committed tx succeeded")
	}
}

// seed records entries for the filter tests: u1's server, u2's server
// with an action by u1, a system job, and u2's session.
func seed(t *testing.T, f *Feed) []Entry {
	t.Helper()
	return []Entry{
		record(t, f, Entry{Kind: KindLifecycle, Action: "vm.running", OwnerID: "u1", ActorID: "u1", ActorName: "jose", Summary: "a"}),
		record(t, f, Entry{Kind: KindLifecycle, Action: "vm.pause", OwnerID: "u2", ActorID: "u1", ActorName: "jose", Summary: "b"}),
		record(t, f, Entry{Kind: KindJob, Action: "job.done", Summary: "c"}),
		record(t, f, Entry{Kind: KindSession, Action: "session.end", OwnerID: "u2", ActorID: "u2", ActorName: "ana", Summary: "d"}),
	}
}

func summaries(es []Entry) string {
	var b strings.Builder
	for _, e := range es {
		b.WriteString(e.Summary)
	}
	return b.String()
}

func TestListFilters(t *testing.T) {
	t.Parallel()
	f, _ := newFeed(t, Options{})
	all := seed(t, f)
	u1 := Viewer{ID: "u1"}
	admin := Viewer{ID: "u9", Admin: true}
	for _, tc := range []struct {
		name   string
		filter Filter
		want   string
	}{
		{"nobody sees nothing", Filter{}, ""},
		{"nobody with a filter sees nothing", Filter{Who: WhoAll, Kind: KindJob}, ""},
		{"a developer's mine", Filter{Viewer: u1, Who: WhoMine}, "ba"},
		{"a developer's all is their own", Filter{Viewer: u1, Who: WhoAll}, "ba"},
		{"an admin's all", Filter{Viewer: admin, Who: WhoAll}, "dcba"},
		{"an admin's default", Filter{Viewer: admin}, "dcba"},
		{"an admin's mine", Filter{Viewer: admin, Who: WhoMine}, ""},
		{"kind", Filter{Viewer: allViewer, Kind: KindLifecycle}, "ba"},
		{"kind and mine", Filter{Viewer: Viewer{ID: "u2"}, Who: WhoMine, Kind: KindSession}, "d"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, err := f.List(context.Background(), Query{Filter: tc.filter})
			if err != nil {
				t.Fatal(err)
			}
			if got := summaries(p.Entries); got != tc.want {
				t.Errorf("List = %q, want %q", got, tc.want)
			}
			// Matches agrees with List.
			var matched []Entry
			for i := len(all) - 1; i >= 0; i-- {
				if tc.filter.Matches(all[i]) {
					matched = append(matched, all[i])
				}
			}
			if got := summaries(matched); got != tc.want {
				t.Errorf("Matches = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestMatchesEvent(t *testing.T) {
	t.Parallel()
	e := Entry{Kind: KindJob, Summary: "x"}
	f := Filter{Viewer: allViewer, Kind: KindJob}
	if !f.MatchesEvent(events.Event{Type: EventType, Data: e}) {
		t.Error("a matching entry doesn't match")
	}
	if f.MatchesEvent(events.Event{Type: "other", Data: e}) {
		t.Error("another type matches")
	}
	if f.MatchesEvent(events.Event{Type: EventType, Data: "x"}) {
		t.Error("data that isn't an entry matches")
	}
}

func TestListPages(t *testing.T) {
	t.Parallel()
	f, _ := newFeed(t, Options{})
	for i := range 5 {
		record(t, f, Entry{Kind: KindJob, Action: "a", Summary: string(rune('a' + i))})
	}
	var got string
	q := Query{Filter: Filter{Viewer: allViewer}, Limit: 2}
	pages := 0
	for {
		p, err := f.List(context.Background(), q)
		if err != nil {
			t.Fatal(err)
		}
		pages++
		got += summaries(p.Entries)
		if p.NextBefore == 0 {
			break
		}
		q.Before = p.NextBefore
	}
	if got != "edcba" || pages != 3 {
		t.Errorf("pages = %d, entries %q", pages, got)
	}
	// The default page size is DefaultLimit.
	if p, _ := f.List(context.Background(), everything); len(p.Entries) != 5 {
		t.Errorf("default page = %d entries", len(p.Entries))
	}
}

func TestListRejectsInvalid(t *testing.T) {
	t.Parallel()
	f, _ := newFeed(t, Options{})
	for _, q := range []Query{
		{Filter: Filter{Who: "them"}},
		{Filter: Filter{Kind: "other"}},
		{Before: -1},
		{Limit: -1},
		{Limit: MaxLimit + 1},
	} {
		if _, err := f.List(context.Background(), q); !errors.Is(err, ErrInvalid) {
			t.Errorf("List(%+v) = %v", q, err)
		}
	}
}

func TestPurge(t *testing.T) {
	t.Parallel()
	retention := 24 * time.Hour
	f, fc := newFeed(t, Options{Retention: func() time.Duration { return retention }})
	record(t, f, Entry{Kind: KindJob, Action: "a", Summary: "old", At: epoch.Add(-25 * time.Hour)})
	record(t, f, Entry{Kind: KindJob, Action: "a", Summary: "new", At: epoch.Add(-time.Hour)})
	n, err := f.Purge(context.Background())
	if err != nil || n != 1 {
		t.Fatalf("Purge = %d, %v", n, err)
	}
	if p, _ := f.List(context.Background(), everything); summaries(p.Entries) != "new" {
		t.Errorf("left %q", summaries(p.Entries))
	}
	// A retention of zero means the default, which keeps the rest.
	retention = 0
	fc.Advance(48 * time.Hour)
	if n, _ := f.Purge(context.Background()); n != 0 {
		t.Errorf("Purge with the default retention = %d", n)
	}
}

func TestPurgeBatches(t *testing.T) {
	t.Parallel()
	st := storetest.New(t)
	f, _ := newFeed(t, Options{Store: st})
	_, err := st.DB().Exec(`WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i < ?)
		INSERT INTO activity_events (at, kind, action, actor_name, summary)
		SELECT ?, 'job', 'a', 'system', 's' FROM n`, purgeBatch+5, epoch.AddDate(-1, 0, 0))
	if err != nil {
		t.Fatal(err)
	}
	n, err := f.Purge(context.Background())
	if err != nil || n != purgeBatch+5 {
		t.Errorf("Purge = %d, %v", n, err)
	}
}

func TestRunPurgesOnTheClock(t *testing.T) {
	t.Parallel()
	var logs bytes.Buffer
	st := storetest.New(t)
	f, fc := newFeed(t, Options{Store: st, Logger: slog.New(slog.NewTextHandler(&logs, nil)), PurgeInterval: time.Hour})
	// Not expired at startup, so only the hourly purge can remove it.
	record(t, f, Entry{Kind: KindJob, Action: "a", Summary: "old", At: epoch.Add(-DefaultRetention + 30*time.Minute)})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { f.Run(ctx); close(done) }()
	wctx, wcancel := context.WithTimeout(context.Background(), guard)
	defer wcancel()
	if err := fc.BlockUntil(wctx, 1); err != nil {
		t.Fatal(err)
	}
	fc.Advance(time.Hour)
	for {
		p, err := f.List(context.Background(), everything)
		if err != nil {
			t.Fatal(err)
		}
		if len(p.Entries) == 0 {
			break
		}
		select {
		case <-wctx.Done():
			t.Fatal("Run didn't purge")
		default:
		}
	}
	cancel()
	<-done
}

func TestRunLogsPurgeErrors(t *testing.T) {
	t.Parallel()
	var logs logtest.Buffer
	path := t.TempDir() + "/x.db"
	storetest.Seed(t, path)
	st, err := store.Open(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	f, fc := newFeed(t, Options{Store: st, Logger: slog.New(slog.NewTextHandler(&logs, nil))})
	_ = st.Close()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { f.Run(ctx); close(done) }()
	wctx, wcancel := context.WithTimeout(context.Background(), guard)
	defer wcancel()
	if err := fc.BlockUntil(wctx, 1); err != nil {
		t.Fatal(err)
	}
	fc.Advance(DefaultPurgeInterval)
	if err := logs.WaitFor(wctx, "purging the activity feed"); err != nil {
		t.Fatalf("no purge error logged: %s", logs.String())
	}
	cancel()
	<-done
}

func TestCut(t *testing.T) {
	t.Parallel()
	if got := cut("héllo", 2); got != "h" {
		t.Errorf("cut = %q", got)
	}
	if got := cut("abc", 5); got != "abc" {
		t.Errorf("cut = %q", got)
	}
}

func TestViewers(t *testing.T) {
	t.Parallel()
	if v, err := Nobody(nil); !errors.Is(err, ErrUnauthenticated) || v.SignedIn() {
		t.Errorf("Nobody = %+v, %v", v, err)
	}
	if got := StreamKey(Viewer{ID: "u1"}, "192.0.2.1"); got != "user:u1" {
		t.Errorf("StreamKey(user) = %q", got)
	}
	if got := StreamKey(Viewer{}, "192.0.2.1"); got != "ip:192.0.2.1" {
		t.Errorf("StreamKey(nobody) = %q", got)
	}
}

func TestTxPublishesAfterCommit(t *testing.T) {
	t.Parallel()
	f, _ := newFeed(t, Options{})
	sub, err := f.Hub().Subscribe(events.SubscribeOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer sub.Close()
	err = f.Tx(context.Background(), func(tx *sql.Tx, record RecordFunc) error {
		if err := record(Entry{Kind: KindJob, Action: "a", Summary: "one"}); err != nil {
			return err
		}
		if err := record(Entry{Kind: KindJob, Action: "a", Summary: "two"}); err != nil {
			return err
		}
		select {
		case ev := <-sub.C():
			t.Errorf("published %+v before the commit", ev)
		default:
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := summaries([]Entry{(<-sub.C()).Data.(Entry), (<-sub.C()).Data.(Entry)}); got != "onetwo" {
		t.Errorf("published %q", got)
	}

	// A failed transaction keeps and publishes nothing, nor does an
	// invalid entry.
	boom := errors.New("boom")
	err = f.Tx(context.Background(), func(tx *sql.Tx, record RecordFunc) error {
		if err := record(Entry{Kind: KindJob, Action: "a", Summary: "three"}); err != nil {
			return err
		}
		return boom
	})
	if !errors.Is(err, boom) {
		t.Errorf("Tx = %v", err)
	}
	err = f.Tx(context.Background(), func(tx *sql.Tx, record RecordFunc) error {
		return record(Entry{Kind: "bad"})
	})
	if !errors.Is(err, ErrInvalid) {
		t.Errorf("Tx with an invalid entry = %v", err)
	}
	select {
	case ev := <-sub.C():
		t.Errorf("published %+v from a failed transaction", ev)
	default:
	}
	if p, _ := f.List(context.Background(), everything); summaries(p.Entries) != "twoone" {
		t.Errorf("kept %q", summaries(p.Entries))
	}
}

func TestRunPurgesAtStartup(t *testing.T) {
	t.Parallel()
	f, _ := newFeed(t, Options{})
	record(t, f, Entry{Kind: KindJob, Action: "a", Summary: "old", At: epoch.AddDate(-1, 0, 0)})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { f.Run(ctx); close(done) }()
	wctx, wcancel := context.WithTimeout(context.Background(), guard)
	defer wcancel()
	// No time passes: the startup purge alone removes the entry.
	for {
		p, err := f.List(context.Background(), everything)
		if err != nil {
			t.Fatal(err)
		}
		if len(p.Entries) == 0 {
			break
		}
		select {
		case <-wctx.Done():
			t.Fatal("Run didn't purge at startup")
		default:
		}
	}
	cancel()
	<-done
}

func TestRunDoesNotLogAPurgeCancelledAtShutdown(t *testing.T) {
	t.Parallel()
	var logs bytes.Buffer
	path := t.TempDir() + "/x.db"
	storetest.Seed(t, path)
	st, err := store.Open(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	f, _ := newFeed(t, Options{Store: st, Logger: slog.New(slog.NewTextHandler(&logs, nil))})
	_ = st.Close()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	f.Run(ctx)
	if logs.Len() != 0 {
		t.Errorf("logged %s", logs.String())
	}
}

// TestSummaryBounds: a summary of the most bytes stays whole, and a longer one
// is cut before a character that doesn't fit, with its dots within the limit.
func TestSummaryBounds(t *testing.T) {
	t.Parallel()
	f, _ := newFeed(t, Options{})
	for n := MaxSummary - 2; n <= MaxSummary+2; n++ {
		in := strings.Repeat("a", n-4) + "👩"
		want := in
		if n > MaxSummary {
			want = strings.Repeat("a", min(MaxSummary-3, n-4)) + "..."
		}
		if got := record(t, f, Entry{Kind: KindJob, Action: "job.done", Summary: in}).Summary; got != want {
			t.Errorf("%d bytes became %q, want %q", n, got, want)
		}
	}
}
