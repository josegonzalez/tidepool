package audit

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestNewPanicsWithoutStore(t *testing.T) {
	t.Parallel()
	defer func() {
		if recover() == nil {
			t.Error("New without a store did not panic")
		}
	}()
	New(Options{})
}

func TestNewDefaults(t *testing.T) {
	t.Parallel()
	h := newHarness(t, Options{})
	r := New(Options{Store: h.store})
	if r.clock == nil || r.log == nil || r.purgeInterval != DefaultPurgeInterval || r.purgeBatch != DefaultPurgeBatch {
		t.Errorf("defaults not applied: %+v", r)
	}
	if r.Retention() != DefaultRetention {
		t.Errorf("Retention() = %v, want %v", r.Retention(), DefaultRetention)
	}
	r = New(Options{Store: h.store, Retention: func() time.Duration { return 0 }})
	if r.Retention() != DefaultRetention {
		t.Errorf("Retention() with a zero setting = %v", r.Retention())
	}
	r = New(Options{Store: h.store, Retention: func() time.Duration { return time.Hour }})
	if r.Retention() != time.Hour {
		t.Errorf("Retention() = %v, want 1h", r.Retention())
	}
}

func TestContextDefaults(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	if a := ActorFrom(ctx); a != anonymous {
		t.Errorf("ActorFrom(empty) = %+v", a)
	}
	if req := RequestFrom(ctx); req != (Request{}) {
		t.Errorf("RequestFrom(empty) = %+v", req)
	}
	vera := Actor{Kind: KindUser, ID: "u1", Name: "vera"}
	if a := ActorFrom(WithActor(ctx, vera)); a != vera {
		t.Errorf("ActorFrom = %+v", a)
	}
	req := Request{ID: "r1", ClientIP: "10.0.0.1", Pattern: "POST /x"}
	if got := RequestFrom(WithRequest(ctx, req)); got != req {
		t.Errorf("RequestFrom = %+v", got)
	}
	// Outside a write request these do nothing and don't panic.
	Annotate(ctx, "x.y", Target{Type: "x"}, map[string]any{"a": 1})
	SetChange(ctx, nil, map[string]any{"a": 1})
	Fail(ctx, "no")
	Skip(ctx)
}

func TestRecordTxCommitsWithTheChange(t *testing.T) {
	t.Parallel()
	h := newHarness(t, Options{})
	ctx := WithRequest(WithActor(context.Background(), Actor{Kind: KindToken, ID: "u1", Name: "vera", TokenID: "t1"}),
		Request{ID: "req-1", ClientIP: "192.0.2.1", Pattern: "PATCH /api/users/{id}"})
	if _, err := h.store.DB().Exec(`CREATE TABLE things (id TEXT PRIMARY KEY)`); err != nil {
		t.Fatal(err)
	}
	err := h.store.Tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.Exec(`INSERT INTO things VALUES ('a')`); err != nil {
			return err
		}
		return h.rec.RecordTx(ctx, tx, Entry{
			Action:  "thing.create",
			Target:  Target{Type: "thing", ID: "a", Name: "A"},
			After:   map[string]any{"id": "a", "secret": "s"},
			Details: map[string]any{"note": "hi"},
		})
	})
	if err != nil {
		t.Fatal(err)
	}
	evs := h.all(t)
	if len(evs) != 1 {
		t.Fatalf("got %d entries, want 1", len(evs))
	}
	ev := evs[0]
	want := Event{
		ID: ev.ID, At: start, Actor: Actor{Kind: KindToken, ID: "u1", Name: "vera", TokenID: "t1"},
		ClientIP: "192.0.2.1", RequestID: "req-1", Request: "PATCH /api/users/{id}",
		Action: "thing.create", Outcome: OutcomeSuccess, Target: Target{Type: "thing", ID: "a", Name: "A"},
		Details: `{"after":{"id":"a"},"note":"hi"}`, RepeatCount: 1,
	}
	if ev != want {
		t.Errorf("entry = %+v\nwant    %+v", ev, want)
	}
}

func TestRecordTxRollsBackWithTheChange(t *testing.T) {
	t.Parallel()
	h := newHarness(t, Options{})
	boom := errors.New("boom")
	err := h.store.Tx(context.Background(), func(tx *sql.Tx) error {
		if err := h.rec.RecordTx(context.Background(), tx, Entry{Action: "thing.delete"}); err != nil {
			return err
		}
		return boom
	})
	if !errors.Is(err, boom) {
		t.Fatalf("Tx = %v", err)
	}
	if evs := h.all(t); len(evs) != 0 {
		t.Errorf("a rolled back entry was kept: %+v", evs)
	}
}

func TestRecordTxErrors(t *testing.T) {
	t.Parallel()
	h := newHarness(t, Options{})
	ctx := context.Background()
	err := h.store.Tx(ctx, func(tx *sql.Tx) error { return h.rec.RecordTx(ctx, tx, Entry{}) })
	if !errors.Is(err, ErrNoAction) {
		t.Errorf("RecordTx without an action = %v", err)
	}
	err = h.store.Tx(ctx, func(tx *sql.Tx) error {
		return h.rec.RecordTx(ctx, tx, Entry{Action: "a.b", Outcome: "maybe"})
	})
	if err == nil || !strings.Contains(err.Error(), "maybe") {
		t.Errorf("RecordTx with a bad outcome = %v", err)
	}
	// A read-only transaction can't take the insert.
	err = h.store.ReadTx(ctx, func(tx *sql.Tx) error { return h.rec.RecordTx(ctx, tx, Entry{Action: "a.b"}) })
	if err == nil || !strings.Contains(err.Error(), "recording a.b") {
		t.Errorf("RecordTx in a read-only transaction = %v", err)
	}
	if err := h.rec.Record(ctx, Entry{}); !errors.Is(err, ErrNoAction) {
		t.Errorf("Record without an action = %v", err)
	}
}

func TestRecordDefaultsAndOverrides(t *testing.T) {
	t.Parallel()
	h := newHarness(t, Options{})
	ctx, cancel := context.WithCancel(WithActor(context.Background(), Actor{Kind: KindUser, ID: "u1", Name: "vera"}))
	cancel() // a finished request's entry is still written
	at := start.Add(-time.Hour)
	h.record(t, ctx, Entry{Action: "vm.stop", Actor: &System, At: at, Target: Target{Type: "vm", ID: "v1"}})
	h.record(t, ctx, Entry{Action: "vm.start", Actor: &Actor{ID: "x"}})
	evs := h.all(t)
	if len(evs) != 2 {
		t.Fatalf("got %d entries", len(evs))
	}
	if got := evs[1]; got.Actor != System || !got.At.Equal(at) || got.Target.ID != "v1" || got.Details != "" {
		t.Errorf("system entry = %+v", got)
	}
	if got := evs[0].Actor; got != (Actor{Kind: KindAnonymous, ID: "x", Name: KindAnonymous}) {
		t.Errorf("an actor with no kind or name = %+v", got)
	}
}

func TestRecordCapsFields(t *testing.T) {
	t.Parallel()
	h := newHarness(t, Options{})
	long := strings.Repeat("a", 1000)
	ctx := WithRequest(context.Background(), Request{ID: long, ClientIP: long, Pattern: long})
	h.record(t, ctx, Entry{Action: long, Actor: &Actor{Kind: KindUser, ID: long, Name: long, TokenID: long},
		Target: Target{Type: long, ID: long, Name: long}, Code: long, Status: 1})
	ev := h.all(t)[0]
	for name, got := range map[string]int{
		"action": len(ev.Action), "actor id": len(ev.Actor.ID), "actor name": len(ev.Actor.Name),
		"token id": len(ev.Actor.TokenID), "client ip": len(ev.ClientIP), "request id": len(ev.RequestID),
		"request": len(ev.Request), "target type": len(ev.Target.Type), "target id": len(ev.Target.ID),
		"target name": len(ev.Target.Name), "code": len(ev.ErrorCode),
	} {
		if got >= 1000 {
			t.Errorf("%s was not cut: %d bytes", name, got)
		}
	}
}

func TestRecordOnClosedStore(t *testing.T) {
	t.Parallel()
	h := newHarness(t, Options{})
	if err := h.store.Close(); err != nil {
		t.Fatal(err)
	}
	if err := h.rec.Record(context.Background(), Entry{Action: "a.b"}); err == nil {
		t.Error("Record on a closed store returned nil")
	}
	// A failure is queued; writing it fails and is logged.
	h.record(t, context.Background(), Entry{Action: "a.b", Outcome: OutcomeFailure})
	h.rec.Flush()
	if !strings.Contains(h.logs.String(), "writing failure entries failed") {
		t.Errorf("logs = %s", h.logs)
	}
	if n, err := h.rec.Purge(context.Background()); err == nil || n != 0 {
		t.Errorf("Purge on a closed store = %d, %v", n, err)
	}
	h.rec.purgeLogged(context.Background())
	if !strings.Contains(h.logs.String(), "deleting expired entries failed") {
		t.Errorf("logs = %s", h.logs)
	}
}

func TestFailuresMergeWithinAMinute(t *testing.T) {
	t.Parallel()
	h := newHarness(t, Options{})
	ctx := WithRequest(context.Background(), Request{ClientIP: "198.51.100.7", Pattern: "POST /api/sign-in"})
	fail := Entry{Action: "auth.sign_in", Outcome: OutcomeFailure, Status: 401, Code: "unauthorized"}
	h.record(t, ctx, fail)
	h.rec.process(false)
	for range 3 {
		h.clock.Advance(time.Second)
		h.record(t, ctx, fail)
	}
	// Another client's failure is its own entry.
	h.record(t, WithRequest(context.Background(), Request{ClientIP: "203.0.113.9"}), fail)
	h.rec.process(false)
	if evs := h.all(t); len(evs) != 2 {
		t.Fatalf("after the first failures got %d entries, want 2: %+v", len(evs), evs)
	}
	// When the window ends, the repeats are written as one entry.
	h.clock.Advance(time.Minute)
	h.rec.process(false)
	evs := h.all(t)
	if len(evs) != 3 {
		t.Fatalf("got %d entries, want 3: %+v", len(evs), evs)
	}
	merged := evs[0]
	if merged.RepeatCount != 3 || !merged.At.Equal(start.Add(time.Second)) || !merged.LastAt.Equal(start.Add(3*time.Second)) {
		t.Errorf("merged entry = %+v", merged)
	}
	if merged.Status != 401 || merged.ErrorCode != "unauthorized" || merged.Outcome != OutcomeFailure {
		t.Errorf("merged entry lost its fields: %+v", merged)
	}
	// A failure after the window opens a new one at once.
	h.record(t, ctx, fail)
	h.rec.Flush()
	if evs := h.all(t); len(evs) != 4 {
		t.Errorf("got %d entries, want 4", len(evs))
	}
}

func TestFailureOfAKnownActorMergesByActor(t *testing.T) {
	t.Parallel()
	h := newHarness(t, Options{})
	vera := WithActor(context.Background(), Actor{Kind: KindUser, ID: "u1", Name: "vera"})
	h.record(t, WithRequest(vera, Request{ClientIP: "192.0.2.1"}), Entry{Action: "x.y", Outcome: OutcomeFailure})
	h.record(t, WithRequest(vera, Request{ClientIP: "192.0.2.2"}), Entry{Action: "x.y", Outcome: OutcomeFailure})
	h.rec.Flush()
	evs := h.all(t)
	if len(evs) != 2 || evs[0].RepeatCount != 1 || evs[1].RepeatCount != 1 {
		// First entry, then the repeat summary.
		t.Fatalf("entries = %+v", evs)
	}
}

func TestFailureCapPerMinute(t *testing.T) {
	t.Parallel()
	h := newHarness(t, Options{})
	for i := range maxRowsPerMinute + 10 {
		status := []int{400, 500, 0}[i%3]
		ctx := WithActor(context.Background(), Actor{Kind: KindUser, ID: fmt.Sprintf("u%d", i%13), Name: fmt.Sprintf("user%d", i%13)})
		h.record(t, ctx, Entry{Action: fmt.Sprintf("x.f%d", i), Outcome: OutcomeFailure, Status: status})
	}
	h.rec.process(false)
	if n := len(h.all(t)); n != maxRowsPerMinute {
		t.Fatalf("got %d entries in the first minute, want %d", n, maxRowsPerMinute)
	}
	// The next minute writes the count of what was held back.
	h.clock.Advance(time.Minute)
	h.rec.process(false)
	evs := h.all(t)
	sup := evs[0]
	if sup.Action != "audit.failures_suppressed" || sup.Actor != System || sup.Outcome != OutcomeFailure {
		t.Fatalf("newest entry = %+v", sup)
	}
	if !strings.Contains(sup.Details, `"total":10`) {
		t.Errorf("suppressed details = %s", sup.Details)
	}
	if !strings.Contains(h.logs.String(), "audit: failure entries suppressed") {
		t.Errorf("the suppression wasn't logged: %s", h.logs)
	}
}

func TestAggregatorBudgets(t *testing.T) {
	t.Parallel()
	emitted := func(a *aggregator, evs []Event) int {
		n := 0
		for _, ev := range evs {
			n += len(a.add(ev, ev.ClientIP+"/"+ev.Actor.ID+"/"+ev.Action, start))
		}
		return n
	}
	anon := func(ip string, n int) []Event {
		evs := make([]Event, n)
		for i := range evs {
			evs[i] = Event{Action: fmt.Sprintf("a%d", i), Status: 401, ClientIP: ip, Actor: Actor{Kind: KindAnonymous, Name: KindAnonymous}}
		}
		return evs
	}
	// One source writes at most maxRowsPerSource entries a minute.
	a := newAggregator()
	if n := emitted(a, anon("192.0.2.1", 30)); n != maxRowsPerSource {
		t.Errorf("one address emitted %d, want %d", n, maxRowsPerSource)
	}
	// IPv6 addresses in one /64 share a budget.
	a = newAggregator()
	evs := append(anon("2001:db8::1", 15), anon("2001:db8::2", 15)...)
	if n := emitted(a, evs); n != maxRowsPerSource {
		t.Errorf("one /64 emitted %d, want %d", n, maxRowsPerSource)
	}
	if n := emitted(a, anon("2001:db8:0:1::1", 5)); n != 5 {
		t.Errorf("another /64 emitted %d, want 5", n)
	}
	// Anonymous sources share maxAnonymousRowsPerMinute, and authenticated
	// actors still get the rest of the ceiling.
	a = newAggregator()
	evs = nil
	for i := range 10 {
		evs = append(evs, anon(fmt.Sprintf("198.51.100.%d", i), maxRowsPerSource)...)
	}
	if n := emitted(a, evs); n != maxAnonymousRowsPerMinute {
		t.Errorf("anonymous sources emitted %d, want %d", n, maxAnonymousRowsPerMinute)
	}
	evs = nil
	for i := range 10 {
		for j := range maxRowsPerSource {
			evs = append(evs, Event{Action: fmt.Sprintf("u%d", j), Status: 403, Actor: Actor{Kind: KindUser, ID: fmt.Sprint(i), Name: fmt.Sprintf("user%d", i)}})
		}
	}
	evs = append(evs, Event{Action: "sys", Actor: System})
	if n := emitted(a, evs); n != maxRowsPerMinute-maxAnonymousRowsPerMinute {
		t.Errorf("authenticated actors emitted %d, want %d", n, maxRowsPerMinute-maxAnonymousRowsPerMinute)
	}
	sup := a.tick(start, true)
	if len(sup) != 1 {
		t.Fatalf("suppressed entries = %+v", sup)
	}
	var d struct {
		Total   int64 `json:"total"`
		Sources []struct {
			Actor, IP, Action string
			Count             int64
		} `json:"sources"`
	}
	if err := json.Unmarshal([]byte(sup[0].Details), &d); err != nil {
		t.Fatal(err)
	}
	if d.Total != 200-maxAnonymousRowsPerMinute+201-(maxRowsPerMinute-maxAnonymousRowsPerMinute) || len(d.Sources) != topSuppressed {
		t.Errorf("suppressed details = %s", sup[0].Details)
	}
	for _, s := range d.Sources {
		if s.Count != 1 || s.Action == "" {
			t.Errorf("suppressed source = %+v", s)
		}
	}
}

func TestAggregatorTracksBoundedSources(t *testing.T) {
	t.Parallel()
	a := newAggregator()
	a.rollMinute(start)
	a.written = maxRowsPerMinute
	for i := range maxTracked + 10 {
		a.add(Event{Action: "x", Status: 401, ClientIP: fmt.Sprintf("10.0.%d.%d", i/250, i%250)}, fmt.Sprint(i), start)
	}
	for range 3 {
		a.suppress(Event{Action: "x", Status: 401, ClientIP: "10.0.0.0"}, 1)
	}
	if len(a.sources) != maxTracked {
		t.Errorf("tracked %d sources, want %d", len(a.sources), maxTracked)
	}
	sup := a.tick(start, true)
	if !strings.Contains(sup[0].Details, `"sources":[{"action":"x","actor":"","count":4,"ip":"10.0.0.0"},`) {
		t.Errorf("suppressed details = %.300s", sup[0].Details)
	}
	if got := ipPrefix("not an ip"); got != "not an ip" {
		t.Errorf("ipPrefix = %q", got)
	}
}

func TestFailureQueueOverflow(t *testing.T) {
	t.Parallel()
	h := newHarness(t, Options{})
	for range queueSize + 5 {
		h.record(t, context.Background(), Entry{Action: "x.y", Outcome: OutcomeFailure})
	}
	h.rec.Flush()
	var dropped *Event
	for _, ev := range h.all(t) {
		if ev.Action == "audit.dropped" {
			dropped = &ev
		}
	}
	if dropped == nil || dropped.Details != `{"count":5}` {
		t.Errorf("dropped entry = %+v", dropped)
	}
}

func TestAggregatorReopensAnExpiredWindow(t *testing.T) {
	t.Parallel()
	a := newAggregator()
	ev := Event{Action: "x", Status: 401, At: start}
	if out := a.add(ev, "k", start); len(out) != 1 {
		t.Fatalf("first failure emitted %d", len(out))
	}
	ev.At = start.Add(time.Second)
	if out := a.add(ev, "k", start.Add(time.Second)); len(out) != 0 {
		t.Fatalf("a repeat emitted %d", len(out))
	}
	ev.At = start.Add(2 * time.Minute)
	out := a.add(ev, "k", start.Add(2*time.Minute))
	if len(out) != 2 || out[0].RepeatCount != 1 || !out[1].LastAt.IsZero() {
		t.Errorf("after the window = %+v", out)
	}
}

func TestAggregatorWindowLimit(t *testing.T) {
	t.Parallel()
	a := newAggregator()
	var out []Event
	for i := range maxWindows + 2 {
		out = append(out, a.add(Event{Action: "x", Status: 404}, fmt.Sprint(i), start)...)
	}
	if len(out) != maxRowsPerSource {
		t.Errorf("emitted %d, want %d", len(out), maxRowsPerSource)
	}
	sup := a.tick(start, true)
	if len(sup) != 1 || !strings.Contains(sup[len(sup)-1].Details, `"4xx":`+fmt.Sprint(maxWindows+2-maxRowsPerSource)) {
		t.Errorf("suppressed = %+v", sup)
	}
	if got := statusClass(503); got != "5xx" {
		t.Errorf("statusClass(503) = %s", got)
	}
}

func TestPurgeDeletesExpiredEntriesInBatches(t *testing.T) {
	t.Parallel()
	retention := 30 * 24 * time.Hour
	h := newHarness(t, Options{PurgeBatch: 10, Retention: func() time.Duration { return retention }})
	ctx := context.Background()
	for i := range 25 {
		h.record(t, ctx, Entry{Action: "old.entry", At: start.Add(-retention - time.Duration(i+1)*time.Minute)})
	}
	for range 5 {
		h.record(t, ctx, Entry{Action: "new.entry", At: start.Add(-retention + time.Minute)})
	}
	n, err := h.rec.Purge(ctx)
	if err != nil || n != 25 {
		t.Fatalf("Purge = %d, %v, want 25", n, err)
	}
	for _, ev := range h.all(t) {
		if ev.Action != "new.entry" {
			t.Errorf("kept %+v", ev)
		}
	}
	if n, err := h.rec.Purge(ctx); err != nil || n != 0 {
		t.Errorf("second Purge = %d, %v", n, err)
	}
}

func TestRunFlushesPurgesAndDrains(t *testing.T) {
	t.Parallel()
	h := newHarness(t, Options{PurgeInterval: time.Hour, Retention: func() time.Duration { return 24 * time.Hour }})
	bg := context.Background()
	h.record(t, bg, Entry{Action: "old.one", At: start.Add(-48 * time.Hour)})
	ctx, cancel := context.WithCancel(bg)
	done := make(chan struct{})
	go func() { h.rec.Run(ctx); close(done) }()
	w := wait(t)
	if err := h.logs.WaitFor(w, `"count":1`); err != nil {
		t.Fatalf("no purge at start: %v\n%s", err, h.logs)
	}
	if err := h.clock.BlockUntil(w, 2); err != nil {
		t.Fatal(err)
	}
	h.record(t, bg, Entry{Action: "x.failed", Outcome: OutcomeFailure})
	h.clock.Advance(time.Second)
	if err := h.logs.WaitFor(w, "wrote failure entries"); err != nil {
		t.Fatalf("failures not written: %v", err)
	}
	h.record(t, bg, Entry{Action: "old.two", At: start.Add(-48 * time.Hour)})
	h.record(t, bg, Entry{Action: "old.three", At: start.Add(-48 * time.Hour)})
	h.clock.Advance(time.Hour)
	if err := h.logs.WaitFor(w, `"count":2`); err != nil {
		t.Fatalf("no hourly purge: %v\n%s", err, h.logs)
	}
	// A failure still queued when Run stops is written before it returns.
	h.record(t, bg, Entry{Action: "x.late", Outcome: OutcomeFailure})
	cancel()
	<-done
	got := map[string]bool{}
	for _, ev := range h.all(t) {
		got[ev.Action] = true
	}
	if !got["x.failed"] || !got["x.late"] || got["old.one"] || got["old.two"] {
		t.Errorf("entries after Run = %v", got)
	}
}
