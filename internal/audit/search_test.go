package audit

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/csv"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/query"
)

// seed records a known set of entries, one minute apart, oldest first.
func seed(t *testing.T, h *harness) {
	t.Helper()
	vera := &Actor{Kind: KindUser, ID: "u1", Name: "vera"}
	tok := &Actor{Kind: KindToken, ID: "u2", Name: "sam", TokenID: "t9"}
	entries := []Entry{
		{Actor: vera, Action: "user.update", Target: Target{Type: "user", ID: "u3", Name: "ana"},
			Before: map[string]any{"id": "u3", "role": "developer"}, After: map[string]any{"id": "u3", "role": "admin"}},
		{Actor: tok, Action: "vm.create", Target: Target{Type: "vm", ID: "v1", Name: "web-1"}},
		{Actor: &System, Action: "vm.stop", Target: Target{Type: "vm", ID: "v1", Name: "web-1"}, Details: map[string]any{"reason": "idle"}},
		{Actor: vera, Action: "user_key.add", Target: Target{Type: "ssh_key", ID: "k1"}},
		{Actor: vera, Action: "vm.delete", Outcome: OutcomeFailure, Status: 409, Code: "conflict", Target: Target{Type: "vm", ID: "v2"}},
	}
	ctx := WithRequest(context.Background(), Request{ClientIP: "192.0.2.10", ID: "req-a"})
	for i, e := range entries {
		e.At = start.Add(time.Duration(i) * time.Minute)
		// Failures are written straight in a transaction here, so the
		// test controls their order.
		if e.Outcome == OutcomeFailure {
			ev, err := h.rec.event(ctx, e)
			if err != nil {
				t.Fatal(err)
			}
			if err := h.store.Tx(ctx, func(tx *sql.Tx) error { return insert(ctx, tx, ev) }); err != nil {
				t.Fatal(err)
			}
			continue
		}
		h.record(t, ctx, e)
	}
}

func actions(evs []Event) string {
	out := make([]string, len(evs))
	for i, ev := range evs {
		out[i] = ev.Action
	}
	return strings.Join(out, ",")
}

func TestSearchFilters(t *testing.T) {
	t.Parallel()
	h := newHarness(t, Options{})
	seed(t, h)
	ctx := context.Background()
	for _, tc := range []struct {
		name string
		f    Filter
		want string
	}{
		{"all", Filter{}, "vm.delete,user_key.add,vm.stop,vm.create,user.update"},
		{"who", Filter{Query: "who:VERA"}, "vm.delete,user_key.add,user.update"},
		{"actor id", Filter{Query: "actor_id:u2"}, "vm.create"},
		{"actor kind", Filter{Query: "actor_kind:system"}, "vm.stop"},
		{"token", Filter{Query: "token:t9"}, "vm.create"},
		{"action prefix", Filter{Query: "action:vm.*"}, "vm.delete,vm.stop,vm.create"},
		{"action underscore is literal", Filter{Query: "action:user_*"}, "user_key.add"},
		{"action pattern", Filter{Query: "action:*.?dd"}, "user_key.add"},
		{"result alias", Filter{Query: "result:failed"}, "vm.delete"},
		{"not failed", Filter{Query: "-result:failed action:vm.*"}, "vm.stop,vm.create"},
		{"target", Filter{Query: "target:web-1"}, "vm.stop,vm.create"},
		{"target type and id", Filter{Query: "target_type:vm target_id:v2"}, "vm.delete"},
		{"status range", Filter{Query: "status:[400 TO 499]"}, "vm.delete"},
		{"status set", Filter{Query: "status:*"}, "vm.delete"},
		{"code", Filter{Query: "code:conflict"}, "vm.delete"},
		{"ip", Filter{Query: "ip:192.0.2.10 request_id:req-a action:user.update"}, "user.update"},
		{"free text in details", Filter{Query: "idle"}, "vm.stop"},
		{"details path", Filter{Query: "@after.role:admin"}, "user.update"},
		{"or", Filter{Query: "action:vm.create OR action:vm.stop"}, "vm.stop,vm.create"},
		{"list", Filter{Query: "action:(vm.create, user.update)"}, "vm.create,user.update"},
		{"from", Filter{From: start.Add(3 * time.Minute)}, "vm.delete,user_key.add"},
		{"to", Filter{To: start.Add(time.Minute)}, "user.update"},
		{"range", Filter{From: start.Add(time.Minute), To: start.Add(3 * time.Minute)}, "vm.stop,vm.create"},
	} {
		page, err := h.rec.Search(ctx, Query{Filter: tc.f})
		if err != nil {
			t.Errorf("%s: %v", tc.name, err)
			continue
		}
		if got := actions(page.Events); got != tc.want {
			t.Errorf("%s: got %s, want %s", tc.name, got, tc.want)
		}
	}
}

func TestSearchPaginates(t *testing.T) {
	t.Parallel()
	h := newHarness(t, Options{})
	seed(t, h)
	var got []string
	q := Query{Limit: 2}
	for pages := 0; ; pages++ {
		if pages > 3 {
			t.Fatal("too many pages")
		}
		page, err := h.rec.Search(context.Background(), q)
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, actions(page.Events))
		if page.NextCursor == "" {
			break
		}
		q.Cursor = page.NextCursor
	}
	if want := "vm.delete,user_key.add|vm.stop,vm.create|user.update"; strings.Join(got, "|") != want {
		t.Errorf("pages = %v, want %s", got, want)
	}
	page, err := h.rec.Search(context.Background(), Query{})
	if err != nil || len(page.Events) != 5 || page.NextCursor != "" {
		t.Errorf("default page = %d entries, cursor %q, %v", len(page.Events), page.NextCursor, err)
	}
}

func TestSearchErrors(t *testing.T) {
	t.Parallel()
	h := newHarness(t, Options{})
	ctx := context.Background()
	for name, q := range map[string]Query{
		"limit":         {Limit: MaxLimit + 1},
		"cursor base64": {Cursor: "!!!"},
		"cursor prefix": {Cursor: "djI6MQ"},
		"cursor id":     {Cursor: encodeCursor(0)},
		"range":         {Filter: Filter{From: start, To: start}},
	} {
		var fe *FilterError
		if _, err := h.rec.Search(ctx, q); !errors.As(err, &fe) || !errors.Is(err, ErrBadFilter) || !strings.Contains(err.Error(), fe.Msg) {
			t.Errorf("%s: err = %v, want a FilterError", name, err)
		}
	}
	_, err := h.rec.Search(ctx, Query{Filter: Filter{Query: "nope:1"}})
	var pe *query.ParseError
	if !errors.As(err, &pe) || pe.Col != 1 {
		t.Errorf("unknown field: err = %v", err)
	}
	if err := h.store.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := h.rec.Search(ctx, Query{}); err == nil {
		t.Error("Search on a closed store returned nil")
	}
}

func TestScanEventReportsBadRows(t *testing.T) {
	t.Parallel()
	h := newHarness(t, Options{})
	if _, err := h.store.DB().Exec(`INSERT INTO audit_events (at, actor_kind, actor_name, action, outcome, repeat_count)
		VALUES ('not a time', 'user', 'x', 'a.b', 'success', 1)`); err != nil {
		t.Fatal(err)
	}
	if _, err := h.rec.Search(context.Background(), Query{}); err == nil {
		t.Error("a row that doesn't scan was not reported")
	}
}

func TestCSVRecordAndSafeCell(t *testing.T) {
	t.Parallel()
	ev := Event{At: start, Actor: Actor{Kind: KindUser, Name: "=cmd()"}, Action: "a.b", Outcome: OutcomeFailure,
		Status: 500, LastAt: start.Add(time.Second), RepeatCount: 2, Target: Target{Name: "@x"}}
	rec := CSVRecord(ev)
	if len(rec) != len(CSVHeader) {
		t.Fatalf("record has %d cells, header %d", len(rec), len(CSVHeader))
	}
	if rec[3] != "'=cmd()" || rec[14] != "'@x" || rec[10] != "500" || rec[15] != "2" || rec[16] != "2026-12-16T12:00:01Z" {
		t.Errorf("record = %q", rec)
	}
	for in, want := range map[string]string{"": "", "+1": "'+1", "-1": "'-1", "\tx": "'\tx", "\rx": "'\rx", "ok": "ok"} {
		if got := SafeCell(in); got != want {
			t.Errorf("SafeCell(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestNegationMatchesRowsWithoutTheField(t *testing.T) {
	t.Parallel()
	h := newHarness(t, Options{})
	seed(t, h)
	for q, want := range map[string]string{
		"-status:409":        "user_key.add,vm.stop,vm.create,user.update",
		"-@after.role:admin": "vm.delete,user_key.add,vm.stop,vm.create",
		"-@reason:idle":      "vm.delete,user_key.add,vm.create,user.update",
		"NOT status:>400":    "user_key.add,vm.stop,vm.create,user.update",
		"-target_type:vm":    "user_key.add,user.update",
	} {
		page, err := h.rec.Search(context.Background(), Query{Filter: Filter{Query: q}})
		if err != nil {
			t.Fatalf("%s: %v", q, err)
		}
		if got := actions(page.Events); got != want {
			t.Errorf("%s = %s, want %s", q, got, want)
		}
	}
}

func TestExportStreamsInBatches(t *testing.T) {
	t.Parallel()
	h := newHarness(t, Options{})
	seed(t, h)
	h.rec.exportBatch = 2
	var buf bytes.Buffer
	flushes, befores := 0, 0
	ctx := WithActor(context.Background(), Actor{Kind: KindUser, ID: "admin1", Name: "root"})
	n, err := h.rec.Export(ctx, Filter{From: start, To: start.Add(time.Hour)}, &buf, ExportHooks{
		BeforeBatch: func() { befores++ },
		Flush:       func() { flushes++ },
	})
	if err != nil || n != 6 {
		t.Fatalf("Export = %d, %v", n, err)
	}
	if flushes != 4 || befores != 4 {
		t.Errorf("flushed %d and prepared %d times, want one per batch (4, the last empty)", flushes, befores)
	}
	rows, err := csv.NewReader(&buf).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	// The export records itself first, so it is in its own output.
	if len(rows) != 7 || strings.Join(rows[0], ",") != strings.Join(CSVHeader, ",") || rows[1][8] != ExportAction ||
		rows[1][3] != "root" || rows[2][8] != "vm.delete" || rows[6][8] != "user.update" {
		t.Errorf("rows = %q", rows)
	}
	if rows[1][17] != `{"from":"2026-12-16T12:00:00Z","query":"","to":"2026-12-16T13:00:00Z"}` {
		t.Errorf("export entry details = %q", rows[1][17])
	}
	if !strings.Contains(rows[6][17], `"role":"admin"`) {
		t.Errorf("details = %q", rows[6][17])
	}
	// The cap stops the export with a marker row, and a filter applies.
	h.rec.exportMax = 3
	buf.Reset()
	if n, err := h.rec.Export(context.Background(), Filter{}, &buf, ExportHooks{}); err != nil || n != 3 {
		t.Errorf("capped Export = %d, %v", n, err)
	}
	rows, err = csv.NewReader(&buf).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 5 || rows[4][0] != "# export stopped at 3 rows" || rows[4][1] != "" {
		t.Errorf("capped rows = %q", rows)
	}
	buf.Reset()
	if n, err := h.rec.Export(context.Background(), Filter{Query: "action:vm.*"}, &buf, ExportHooks{}); err != nil || n != 3 {
		t.Errorf("filtered Export = %d, %v", n, err)
	}
	if strings.Contains(buf.String(), "# export stopped") {
		t.Errorf("an export of exactly the cap has a marker: %s", buf.String())
	}
	// An empty export still has its header.
	buf.Reset()
	if n, err := h.rec.Export(context.Background(), Filter{Query: "action:none"}, &buf, ExportHooks{}); err != nil || n != 0 || buf.String() != strings.Join(CSVHeader, ",")+"\n" {
		t.Errorf("empty Export = %d, %v, %q", n, err, buf.String())
	}
}

type failWriter struct{}

func (failWriter) Write([]byte) (int, error) { return 0, errors.New("disk full") }

func TestExportErrors(t *testing.T) {
	t.Parallel()
	h := newHarness(t, Options{})
	seed(t, h)
	ctx := context.Background()
	if _, err := h.rec.Export(ctx, Filter{Query: "("}, &bytes.Buffer{}, ExportHooks{}); err == nil {
		t.Error("a bad query was accepted")
	}
	if _, err := h.rec.Export(ctx, Filter{}, failWriter{}, ExportHooks{}); err == nil || !strings.Contains(err.Error(), "disk full") {
		t.Errorf("a failing writer = %v", err)
	}
	h.rec.exporting.Store(true)
	if _, err := h.rec.Export(ctx, Filter{}, &bytes.Buffer{}, ExportHooks{}); !errors.Is(err, ErrExportRunning) {
		t.Errorf("a second export = %v", err)
	}
	h.rec.exporting.Store(false)
	// An export that can't record itself doesn't run.
	if err := h.store.Tx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `CREATE TRIGGER no_export BEFORE INSERT ON audit_events WHEN NEW.action = 'audit.export'
			BEGIN SELECT RAISE(ABORT, 'no exports'); END`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if _, err := h.rec.Export(ctx, Filter{}, &buf, ExportHooks{}); err == nil || buf.Len() != 0 {
		t.Errorf("an unrecorded export = %v, wrote %q", err, buf.String())
	}
	if err := h.store.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := h.rec.Export(ctx, Filter{}, &bytes.Buffer{}, ExportHooks{}); err == nil {
		t.Error("Export on a closed store returned nil")
	}
	if !h.rec.exporting.CompareAndSwap(false, false) {
		t.Error("a failed export kept the export slot")
	}
}

func TestExportListError(t *testing.T) {
	t.Parallel()
	h := newHarness(t, Options{})
	seed(t, h)
	ctx := context.Background()
	var buf bytes.Buffer
	_, err := h.rec.Export(ctx, Filter{}, &buf, ExportHooks{BeforeBatch: func() {
		// The read pool closes after the export recorded itself.
		_ = h.store.ReadDB().Close()
	}})
	if err == nil {
		t.Error("Export with a closed read pool returned nil")
	}
}

func purge(t *testing.T, h *harness, ctx context.Context, f Filter, reason string) (int64, error) {
	t.Helper()
	n, err := h.rec.PurgeMatching(ctx, PurgeRequest{Filter: f, Reason: reason, DryRun: true})
	if err != nil {
		return 0, err
	}
	return h.rec.PurgeMatching(ctx, PurgeRequest{Filter: f, Reason: reason, ExpectedCount: &n})
}

func TestPurgeMatching(t *testing.T) {
	t.Parallel()
	h := newHarness(t, Options{PurgeBatch: 2})
	seed(t, h)
	ctx := WithActor(context.Background(), Actor{Kind: KindUser, ID: "admin1", Name: "root"})
	// A dry run counts and deletes nothing.
	n, err := h.rec.PurgeMatching(ctx, PurgeRequest{Filter: Filter{Query: "who:vera"}, Reason: "why", DryRun: true})
	if err != nil || n != 3 || len(h.all(t)) != 5 {
		t.Fatalf("dry run = %d, %v", n, err)
	}
	// A real purge needs the count to be what it is now.
	wrong := int64(2)
	_, err = h.rec.PurgeMatching(ctx, PurgeRequest{Filter: Filter{Query: "who:vera"}, Reason: "why", ExpectedCount: &wrong})
	var cc *CountChangedError
	if !errors.As(err, &cc) || !errors.Is(err, ErrCountChanged) || cc.Matched != 3 || cc.Expected != 2 || !strings.Contains(err.Error(), "expected 2, 3 match now") {
		t.Fatalf("a stale count = %v", err)
	}
	n, err = purge(t, h, ctx, Filter{Query: "who:vera"}, "  GDPR request 12  ")
	if err != nil || n != 3 {
		t.Fatalf("PurgeMatching = %d, %v, want 3", n, err)
	}
	evs := h.all(t)
	if got := actions(evs); got != "audit.purge,vm.stop,vm.create" {
		t.Fatalf("left = %s", got)
	}
	p := evs[0]
	if p.Actor.Name != "root" || p.Target.Type != "audit_log" ||
		p.Details != `{"count":3,"query":"who:vera","reason":"GDPR request 12"}` {
		t.Errorf("purge entry = %+v", p)
	}
	// A purge never deletes successful purge entries, but does delete
	// failed and refused ones, and takes a time range.
	h.record(t, ctx, Entry{Action: PurgeDeniedAction})
	h.rec.enqueueFailure(Event{At: start, Actor: System, Action: PurgeAction, Outcome: OutcomeFailure, RepeatCount: 1}, "k")
	h.rec.Flush()
	h.clock.Advance(time.Hour)
	n, err = purge(t, h, ctx, Filter{From: start.Add(-time.Hour), To: start.Add(2 * time.Hour)}, "cleanup")
	if err != nil || n != 4 {
		t.Fatalf("second PurgeMatching = %d, %v", n, err)
	}
	evs = h.all(t)
	if got := actions(evs); got != "audit.purge,audit.purge" {
		t.Errorf("left = %s", got)
	}
	if !strings.Contains(evs[0].Details, `"from":"2026-12-16T11:00:00Z"`) || !strings.Contains(evs[0].Details, `"to":"2026-12-16T14:00:00Z"`) {
		t.Errorf("range details = %s", evs[0].Details)
	}
}

func TestPurgeMatchingRefuses(t *testing.T) {
	t.Parallel()
	h := newHarness(t, Options{})
	seed(t, h)
	ctx := context.Background()
	zero := int64(0)
	for name, p := range map[string]PurgeRequest{
		"no reason":   {Filter: Filter{Query: "who:vera"}, Reason: " ", DryRun: true},
		"long reason": {Filter: Filter{Query: "who:vera"}, Reason: strings.Repeat("x", MaxReasonBytes+1), DryRun: true},
		"no filter":   {Filter: Filter{Query: "  "}, Reason: "why", DryRun: true},
		"no count":    {Filter: Filter{Query: "who:vera"}, Reason: "why"},
		"bad range":   {Filter: Filter{From: start, To: start}, Reason: "why", ExpectedCount: &zero},
		"bad query":   {Filter: Filter{Query: "who:("}, Reason: "why", ExpectedCount: &zero},
	} {
		if n, err := h.rec.PurgeMatching(ctx, p); err == nil || n != 0 {
			t.Errorf("%s: PurgeMatching = %d, %v", name, n, err)
		}
	}
	if n := len(h.all(t)); n != 5 {
		t.Errorf("refused purges deleted entries: %d left", n)
	}
	// A purge that can't record itself deletes nothing.
	if err := h.store.Tx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `CREATE TRIGGER no_purge BEFORE INSERT ON audit_events WHEN NEW.action = 'audit.purge'
			BEGIN SELECT RAISE(ABORT, 'no purges'); END`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if n, err := purge(t, h, ctx, Filter{Query: "who:vera"}, "why"); err == nil || n != 0 || len(h.all(t)) != 5 {
		t.Errorf("an unrecorded purge = %d, %v", n, err)
	}
	if err := h.store.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := h.rec.PurgeMatching(ctx, PurgeRequest{Filter: Filter{Query: "x"}, Reason: "why", DryRun: true}); err == nil {
		t.Error("PurgeMatching on a closed store returned nil")
	}
}

func TestPurgeMatchingCountsOnlyWhatItSaw(t *testing.T) {
	t.Parallel()
	h := newHarness(t, Options{PurgeBatch: 1})
	for i := range 3 {
		h.record(t, context.Background(), Entry{Action: fmt.Sprintf("x.e%d", i)})
	}
	n, err := purge(t, h, context.Background(), Filter{Query: "action:x.*"}, "test")
	if err != nil || n != 3 {
		t.Fatalf("PurgeMatching = %d, %v", n, err)
	}
	if got := actions(h.all(t)); got != PurgeAction {
		t.Errorf("left = %s", got)
	}
}

func TestPurgeMatchingStopsPartWay(t *testing.T) {
	t.Parallel()
	h := newHarness(t, Options{PurgeBatch: 2})
	for i := range 5 {
		h.record(t, context.Background(), Entry{Action: fmt.Sprintf("x.e%d", i)})
	}
	ctx := context.Background()
	// The fourth entry can't be deleted, so the second batch fails.
	if err := h.store.Tx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `CREATE TRIGGER keep BEFORE DELETE ON audit_events WHEN OLD.action = 'x.e3'
			BEGIN SELECT RAISE(ABORT, 'kept'); END`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	n, err := purge(t, h, ctx, Filter{Query: "action:x.*"}, "test")
	var pe *PurgeError
	if !errors.As(err, &pe) || pe.Deleted != 2 || n != 2 || !strings.Contains(err.Error(), "after deleting 2 entries") || !strings.Contains(err.Error(), "kept") {
		t.Fatalf("PurgeMatching = %d, %v", n, err)
	}
	h.rec.Flush()
	evs := h.all(t)
	if got := actions(evs); got != "audit.purge,audit.purge,x.e4,x.e3,x.e2" {
		t.Fatalf("left = %s", got)
	}
	if evs[0].Outcome != OutcomeFailure || !strings.Contains(evs[0].Details, `"deleted":2`) || evs[0].Status != 500 {
		t.Errorf("failure entry = %+v", evs[0])
	}
}
