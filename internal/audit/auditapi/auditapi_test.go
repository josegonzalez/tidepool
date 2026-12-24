package auditapi

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/csv"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/josegonzalez/tidepool/internal/api/apitest"
	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/server"
	"github.com/josegonzalez/tidepool/internal/store"
	"github.com/josegonzalez/tidepool/internal/store/storetest"
)

var start = time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)

// allowAdmin admits every request as an admin.
func allowAdmin(*http.Request) error { return nil }

type harness struct {
	t     *testing.T
	store *store.Store
	rec   *audit.Recorder
	h     http.Handler
	v     *apitest.Validator
}

func newHarness(t *testing.T, authorize Authorizer) *harness {
	t.Helper()
	return newHarnessWith(t, authorize, audit.Options{})
}

func newHarnessWith(t *testing.T, authorize Authorizer, o audit.Options) *harness {
	t.Helper()
	st := storetest.New(t)
	fake := clock.NewFake(start)
	o.Store, o.Clock, o.Logger = st, fake, slog.New(slog.DiscardHandler)
	rec := audit.New(o)
	cfg := config.Default()
	srv := server.New(server.Options{
		Config:       func() *config.Config { return cfg },
		Logger:       slog.New(slog.DiscardHandler),
		Clock:        fake,
		Registry:     prometheus.NewRegistry(),
		Middleware:   []func(http.Handler) http.Handler{RecordWrites(rec, func() *config.Config { return cfg })},
		Mount:        Mount(Options{Recorder: rec, Authorize: authorize, Clock: fake}),
		MountStreams: MountStreams(Options{Recorder: rec, Authorize: authorize, Clock: fake}),
	})
	return &harness{t: t, store: st, rec: rec, h: srv.Handler(), v: apitest.New(t)}
}

func (h *harness) do(method, target string, body string) apitest.Response {
	h.t.Helper()
	var r io.Reader = http.NoBody
	if body != "" {
		r = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, target, r)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	return h.v.Serve(h.t, h.h, req)
}

func (h *harness) seed() {
	h.t.Helper()
	ctx := context.Background()
	vera := &audit.Actor{Kind: audit.KindUser, ID: "u1", Name: "vera"}
	for i, e := range []audit.Entry{
		{Actor: vera, Action: "user.update", Target: audit.Target{Type: "user", ID: "u3", Name: "ana"},
			Before: map[string]any{"role": "developer"}, After: map[string]any{"role": "admin"}},
		{Actor: &audit.System, Action: "vm.stop", Target: audit.Target{Type: "vm", ID: "v1"}},
		{Actor: &audit.Actor{Kind: audit.KindToken, ID: "u2", Name: "sam", TokenID: "t1"}, Action: "vm.create", Status: 202},
	} {
		e.At = start.Add(time.Duration(i) * time.Minute)
		if err := h.rec.Record(audit.WithRequest(ctx, audit.Request{ClientIP: "192.0.2.1", ID: "r1", Pattern: "POST /x"}), e); err != nil {
			h.t.Fatal(err)
		}
	}
	h.rec.Flush()
}

func errorCode(t *testing.T, r apitest.Response) gen.Error {
	t.Helper()
	var e gen.Error
	r.JSON(t, &e)
	return e
}

func TestDenyAllByDefault(t *testing.T) {
	t.Parallel()
	h := newHarness(t, nil)
	h.seed()
	for _, req := range []struct{ method, path, body string }{
		{http.MethodGet, "/api/admin/audit", ""},
		{http.MethodGet, "/api/admin/audit/export", ""},
		{http.MethodPost, "/api/admin/audit/purge", `{"confirm":"purge","reason":"x","q":"who:vera","expected_count":1}`},
	} {
		r := h.do(req.method, req.path, req.body)
		if r.StatusCode != http.StatusUnauthorized || errorCode(t, r).Error.Code != "unauthorized" {
			t.Errorf("%s %s = %d %s", req.method, req.path, r.StatusCode, r.Body)
		}
	}
	// Nothing was purged, and the refused purge is itself recorded.
	h.rec.Flush()
	page, err := h.rec.Search(context.Background(), audit.Query{Filter: audit.Filter{Query: "result:failed"}})
	if err != nil || len(page.Events) != 1 || page.Events[0].Action != audit.PurgeDeniedAction || page.Events[0].Status != 401 {
		t.Errorf("failure entries = %+v, %v", page.Events, err)
	}
}

func TestAuthorizerOutcomes(t *testing.T) {
	t.Parallel()
	for err, want := range map[error]int{
		ErrForbidden:             http.StatusForbidden,
		errors.New("db is down"): http.StatusInternalServerError,
	} {
		h := newHarness(t, func(*http.Request) error { return err })
		if r := h.do(http.MethodGet, "/api/admin/audit", ""); r.StatusCode != want {
			t.Errorf("authorizer error %v: status %d, want %d", err, r.StatusCode, want)
		}
	}
}

func TestList(t *testing.T) {
	t.Parallel()
	h := newHarness(t, allowAdmin)
	h.seed()
	r := h.do(http.MethodGet, "/api/admin/audit?limit=2", "")
	var page gen.AuditEventPage
	r.JSON(t, &page)
	if r.StatusCode != http.StatusOK || len(page.Items) != 2 || page.NextCursor == nil {
		t.Fatalf("first page = %d %s", r.StatusCode, r.Body)
	}
	tok := page.Items[0]
	if tok.Action != "vm.create" || tok.Actor.Kind != gen.AuditActorKindToken || *tok.Actor.TokenId != "t1" || *tok.Status != 202 ||
		*tok.ClientIp != "192.0.2.1" || *tok.RequestId != "r1" || *tok.Request != "POST /x" || tok.Target != nil || tok.Details != nil {
		t.Errorf("token entry = %s", r.Body)
	}
	r = h.do(http.MethodGet, "/api/admin/audit?limit=2&cursor="+url.QueryEscape(*page.NextCursor), "")
	page = gen.AuditEventPage{}
	r.JSON(t, &page)
	if len(page.Items) != 1 || page.NextCursor != nil {
		t.Fatalf("second page = %s", r.Body)
	}
	upd := page.Items[0]
	if upd.Action != "user.update" || upd.Target == nil || *upd.Target.Name != "ana" || upd.Details == nil ||
		(*upd.Details)["after"].(map[string]any)["role"] != "admin" {
		t.Errorf("update entry = %s", r.Body)
	}
	q := url.Values{"q": {"action:vm.* -who:sam"}, "from": {"2026-12-16T12:00:30Z"}, "to": {"2026-12-16T13:00:00Z"}}
	r = h.do(http.MethodGet, "/api/admin/audit?"+q.Encode(), "")
	page = gen.AuditEventPage{}
	r.JSON(t, &page)
	if len(page.Items) != 1 || page.Items[0].Action != "vm.stop" {
		t.Errorf("filtered = %s", r.Body)
	}
}

func TestListRejects(t *testing.T) {
	t.Parallel()
	h := newHarness(t, allowAdmin)
	for target, want := range map[string]string{
		"/api/admin/audit?q=" + url.QueryEscape("who:(vera"):                 "invalid_query",
		"/api/admin/audit?q=nope:1":                                          "invalid_query",
		"/api/admin/audit?from=yesterday":                                    "bad_request",
		"/api/admin/audit?to=soon":                                           "bad_request",
		"/api/admin/audit?limit=0":                                           "bad_request",
		"/api/admin/audit?limit=x":                                           "bad_request",
		"/api/admin/audit?cursor=nope":                                       "bad_request",
		"/api/admin/audit?from=2026-12-16T12:00:00Z&to=2026-12-16T12:00:00Z": "bad_request",
	} {
		r := h.do(http.MethodGet, target, "")
		e := errorCode(t, r)
		if r.StatusCode != http.StatusBadRequest || e.Error.Code != want {
			t.Errorf("%s = %d %s", target, r.StatusCode, r.Body)
		}
	}
	r := h.do(http.MethodGet, "/api/admin/audit?q="+url.QueryEscape("a OR"), "")
	e := errorCode(t, r)
	if e.Error.Details == nil || (*e.Error.Details)["column"] != float64(5) || !strings.Contains(e.Error.Message, "column 5") {
		t.Errorf("parse error = %s", r.Body)
	}
	if err := h.store.Close(); err != nil {
		t.Fatal(err)
	}
	if r := h.do(http.MethodGet, "/api/admin/audit", ""); r.StatusCode != http.StatusInternalServerError {
		t.Errorf("closed store = %d %s", r.StatusCode, r.Body)
	}
}

func TestExport(t *testing.T) {
	t.Parallel()
	h := newHarness(t, allowAdmin)
	h.seed()
	r := h.do(http.MethodGet, "/api/admin/audit/export?q="+url.QueryEscape("action:vm.*"), "")
	if r.StatusCode != http.StatusOK {
		t.Fatalf("export = %d %s", r.StatusCode, r.Body)
	}
	if cd := r.Header.Get("Content-Disposition"); cd != `attachment; filename="tidepool-audit-20261216T120000Z.csv"` {
		t.Errorf("Content-Disposition = %q", cd)
	}
	rows, err := csv.NewReader(bytes.NewReader(r.Body)).ReadAll()
	if err != nil || len(rows) != 3 || rows[1][8] != "vm.create" {
		t.Errorf("rows = %q, %v", rows, err)
	}
	// The export recorded itself.
	page, err := h.rec.Search(context.Background(), audit.Query{Filter: audit.Filter{Query: "action:" + audit.ExportAction}})
	if err != nil || len(page.Events) != 1 || page.Events[0].Details != `{"query":"action:vm.*"}` {
		t.Errorf("export entries = %+v, %v", page.Events, err)
	}
	// An empty export is the header row alone.
	r = h.do(http.MethodGet, "/api/admin/audit/export?q=action:none", "")
	if r.StatusCode != http.StatusOK || string(r.Body) != strings.Join(audit.CSVHeader, ",")+"\n" {
		t.Errorf("empty export = %d %q", r.StatusCode, r.Body)
	}
	if r := h.do(http.MethodGet, "/api/admin/audit/export?q=(", ""); r.StatusCode != http.StatusBadRequest {
		t.Errorf("bad query = %d", r.StatusCode)
	}
}

func TestExportBusyAndFailing(t *testing.T) {
	t.Parallel()
	h := newHarness(t, allowAdmin)
	h.seed()
	// Hold the export slot with an export blocked on its writer.
	release := make(chan struct{})
	held := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		_, err := h.rec.Export(context.Background(), audit.Filter{}, blockingWriter{held: held, release: release}, audit.ExportHooks{})
		done <- err
	}()
	<-held
	r := h.do(http.MethodGet, "/api/admin/audit/export", "")
	if r.StatusCode != http.StatusConflict || errorCode(t, r).Error.Code != "conflict" {
		t.Errorf("second export = %d %s", r.StatusCode, r.Body)
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if err := h.store.Close(); err != nil {
		t.Fatal(err)
	}
	if r := h.do(http.MethodGet, "/api/admin/audit/export", ""); r.StatusCode != http.StatusInternalServerError {
		t.Errorf("closed store = %d", r.StatusCode)
	}
}

// blockingWriter signals held on its first write and waits for release.
type blockingWriter struct {
	held    chan struct{}
	release chan struct{}
}

func (b blockingWriter) Write(p []byte) (int, error) {
	select {
	case <-b.held:
	default:
		close(b.held)
	}
	<-b.release
	return len(p), nil
}

// failingResponse fails every body write.
type failingResponse struct{ httptest.ResponseRecorder }

func (f *failingResponse) Write([]byte) (int, error) { return 0, errors.New("client went away") }

func TestExportAbortsAStartedResponse(t *testing.T) {
	t.Parallel()
	h := newHarness(t, allowAdmin)
	h.seed()
	a := &api{rec: h.rec, authorize: allowAdmin, clock: clock.NewFake(start)}
	w := &failingResponse{ResponseRecorder: *httptest.NewRecorder()}
	defer func() {
		if v := recover(); v != http.ErrAbortHandler {
			t.Errorf("recover() = %v, want http.ErrAbortHandler", v)
		}
		if w.Code != http.StatusOK || w.Header().Get("Content-Type") != "text/csv; charset=utf-8" {
			t.Errorf("headers = %d %v", w.Code, w.Header())
		}
	}()
	a.export(w, httptest.NewRequest(http.MethodGet, "/api/admin/audit/export", nil))
}

func TestPurge(t *testing.T) {
	t.Parallel()
	h := newHarness(t, allowAdmin)
	h.seed()
	const filter = `"confirm":"purge","reason":"remove test data","q":"actor_kind:system","from":"2026-12-16T00:00:00Z","to":"2026-12-17T00:00:00Z"`
	// A dry run counts, deletes nothing and isn't recorded.
	r := h.do(http.MethodPost, "/api/admin/audit/purge", `{`+filter+`,"dry_run":true}`)
	var res gen.AuditPurgeResult
	r.JSON(t, &res)
	if r.StatusCode != http.StatusOK || !res.DryRun || res.Matched != 1 || res.Deleted != 0 {
		t.Fatalf("dry run = %d %s", r.StatusCode, r.Body)
	}
	// A stale count is a conflict.
	r = h.do(http.MethodPost, "/api/admin/audit/purge", `{`+filter+`,"expected_count":2}`)
	if e := errorCode(t, r); r.StatusCode != http.StatusConflict || e.Error.Code != "conflict" || (*e.Error.Details)["matched"] != float64(1) {
		t.Fatalf("stale count = %d %s", r.StatusCode, r.Body)
	}
	r = h.do(http.MethodPost, "/api/admin/audit/purge", `{`+filter+`,"expected_count":1}`)
	res = gen.AuditPurgeResult{}
	r.JSON(t, &res)
	if r.StatusCode != http.StatusOK || res.DryRun || res.Matched != 1 || res.Deleted != 1 {
		t.Fatalf("purge = %d %s", r.StatusCode, r.Body)
	}
	h.rec.Flush()
	page, err := h.rec.Search(context.Background(), audit.Query{})
	if err != nil {
		t.Fatal(err)
	}
	var purges []audit.Event
	for _, ev := range page.Events {
		if ev.Action == "vm.stop" {
			t.Error("the purged entry is still there")
		}
		if ev.Action == audit.PurgeAction {
			purges = append(purges, ev)
		}
		if ev.Action == audit.PurgeDeniedAction && ev.Status != http.StatusConflict {
			t.Errorf("unexpected refused purge = %+v", ev)
		}
	}
	// One entry: the request's own success isn't recorded twice.
	if len(purges) != 1 || purges[0].Request != "POST /api/admin/audit/purge" ||
		!strings.Contains(purges[0].Details, `"reason":"remove test data"`) || !strings.Contains(purges[0].Details, `"count":1`) {
		t.Errorf("purge entries = %+v", purges)
	}
}

func TestPurgeRejects(t *testing.T) {
	t.Parallel()
	h := newHarness(t, allowAdmin)
	h.seed()
	for body, want := range map[string]string{
		`not json`: "bad_request",
		`{"confirm":"purge","reason":"x","q":"a","extra":1}`:                                         "bad_request",
		`{"confirm":"yes","reason":"x","q":"a"}`:                                                     "bad_request",
		`{"confirm":"purge","reason":"x"}`:                                                           "bad_request",
		`{"confirm":"purge","reason":"x","q":"a"}`:                                                   "bad_request",
		`{"confirm":"purge","reason":"x","q":"a","expected_count":"1"}`:                              "bad_request",
		`{"confirm":"purge","reason":" ","q":"a"}`:                                                   "bad_request",
		`{"confirm":"purge","reason":"x","q":"who:("}`:                                               "invalid_query",
		`{"confirm":"purge","reason":"x","from":"2026-12-16T12:00:00Z","to":"2026-12-16T12:00:00Z"}`: "bad_request",
	} {
		r := h.do(http.MethodPost, "/api/admin/audit/purge", body)
		if e := errorCode(t, r); r.StatusCode != http.StatusBadRequest || e.Error.Code != want {
			t.Errorf("%s = %d %s", body, r.StatusCode, r.Body)
		}
	}
	page, err := h.rec.Search(context.Background(), audit.Query{Filter: audit.Filter{Query: "-result:failed"}})
	if err != nil || len(page.Events) != 3 {
		t.Errorf("entries after refused purges = %d, %v", len(page.Events), err)
	}
	if err := h.store.Close(); err != nil {
		t.Fatal(err)
	}
	if r := h.do(http.MethodPost, "/api/admin/audit/purge", `{"confirm":"purge","reason":"x","q":"a","dry_run":true}`); r.StatusCode != http.StatusInternalServerError {
		t.Errorf("closed store = %d %s", r.StatusCode, r.Body)
	}
}

func TestPurgeNeedsJSON(t *testing.T) {
	t.Parallel()
	h := newHarness(t, allowAdmin)
	for _, ct := range []string{"", "text/plain", "application/x-www-form-urlencoded", "application/json; charset"} {
		req := httptest.NewRequest(http.MethodPost, "/api/admin/audit/purge", strings.NewReader(`{"confirm":"purge","reason":"x","q":"a","dry_run":true}`))
		if ct != "" {
			req.Header.Set("Content-Type", ct)
		}
		r := h.v.Serve(t, h.h, req)
		if e := errorCode(t, r); r.StatusCode != http.StatusUnsupportedMediaType || e.Error.Code != "unsupported_media_type" {
			t.Errorf("Content-Type %q = %d %s", ct, r.StatusCode, r.Body)
		}
	}
	req := httptest.NewRequest(http.MethodPost, "/api/admin/audit/purge", strings.NewReader(`{"confirm":"purge","reason":"x","q":"a","dry_run":true}`))
	req.Header.Set("Content-Type", "application/json; charset=utf-8")
	if r := h.v.Serve(t, h.h, req); r.StatusCode != http.StatusOK {
		t.Errorf("JSON with a charset = %d %s", r.StatusCode, r.Body)
	}
}

func TestPurgeStopsPartWay(t *testing.T) {
	t.Parallel()
	h := newHarnessWith(t, allowAdmin, audit.Options{PurgeBatch: 1})
	h.seed()
	ctx := context.Background()
	// The token's entry can't be deleted, so the purge's second batch fails.
	if err := h.store.Tx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `CREATE TRIGGER keep BEFORE DELETE ON audit_events WHEN OLD.action = 'vm.create'
			BEGIN SELECT RAISE(ABORT, 'kept'); END`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	r := h.do(http.MethodPost, "/api/admin/audit/purge", `{"confirm":"purge","reason":"x","q":"action:vm.*","expected_count":2}`)
	e := errorCode(t, r)
	if r.StatusCode != http.StatusInternalServerError || e.Error.Code != "internal_error" || (*e.Error.Details)["deleted"] != float64(1) {
		t.Fatalf("partial purge = %d %s", r.StatusCode, r.Body)
	}
	h.rec.Flush()
	page, err := h.rec.Search(ctx, audit.Query{Filter: audit.Filter{Query: "action:audit.*"}})
	if err != nil {
		t.Fatal(err)
	}
	// The purge entry and its failure entry, and no request entry besides.
	if len(page.Events) != 2 || page.Events[0].Outcome != audit.OutcomeFailure || page.Events[0].Request != "POST /api/admin/audit/purge" ||
		!strings.Contains(page.Events[0].Details, `"deleted":1`) || page.Events[1].Outcome != audit.OutcomeSuccess {
		t.Errorf("entries = %+v", page.Events)
	}
}

func TestToAPIAndDefaults(t *testing.T) {
	t.Parallel()
	ev := EventJSON(audit.Event{ID: 7, At: start, Details: "not json", LastAt: start.Add(time.Second), RepeatCount: 3,
		Actor: audit.Actor{Kind: audit.KindAnonymous, Name: "anonymous"}, Action: "a.b", Outcome: audit.OutcomeFailure})
	if ev.Id != "7" || ev.Details != nil || ev.LastAt == nil || !ev.LastAt.Equal(start.Add(time.Second)) {
		t.Errorf("toAPI = %+v", ev)
	}
	// A mount with neither an authorizer nor a clock denies everything.
	st := storetest.New(t)
	r := chi.NewRouter()
	Mount(Options{Recorder: audit.New(audit.Options{Store: st})})(r)
	MountStreams(Options{Recorder: audit.New(audit.Options{Store: st})})(r)
	for _, path := range []string{"/api/admin/audit", "/api/admin/audit/export"} {
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
		if w.Code != http.StatusUnauthorized {
			t.Errorf("default mount %s = %d", path, w.Code)
		}
	}
}

func TestBadInputFallback(t *testing.T) {
	t.Parallel()
	w := httptest.NewRecorder()
	badInput(w, errors.New("other"))
	if !strings.Contains(w.Body.String(), "The request is invalid.") {
		t.Errorf("body = %s", w.Body)
	}
	if deref(nil) != "" || timeText(nil) != "" {
		t.Error("nil helpers")
	}
}
