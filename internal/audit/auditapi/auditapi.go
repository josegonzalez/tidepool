// Package auditapi serves the audit log's admin API (PRD §13.8
// /api/admin/audit): search, CSV export and purge, behind an authorization hook
// that denies every request until sign-in and roles supply an admin check.
// It also builds the middleware that records write requests.
package auditapi

import (
	"encoding/json"
	"errors"
	"fmt"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/query"
	"github.com/josegonzalez/tidepool/internal/server"
)

var (
	// ErrUnauthenticated means the request has no valid session or token.
	ErrUnauthenticated = errors.New("auditapi: not signed in")
	// ErrForbidden means the caller is signed in but isn't an admin.
	ErrForbidden = errors.New("auditapi: admins only")
)

// Authorizer decides whether a request may read the audit log, which only
// admins may. It returns nil to allow the request, ErrUnauthenticated (401)
// or ErrForbidden (403) to refuse it, or another error (500) when it
// couldn't decide.
type Authorizer func(r *http.Request) error

// DenyAll refuses every request as unauthenticated. It is the Authorizer
// until sign-in (#23) and roles (#24) provide an admin check, so the audit
// log is never readable without one.
func DenyAll(*http.Request) error { return ErrUnauthenticated }

// Options configures the routes.
type Options struct {
	// Recorder holds the audit log. Required.
	Recorder *audit.Recorder
	// Authorize admits admins. Nil means DenyAll.
	Authorize Authorizer
	// Clock names export files; the system clock by default.
	Clock clock.Clock
}

type api struct {
	rec       *audit.Recorder
	authorize Authorizer
	clock     clock.Clock
}

func newAPI(o Options) *api {
	a := &api{rec: o.Recorder, authorize: o.Authorize, clock: o.Clock}
	if a.authorize == nil {
		a.authorize = DenyAll
	}
	if a.clock == nil {
		a.clock = clock.New()
	}
	return a
}

// Mount returns the function that adds the search route to a router, for
// server.Options.Mount. It runs o.Authorize first.
func Mount(o Options) func(chi.Router) {
	a := newAPI(o)
	return func(r chi.Router) {
		r.With(a.guard).Get("/api/admin/audit", a.list)
	}
}

// MountStreams returns the function that adds the export and purge routes
// to a router, for server.Options.MountStreams: they can run longer than
// the request timeout, the export bounded instead by a write deadline
// extended before each batch. Every route runs o.Authorize first.
func MountStreams(o Options) func(chi.Router) {
	a := newAPI(o)
	return func(r chi.Router) {
		r.With(a.guard).Get("/api/admin/audit/export", a.export)
		// The purge is named before the guard runs, so a refused purge is
		// recorded as one.
		r.With(namePurge, a.guard).Post("/api/admin/audit/purge", a.purge)
	}
}

// exportWriteWindow is how long each batch of an export may take to reach
// the client.
const exportWriteWindow = 30 * time.Second

// RecordWrites returns the middleware that records write requests with
// rec, for server.Options.Middleware. The client address follows
// auth.proxy in the configuration cfg returns.
func RecordWrites(rec *audit.Recorder, cfg func() *config.Config) func(http.Handler) http.Handler {
	return rec.Middleware(audit.MiddlewareOptions{
		ClientIP:  func(r *http.Request) string { return server.ClientIP(r, cfg().Auth.Proxy) },
		RequestID: server.RequestID,
	})
}

// namePurge names a purge request's audit entry audit.purge_denied, for a
// purge refused before it runs; one that runs records its own audit.purge
// entry instead.
func namePurge(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		audit.Annotate(r.Context(), audit.PurgeDeniedAction, audit.Target{Type: "audit_log"}, nil)
		next.ServeHTTP(w, r)
	})
}

// guard runs the Authorizer before the routes.
func (a *api) guard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch err := a.authorize(r); {
		case err == nil:
			next.ServeHTTP(w, r)
		case errors.Is(err, ErrUnauthenticated):
			server.WriteError(w, http.StatusUnauthorized, "unauthorized", "Sign in as an admin to read the audit log.")
		case errors.Is(err, ErrForbidden):
			server.WriteError(w, http.StatusForbidden, "forbidden", "Only admins can read the audit log.")
		default:
			internalError(w)
		}
	})
}

func internalError(w http.ResponseWriter) {
	server.WriteError(w, http.StatusInternalServerError, "internal_error", "The server failed; the request ID names it in the server log.")
}

// badInput answers 400 for a filter, query or body that isn't valid: a
// query that doesn't parse is invalid_query with its column in details,
// anything else bad_request.
func badInput(w http.ResponseWriter, err error) {
	if pe, ok := errors.AsType[*query.ParseError](err); ok {
		server.WriteJSON(w, http.StatusBadRequest, gen.Error{Error: gen.ErrorBody{
			Code:    "invalid_query",
			Message: fmt.Sprintf("The query is invalid at column %d: %s.", pe.Col, pe.Msg),
			Details: &map[string]any{"column": pe.Col},
		}})
		return
	}
	msg := "The request is invalid."
	if fe, ok := errors.AsType[*audit.FilterError](err); ok {
		msg = strings.ToUpper(fe.Msg[:1]) + fe.Msg[1:] + "."
	}
	server.WriteError(w, http.StatusBadRequest, "bad_request", msg)
}

// parseTime reads an optional RFC 3339 time named name.
func parseTime(name, v string) (time.Time, error) {
	if v == "" {
		return time.Time{}, nil
	}
	t, err := time.Parse(time.RFC3339Nano, v)
	if err != nil {
		return time.Time{}, &audit.FilterError{Msg: name + " must be an RFC 3339 time, such as 2026-12-16T12:00:00Z"}
	}
	return t, nil
}

// newFilter builds and checks a filter from q, from and to.
func newFilter(q, from, to string) (audit.Filter, error) {
	f := audit.Filter{Query: q}
	var err error
	if f.From, err = parseTime("from", from); err != nil {
		return f, err
	}
	if f.To, err = parseTime("to", to); err != nil {
		return f, err
	}
	return f, audit.CheckFilter(f)
}

// filter reads the q, from and to query parameters.
func filter(r *http.Request) (audit.Filter, error) {
	v := r.URL.Query()
	return newFilter(v.Get("q"), v.Get("from"), v.Get("to"))
}

func (a *api) list(w http.ResponseWriter, r *http.Request) {
	f, err := filter(r)
	if err != nil {
		badInput(w, err)
		return
	}
	q := audit.Query{Filter: f, Cursor: r.URL.Query().Get("cursor")}
	if v := r.URL.Query().Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > audit.MaxLimit {
			badInput(w, &audit.FilterError{Msg: fmt.Sprintf("limit must be a number from 1 to %d", audit.MaxLimit)})
			return
		}
		q.Limit = n
	}
	page, err := a.rec.Search(r.Context(), q)
	if errors.Is(err, audit.ErrBadFilter) {
		badInput(w, err)
		return
	}
	if err != nil {
		internalError(w)
		return
	}
	out := gen.AuditEventPage{Items: make([]gen.AuditEvent, 0, len(page.Events))}
	for _, ev := range page.Events {
		out.Items = append(out.Items, toAPI(ev))
	}
	if page.NextCursor != "" {
		out.NextCursor = &page.NextCursor
	}
	server.WriteJSON(w, http.StatusOK, out)
}

// toAPI converts an entry to its API shape.
func toAPI(ev audit.Event) gen.AuditEvent {
	out := gen.AuditEvent{
		Id:          strconv.FormatInt(ev.ID, 10),
		At:          ev.At,
		Actor:       gen.AuditActor{Kind: gen.AuditActorKind(ev.Actor.Kind), Name: ev.Actor.Name, Id: opt(ev.Actor.ID), TokenId: opt(ev.Actor.TokenID)},
		ClientIp:    opt(ev.ClientIP),
		RequestId:   opt(ev.RequestID),
		Request:     opt(ev.Request),
		Action:      ev.Action,
		Outcome:     gen.AuditOutcome(ev.Outcome),
		ErrorCode:   opt(ev.ErrorCode),
		RepeatCount: ev.RepeatCount,
	}
	if ev.Target != (audit.Target{}) {
		out.Target = &gen.AuditTarget{Type: opt(ev.Target.Type), Id: opt(ev.Target.ID), Name: opt(ev.Target.Name)}
	}
	if ev.Details != "" {
		var d map[string]any
		if json.Unmarshal([]byte(ev.Details), &d) == nil {
			out.Details = &d
		}
	}
	if ev.Status != 0 {
		out.Status = &ev.Status
	}
	if !ev.LastAt.IsZero() {
		out.LastAt = &ev.LastAt
	}
	return out
}

func opt(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

func (a *api) export(w http.ResponseWriter, r *http.Request) {
	f, err := filter(r)
	if err != nil {
		badInput(w, err)
		return
	}
	name := "tidepool-audit-" + a.clock.Now().UTC().Format("20060102T150405Z") + ".csv"
	sw := &startWriter{w: w, name: name}
	rc := http.NewResponseController(w)
	_, err = a.rec.Export(r.Context(), f, sw, audit.ExportHooks{
		// A network deadline is wall-clock time, not the injected clock's.
		BeforeBatch: func() { _ = rc.SetWriteDeadline(time.Now().Add(exportWriteWindow)) },
		Flush:       func() { _ = rc.Flush() },
	})
	switch {
	case err == nil:
		sw.start() // an export with no rows still sends its header row
	case sw.started:
		// The status is sent: abort the response, so the client sees a
		// broken download rather than a short file that looks complete.
		panic(http.ErrAbortHandler)
	case errors.Is(err, audit.ErrExportRunning):
		server.WriteError(w, http.StatusConflict, "conflict", "Another audit log export is running; try again when it ends.")
	default:
		internalError(w)
	}
}

// startWriter sends the CSV response's headers before its first byte, so
// an export that fails before writing anything can still answer with an
// error.
type startWriter struct {
	w       http.ResponseWriter
	name    string
	started bool
}

func (s *startWriter) start() {
	if s.started {
		return
	}
	s.started = true
	h := s.w.Header()
	h.Set("Content-Type", "text/csv; charset=utf-8")
	h.Set("Content-Disposition", `attachment; filename="`+s.name+`"`)
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Cache-Control", "no-store")
	s.w.WriteHeader(http.StatusOK)
}

func (s *startWriter) Write(b []byte) (int, error) {
	s.start()
	return s.w.Write(b)
}

// PurgeConfirmation is the value a purge request's confirm field must
// have.
const PurgeConfirmation = "purge"

// maxPurgeBody caps a purge request's body.
const maxPurgeBody = 16 << 10

func (a *api) purge(w http.ResponseWriter, r *http.Request) {
	if mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || mt != "application/json" {
		server.WriteError(w, http.StatusUnsupportedMediaType, "unsupported_media_type", "The body must be JSON, sent as application/json.")
		return
	}
	var body gen.AuditPurgeRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxPurgeBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&body); err != nil {
		badInput(w, &audit.FilterError{Msg: "the body must be a JSON object with confirm, reason, q, from, to, dry_run and expected_count"})
		return
	}
	if body.Confirm != PurgeConfirmation {
		badInput(w, &audit.FilterError{Msg: `confirm must be "` + PurgeConfirmation + `" to delete audit entries`})
		return
	}
	f, err := newFilter(deref(body.Q), timeText(body.From), timeText(body.To))
	if err != nil {
		badInput(w, err)
		return
	}
	dry := body.DryRun != nil && *body.DryRun
	if dry {
		// A dry run reads, like a search, and isn't recorded.
		audit.Skip(r.Context())
	}
	n, err := a.rec.PurgeMatching(r.Context(), audit.PurgeRequest{Filter: f, Reason: body.Reason, DryRun: dry, ExpectedCount: body.ExpectedCount})
	if errors.Is(err, audit.ErrBadFilter) {
		badInput(w, err)
		return
	}
	if cc, ok := errors.AsType[*audit.CountChangedError](err); ok {
		server.WriteJSON(w, http.StatusConflict, gen.Error{Error: gen.ErrorBody{
			Code:    "conflict",
			Message: fmt.Sprintf("%d entries match now, not %d; run a dry run again.", cc.Matched, cc.Expected),
			Details: &map[string]any{"matched": cc.Matched},
		}})
		return
	}
	if pe, ok := errors.AsType[*audit.PurgeError](err); ok {
		server.WriteJSON(w, http.StatusInternalServerError, gen.Error{Error: gen.ErrorBody{
			Code:    "internal_error",
			Message: fmt.Sprintf("The purge stopped after deleting %d entries; the request ID names the failure in the server log.", pe.Deleted),
			Details: &map[string]any{"deleted": pe.Deleted},
		}})
		return
	}
	if err != nil {
		internalError(w)
		return
	}
	if dry {
		server.WriteJSON(w, http.StatusOK, gen.AuditPurgeResult{DryRun: true, Matched: n})
		return
	}
	server.WriteJSON(w, http.StatusOK, gen.AuditPurgeResult{Matched: *body.ExpectedCount, Deleted: n})
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// timeText formats an optional time for newFilter.
func timeText(t *time.Time) string {
	if t == nil {
		return ""
	}
	return t.Format(time.RFC3339Nano)
}
