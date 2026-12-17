package audit

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/josegonzalez/tidepool/internal/query"
)

// Page sizes (PRD §13.1).
const (
	DefaultLimit = 50
	MaxLimit     = 200
)

// Export limits (Logpond §7.15): one export at a time server-wide, read in
// batches, at most ExportMaxRows rows.
const (
	ExportBatch   = 1000
	ExportMaxRows = 100000
)

var (
	// ErrBadFilter means a Filter or Query has an invalid value. The
	// error is a *FilterError saying which.
	ErrBadFilter = errors.New("audit: invalid filter")
	// ErrExportRunning means another export is running.
	ErrExportRunning = errors.New("audit: an export is already running")
)

// Filter selects entries: those matching the query, in the time range.
type Filter struct {
	// Query is in the search language of internal/query, over the fields
	// of Schema; "" matches every entry.
	Query string
	// From and To bound the entry's time: From <= at < To. Zero is open.
	From, To time.Time
}

// Schema is the audit log's search fields (Logpond §7.15), its free-text
// columns (action, actor name, target name and details) and its @ paths
// into the details JSON.
var Schema = query.Schema{
	Fields: map[string]query.Field{
		"who":         {Column: "actor_name"},
		"actor":       {Column: "actor_name"},
		"actor_id":    {Column: "actor_id"},
		"actor_kind":  {Column: "actor_kind"},
		"token":       {Column: "token_id"},
		"action":      {Column: "action"},
		"result":      {Column: "outcome", Aliases: map[string]string{"failed": OutcomeFailure, "ok": OutcomeSuccess}},
		"outcome":     {Column: "outcome", Aliases: map[string]string{"failed": OutcomeFailure, "ok": OutcomeSuccess}},
		"target":      {Column: "target_name"},
		"target_type": {Column: "target_type"},
		"target_id":   {Column: "target_id"},
		"ip":          {Column: "client_ip"},
		"request_id":  {Column: "request_id"},
		"request":     {Column: "request"},
		"status":      {Column: "status", Kind: query.Number},
		"code":        {Column: "error_code"},
	},
	FreeText: []string{"action", "actor_name", "target_name", "details"},
	JSON:     "details",
}

// Query is one page of a search.
type Query struct {
	Filter
	// Cursor is the NextCursor of the previous page, or "" for the
	// first.
	Cursor string
	// Limit is the page size: DefaultLimit when zero, at most MaxLimit.
	Limit int
}

// Page is one page of entries, newest first.
type Page struct {
	Events []Event
	// NextCursor fetches the next page; "" on the last one.
	NextCursor string
}

// FilterError is an invalid filter, cursor or limit. Msg says what is
// wrong, and is safe to show the caller. It matches ErrBadFilter.
type FilterError struct{ Msg string }

func (e *FilterError) Error() string { return ErrBadFilter.Error() + ": " + e.Msg }

// Is reports whether target is ErrBadFilter.
func (e *FilterError) Is(target error) bool { return target == ErrBadFilter }

func badFilter(format string, args ...any) error {
	return &FilterError{Msg: fmt.Sprintf(format, args...)}
}

// where compiles f into a WHERE clause (without the keyword) and its
// arguments. before, when above zero, keeps entries with a smaller id. A
// query that doesn't parse returns a *query.ParseError.
func (f Filter) where(before int64) (string, []any, error) {
	if !f.From.IsZero() && !f.To.IsZero() && !f.From.Before(f.To) {
		return "", nil, badFilter("from must be before to")
	}
	c, err := Schema.Compile(f.Query)
	if err != nil {
		return "", nil, err
	}
	conds, args := []string{c.Where}, c.Args
	if !f.From.IsZero() {
		conds, args = append(conds, "at >= ?"), append(args, f.From.UTC())
	}
	if !f.To.IsZero() {
		conds, args = append(conds, "at < ?"), append(args, f.To.UTC())
	}
	if before > 0 {
		conds, args = append(conds, "id < ?"), append(args, before)
	}
	return strings.Join(conds, " AND "), args, nil
}

// cursorPrefix versions the cursor format.
const cursorPrefix = "v1:"

func encodeCursor(id int64) string {
	return base64.RawURLEncoding.EncodeToString([]byte(cursorPrefix + strconv.FormatInt(id, 10)))
}

func decodeCursor(s string) (int64, error) {
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err == nil && strings.HasPrefix(string(b), cursorPrefix) {
		id, err := strconv.ParseInt(strings.TrimPrefix(string(b), cursorPrefix), 10, 64)
		if err == nil && id > 0 {
			return id, nil
		}
	}
	return 0, badFilter("cursor is not one this server returned")
}

// Search returns a page of the entries q selects, newest first. A query
// that doesn't parse returns a *query.ParseError, and an invalid range,
// cursor or limit a *FilterError.
func (r *Recorder) Search(ctx context.Context, q Query) (Page, error) {
	limit := q.Limit
	if limit <= 0 {
		limit = DefaultLimit
	}
	if limit > MaxLimit {
		return Page{}, badFilter("limit must be at most %d", MaxLimit)
	}
	var before int64
	if q.Cursor != "" {
		var err error
		if before, err = decodeCursor(q.Cursor); err != nil {
			return Page{}, err
		}
	}
	evs, err := r.list(ctx, q.Filter, before, limit+1)
	if err != nil {
		return Page{}, err
	}
	p := Page{Events: evs}
	if len(evs) > limit {
		p.Events = evs[:limit]
		p.NextCursor = encodeCursor(evs[limit-1].ID)
	}
	return p, nil
}

// eventColumns are the columns scanEvent reads, in order.
const eventColumns = `id, at, actor_kind, actor_id, actor_name, token_id, client_ip, request_id, request, action,
	outcome, target_type, target_id, target_name, details, status, error_code, repeat_count, last_at`

// list reads up to n entries f selects with an id below before (when
// above zero), newest first.
func (r *Recorder) list(ctx context.Context, f Filter, before int64, n int) ([]Event, error) {
	where, args, err := f.where(before)
	if err != nil {
		return nil, err
	}
	rows, err := r.store.ReadDB().QueryContext(ctx,
		`SELECT `+eventColumns+` FROM audit_events WHERE `+where+` ORDER BY id DESC LIMIT ?`, append(args, n)...)
	if err != nil {
		return nil, fmt.Errorf("audit: searching: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []Event
	for rows.Next() {
		ev, err := scanEvent(rows)
		if err != nil {
			return nil, fmt.Errorf("audit: searching: %w", err)
		}
		out = append(out, ev)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("audit: searching: %w", err)
	}
	return out, nil
}

func scanEvent(rows *sql.Rows) (Event, error) {
	var (
		ev                                        Event
		actorID, tokenID, ip, reqID, request      sql.NullString
		targetType, targetID, targetName, details sql.NullString
		code                                      sql.NullString
		status                                    sql.NullInt64
		lastAt                                    sql.NullTime
	)
	if err := rows.Scan(&ev.ID, &ev.At, &ev.Actor.Kind, &actorID, &ev.Actor.Name, &tokenID, &ip, &reqID, &request,
		&ev.Action, &ev.Outcome, &targetType, &targetID, &targetName, &details, &status, &code, &ev.RepeatCount, &lastAt); err != nil {
		return Event{}, err
	}
	ev.Actor.ID, ev.Actor.TokenID, ev.ClientIP, ev.RequestID, ev.Request = actorID.String, tokenID.String, ip.String, reqID.String, request.String
	ev.Target = Target{Type: targetType.String, ID: targetID.String, Name: targetName.String}
	ev.Details, ev.ErrorCode, ev.Status = details.String, code.String, int(status.Int64)
	ev.At = ev.At.UTC()
	if lastAt.Valid {
		ev.LastAt = lastAt.Time.UTC()
	}
	return ev, nil
}

// CSVHeader is the first row of an export.
var CSVHeader = []string{
	"time", "actor_kind", "actor_id", "actor_name", "token_id", "client_ip", "request_id", "request",
	"action", "outcome", "status", "error_code", "target_type", "target_id", "target_name",
	"repeat_count", "last_at", "details",
}

// CSVRecord renders ev as an export row, every cell made safe for
// spreadsheets.
func CSVRecord(ev Event) []string {
	status, lastAt := "", ""
	if ev.Status != 0 {
		status = strconv.Itoa(ev.Status)
	}
	if !ev.LastAt.IsZero() {
		lastAt = ev.LastAt.UTC().Format(time.RFC3339Nano)
	}
	cells := []string{
		ev.At.UTC().Format(time.RFC3339Nano), ev.Actor.Kind, ev.Actor.ID, ev.Actor.Name, ev.Actor.TokenID,
		ev.ClientIP, ev.RequestID, ev.Request, ev.Action, ev.Outcome, status, ev.ErrorCode,
		ev.Target.Type, ev.Target.ID, ev.Target.Name, strconv.Itoa(ev.RepeatCount), lastAt, ev.Details,
	}
	for i, c := range cells {
		cells[i] = SafeCell(c)
	}
	return cells
}

// SafeCell prefixes a cell a spreadsheet would read as a formula with a
// quote (the OWASP CSV injection rule): names and targets come from users.
func SafeCell(s string) string {
	if s == "" {
		return s
	}
	switch s[0] {
	case '=', '+', '-', '@', '\t', '\r':
		return "'" + s
	}
	return s
}

// CheckFilter returns the error Export would return for f, so a caller can
// answer a bad filter before it starts writing a response.
func CheckFilter(f Filter) error {
	_, _, err := f.where(0)
	return err
}

// ExportHooks lets an export's caller act around each batch.
type ExportHooks struct {
	// BeforeBatch, when not nil, runs before each batch is read, such as
	// to extend a response's write deadline.
	BeforeBatch func()
	// Flush, when not nil, runs after each batch is written, so a
	// response streams.
	Flush func()
}

// ExportStopped is the first cell of the row an export ends with when it
// stopped at its row limit with entries left.
const ExportStopped = "# export stopped at %d rows"

// Export writes the entries f selects to w as CSV, newest first, with the
// CSVHeader row first: at most ExportMaxRows rows, read ExportBatch at a
// time so the export never holds them all in memory. When more entries
// match, it ends with a row whose first cell is ExportStopped. Only one
// export runs at a time; another returns ErrExportRunning. Once it holds
// that lock, it records an audit.export entry with the filter, and doesn't
// export when that fails. It returns the number of rows written, header
// and marker excluded.
func (r *Recorder) Export(ctx context.Context, f Filter, w io.Writer, hooks ExportHooks) (int, error) {
	if err := CheckFilter(f); err != nil {
		return 0, err
	}
	if !r.exporting.CompareAndSwap(false, true) {
		return 0, ErrExportRunning
	}
	defer r.exporting.Store(false)
	details := map[string]any{"query": f.Query}
	if !f.From.IsZero() {
		details["from"] = f.From.UTC().Format(time.RFC3339Nano)
	}
	if !f.To.IsZero() {
		details["to"] = f.To.UTC().Format(time.RFC3339Nano)
	}
	if err := r.Record(ctx, Entry{Action: ExportAction, Target: Target{Type: "audit_log"}, Details: details}); err != nil {
		return 0, err
	}
	cw := csv.NewWriter(w)
	// A write error sticks in the csv.Writer, and Flush reports it.
	_ = cw.Write(CSVHeader)
	var before int64
	n := 0
	for {
		if hooks.BeforeBatch != nil {
			hooks.BeforeBatch()
		}
		limit := min(r.exportBatch, r.exportMax-n)
		if n == r.exportMax {
			// At the limit: look for one more entry, to say the export
			// stopped short.
			limit = 1
		}
		evs, err := r.list(ctx, f, before, limit)
		if err != nil {
			return n, err
		}
		if n == r.exportMax {
			if len(evs) > 0 {
				marker := make([]string, len(CSVHeader))
				marker[0] = fmt.Sprintf(ExportStopped, r.exportMax)
				_ = cw.Write(marker)
			}
			evs = nil
		}
		for _, ev := range evs {
			_ = cw.Write(CSVRecord(ev))
			n++
		}
		cw.Flush()
		if err := cw.Error(); err != nil {
			return n, fmt.Errorf("audit: exporting: %w", err)
		}
		if hooks.Flush != nil {
			hooks.Flush()
		}
		if len(evs) < limit {
			return n, nil
		}
		before = evs[len(evs)-1].ID
	}
}
