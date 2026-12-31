package ui

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/visible"
)

// auditView is the audit log page (PRD §7.27): the search form, a page
// of matching entries, newest first, the export link and the purge card.
type auditView struct {
	adminFrame
	// The search: the query and the range, as the form's fields hold
	// them (UTC, without a zone).
	Query, From, To string
	Events          []eventRow
	// Next links the next (older) page; Newest the first page, when this
	// isn't it.
	Next, Newest string
	ExportURL    string
	// Filtered is a search with a query or a range, which a purge needs.
	Filtered bool
	// Searched is false when the search couldn't run.
	Searched bool

	// The purge: its reason, and the count of the last dry run, which
	// the confirmation sends back.
	Reason  string
	Counted bool
	Count   int64
}

// eventRow is an entry in the list.
type eventRow struct {
	ID, At, AtISO               string
	Actor, ActorKind, ActorID   string
	Action, Outcome, Code       string
	Target, TargetType          string
	Status, Repeat              int
	IP, RequestID, Request, Det string
}

// formTime is how the range fields hold a time: datetime-local, in UTC.
const formTime = "2006-01-02T15:04"

// parseFormTime reads a range field: datetime-local (with or without
// seconds) in UTC, or RFC 3339.
func parseFormTime(name, v string) (time.Time, error) {
	v = strings.TrimSpace(v)
	if v == "" {
		return time.Time{}, nil
	}
	for _, layout := range []string{formTime, formTime + ":05", time.RFC3339Nano} {
		if t, err := time.Parse(layout, v); err == nil {
			return t.UTC(), nil
		}
	}
	return time.Time{}, &audit.FilterError{Msg: "the " + name + " time must be a date and time such as 2026-12-16T12:00, in UTC"}
}

// auditFilter reads the query and the range from vals.
func auditFilter(vals url.Values) (audit.Filter, error) {
	f := audit.Filter{Query: vals.Get("q")}
	var err error
	if f.From, err = parseFormTime("from", vals.Get("from")); err != nil {
		return f, err
	}
	if f.To, err = parseFormTime("to", vals.Get("to")); err != nil {
		return f, err
	}
	return f, audit.CheckFilter(f)
}

// searchQuery is the query string of a search, for links.
func searchQuery(vals url.Values) url.Values {
	q := url.Values{}
	for _, k := range []string{"q", "from", "to"} {
		if v := vals.Get(k); v != "" {
			q.Set(k, v)
		}
	}
	return q
}

func eventOf(ev audit.Event) eventRow {
	row := eventRow{
		ID: strconv.FormatInt(ev.ID, 10), At: ev.At.UTC().Format("Jan 2 15:04:05"), AtISO: ev.At.UTC().Format(time.RFC3339),
		Actor: ev.Actor.Name, ActorKind: ev.Actor.Kind, ActorID: ev.Actor.ID, Action: ev.Action, Outcome: ev.Outcome,
		Code: ev.ErrorCode, Status: ev.Status, Repeat: ev.RepeatCount, IP: ev.ClientIP, RequestID: ev.RequestID, Request: ev.Request,
	}
	row.TargetType = ev.Target.Type
	row.Target = ev.Target.Name
	if row.Target == "" {
		row.Target = ev.Target.ID
	}
	if ev.Details != "" {
		var buf bytes.Buffer
		if json.Indent(&buf, []byte(ev.Details), "", "  ") == nil {
			row.Det = visible.JSON(buf.String())
		} else {
			row.Det = visible.Text(ev.Details)
		}
	}
	return row
}

// loadAudit runs the search in vals. A search that can't run leaves the
// list empty and returns its error for the page to show.
func (u *UI) loadAudit(r *http.Request, vals url.Values) (*auditView, error) {
	v := &auditView{adminFrame: u.newFrame(adminAuditPage, "Audit log"), Query: vals.Get("q"), From: vals.Get("from"), To: vals.Get("to")}
	search := searchQuery(vals)
	f, err := auditFilter(vals)
	if err != nil {
		return v, err
	}
	// The export takes RFC 3339 times.
	export := url.Values{}
	if f.Query != "" {
		export.Set("q", f.Query)
	}
	if !f.From.IsZero() {
		export.Set("from", f.From.Format(time.RFC3339))
	}
	if !f.To.IsZero() {
		export.Set("to", f.To.Format(time.RFC3339))
	}
	exportURL := "/api/admin/audit/export"
	if len(export) > 0 {
		exportURL += "?" + export.Encode()
	}
	v.Filtered = strings.TrimSpace(f.Query) != "" || !f.From.IsZero() || !f.To.IsZero()
	cursor := vals.Get("cursor")
	page, err := u.audit.Search(r.Context(), audit.Query{Filter: f, Cursor: cursor})
	if err != nil {
		return v, err
	}
	// Only a search that runs is offered for export.
	v.Searched, v.ExportURL = true, exportURL
	for _, ev := range page.Events {
		v.Events = append(v.Events, eventOf(ev))
	}
	if page.NextCursor != "" {
		next := searchQuery(vals)
		next.Set("cursor", page.NextCursor)
		v.Next = adminAuditPage + "?" + next.Encode()
	}
	if cursor != "" {
		v.Newest = adminAuditPage
		if len(search) > 0 {
			v.Newest += "?" + search.Encode()
		}
	}
	return v, nil
}

func (u *UI) auditPage(w http.ResponseWriter, r *http.Request) {
	// A search that can't run shows the page with its error.
	v, err := u.loadAudit(r, r.URL.Query())
	u.renderAdmin(w, r, http.StatusOK, "admin-audit", "Audit log", v, err)
}

// purgeAudit counts the entries a purge would delete (a dry run), or,
// with that count and the confirmation, deletes them (PRD §7.27). A
// purge refused before it runs is recorded as audit.purge_denied, and a
// dry run isn't recorded, as in the API.
func (u *UI) purgeAudit(w http.ResponseWriter, r *http.Request) {
	audit.Annotate(r.Context(), audit.PurgeDeniedAction, audit.Target{Type: "audit_log"}, nil)
	if fp := parseForm(w, r, maxFormBody); fp != nil {
		v, _ := u.loadAudit(r, url.Values{})
		u.renderAdmin(w, r, 0, "admin-audit", "Audit log", v, fp)
		return
	}
	f := r.PostForm
	v, err := u.loadAudit(r, f)
	v.Reason = f.Get("reason")
	if err != nil {
		u.renderAdmin(w, r, 0, "admin-audit", "Audit log", v, err)
		return
	}
	filter, _ := auditFilter(f)
	req := audit.PurgeRequest{Filter: filter, Reason: v.Reason}
	if f.Get("step") != "purge" {
		audit.Skip(r.Context())
		req.DryRun = true
		n, err := u.audit.PurgeMatching(r.Context(), req)
		if err == nil {
			v.Counted, v.Count = true, n
		}
		u.renderAdmin(w, r, http.StatusOK, "admin-audit", "Audit log", v, err)
		return
	}
	expected, perr := strconv.ParseInt(f.Get("expected_count"), 10, 64)
	switch {
	case perr != nil || expected < 0:
		err = errPurgeExpected
	case f.Get("confirm") != "purge":
		v.Counted, v.Count = true, expected
		err = errPurgeConfirm
	}
	if err != nil {
		u.renderAdmin(w, r, 0, "admin-audit", "Audit log", v, err)
		return
	}
	req.ExpectedCount = &expected
	n, err := u.audit.PurgeMatching(r.Context(), req)
	if err != nil {
		if cc, ok := errors.AsType[*audit.CountChangedError](err); ok {
			// Offer the new count to confirm instead.
			v.Counted, v.Count = true, cc.Matched
		}
		u.renderAdmin(w, r, 0, "admin-audit", "Audit log", v, err)
		return
	}
	// The list no longer holds what was deleted.
	v, _ = u.loadAudit(r, f)
	v.Notice = "Deleted " + strconv.FormatInt(n, 10) + " audit entries. The purge is recorded in the audit log."
	u.renderAdmin(w, r, http.StatusOK, "admin-audit", "Audit log", v, nil)
}
