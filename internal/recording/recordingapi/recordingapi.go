// Package recordingapi serves sessions and their recordings (PRD §7.15,
// §13.4): listing and reading sessions under /api/sessions, and
// downloading a recording as its .cast file, and fetching an archived
// recording back from the archive (§7.16). A developer sees their own
// sessions and the sessions on their servers; an admin acting as one
// sees every session, and an API token limited to servers only the
// sessions on those, as for servers (§13.2). A session the caller can't
// see answers 404, as one that doesn't exist does.
//
// The list searches (§7.30.1) with q, in the search language of
// internal/query over search.Schema: metadata, and the recorded text
// through the FTS5 index, with snippets of where each session matched.
// With q, a developer whose permission sets give recordings.search all
// searches every session (§7.30.2); reading one still follows the rules
// above. Watching and exporting by permission set come with their
// features.
package recordingapi

import (
	"context"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"slices"
	"strconv"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/permissions"
	"github.com/josegonzalez/tidepool/internal/pki"
	"github.com/josegonzalez/tidepool/internal/query"
	"github.com/josegonzalez/tidepool/internal/recording"
	"github.com/josegonzalez/tidepool/internal/recording/search"
	"github.com/josegonzalez/tidepool/internal/server"
)

// Page sizes, PRD §13.1.
const (
	defaultLimit = 50
	maxLimit     = 200
)

// Snippets: how many a listed session shows, and the most matches a
// session's search returns.
const (
	listMatches    = 3
	sessionMatches = 200
)

// Sees reports whether the principal may see the session: its user, the
// owner of its server, or an admin acting as one, through a token that
// isn't limited to other servers. A token limited to servers sees no
// registered host's session.
func Sees(p *auth.Principal, s recording.Session) bool {
	if p == nil || (s.TargetKind == pki.KindVM && !p.AllowsServer(s.TargetID)) ||
		(s.TargetKind != pki.KindVM && p.ServerLimited()) {
		return false
	}
	return p.ActsAsAdmin() || s.UserID == p.User.ID || (s.OwnerID != "" && s.OwnerID == p.User.ID)
}

// What a user a server is shared with does with another user's session
// there (§7.17.1), beyond seeing it, which takes view_sessions: each
// needs its level of the permission sets' recordings to be shared or
// all (§7.26.4).
const (
	LevelSee    = ""
	LevelWatch  = "watch"
	LevelSearch = "search"
	LevelExport = "export"
)

// level is the recordings level a document holds for what.
func level(r permissions.Recordings, what string) string {
	switch what {
	case LevelWatch:
		return r.Watch
	case LevelSearch:
		return r.Search
	case LevelExport:
		return r.Export
	}
	return permissions.RecordingsShared
}

// SeesShared reports whether the principal may see the session, and do
// what with its recording: Sees, or the session is on a server shared
// with them, their grants there hold view_sessions and, for a level
// other than LevelSee, their recordings level for it isn't none.
func SeesShared(ctx context.Context, p *auth.Principal, s recording.Session, what string) (bool, error) {
	if Sees(p, s) {
		return true, nil
	}
	if p == nil || s.TargetKind != pki.KindVM {
		return false, nil
	}
	a, err := p.ServerAccess(ctx, s.TargetID)
	if err != nil {
		return false, err
	}
	return a.Can(permissions.ServerViewSessions) && level(a.Permissions.Recordings, what) != permissions.RecordingsNone, nil
}

// Visible returns the session with the id when the principal sees it
// (SeesShared with LevelSee), and recording.ErrNotFound when it doesn't.
func Visible(ctx context.Context, svc *recording.Service, p *auth.Principal, id string) (recording.Session, error) {
	return VisibleFor(ctx, svc, p, id, LevelSee)
}

// VisibleFor returns the session with the id when the principal may do
// what with it (SeesShared), and recording.ErrNotFound when not.
func VisibleFor(ctx context.Context, svc *recording.Service, p *auth.Principal, id, what string) (recording.Session, error) {
	s, err := svc.Get(ctx, id)
	if err != nil {
		return recording.Session{}, err
	}
	ok, err := SeesShared(ctx, p, s, what)
	if err != nil {
		return recording.Session{}, err
	}
	if !ok {
		return recording.Session{}, recording.ErrNotFound
	}
	return s, nil
}

// NarrowShared limits f as NarrowSearch does, and adds the sessions on
// the servers shared with the principal that they may do what with
// (SeesShared).
func NarrowShared(ctx context.Context, p *auth.Principal, all bool, what string, f *recording.Filter) error {
	NarrowSearch(p, all, f)
	if f.VisibleTo == "" {
		return nil
	}
	shared, err := p.SharedServers(ctx)
	if err != nil {
		return err
	}
	for id, a := range shared {
		if a.Can(permissions.ServerViewSessions) && level(a.Permissions.Recordings, what) != permissions.RecordingsNone {
			f.SharedTargets = append(f.SharedTargets, id)
		}
	}
	slices.Sort(f.SharedTargets)
	return nil
}

// Narrow limits f to the sessions the principal sees.
func Narrow(p *auth.Principal, f *recording.Filter) {
	NarrowSearch(p, false, f)
}

// NarrowSearch limits f to the sessions the principal searches: those
// they see, or with all (recordings.search all, §7.30.2) every session,
// still only on the servers a token is limited to.
func NarrowSearch(p *auth.Principal, all bool, f *recording.Filter) {
	if !p.ActsAsAdmin() && !all {
		f.VisibleTo = p.User.ID
	}
	if p.Method == auth.MethodToken && len(p.Servers) > 0 {
		f.TargetIDs = p.Servers
	}
}

// SearchesAll reports whether the principal's permission sets let them
// search every session's recording (recordings.search all).
func SearchesAll(ctx context.Context, perms func(ctx context.Context, userID string) (permissions.Permissions, error),
	p *auth.Principal) (bool, error) {
	if perms == nil || p.ActsAsAdmin() {
		return false, nil
	}
	ps, err := perms(ctx, p.User.ID)
	return ps.Recordings.Search == permissions.RecordingsAll, err
}

// SearchJSON is what a search found in a recording, as the API shows
// it.
func SearchJSON(res search.Result, indexed bool) *gen.SessionSearch {
	out := &gen.SessionSearch{Indexed: indexed, Truncated: res.Truncated, Matches: make([]gen.SearchMatch, len(res.Matches))}
	for i, m := range res.Matches {
		gm := gen.SearchMatch{Source: gen.SearchMatchSource(m.Source), At: m.At, Parts: make([]gen.SearchPart, len(m.Parts))}
		for j, p := range m.Parts {
			gm.Parts[j] = gen.SearchPart{Text: p.Text}
			if p.Hit {
				hit := true
				gm.Parts[j].Hit = &hit
			}
		}
		out.Matches[i] = gm
	}
	return out
}

// CastURL is where a recording is downloaded.
func CastURL(id string) string { return "/api/recordings/" + id + ".cast" }

// Options configures the routes.
type Options struct {
	// Service is sessions and recordings. Required.
	Service *recording.Service
	// Index is the search index, for snippets; without it searches
	// match metadata and text but show no snippets.
	Index *search.Index
	// Permissions returns a user's permission sets' union, for
	// recordings.search; without it developers search what they see.
	Permissions func(ctx context.Context, userID string) (permissions.Permissions, error)
}

type api struct {
	svc   *recording.Service
	index *search.Index
	perms func(ctx context.Context, userID string) (permissions.Permissions, error)
}

// Mount returns the function that adds the routes to a router, for
// server.Options.Mount. The routes rely on auth.Service.Middleware for
// sign-in and the route policy for the token scopes.
func Mount(o Options) func(chi.Router) {
	a := &api{svc: o.Service, index: o.Index, perms: o.Permissions}
	return func(r chi.Router) {
		r.Group(func(r chi.Router) {
			r.Use(holdsMiddleware(o.Permissions))
			r.Get("/api/sessions", a.list)
			r.Get("/api/sessions/{id}", a.get)
			r.Get("/api/sessions/{id}/matches", a.matches)
			r.Get("/api/recordings/{id}.cast", a.download)
			r.Post("/api/recordings/{id}/rehydrate", a.rehydrate)
			r.Get("/api/recordings/{id}/rehydrate", a.rehydrateStatus)
			r.Put("/api/recordings/{id}/hold", a.hold)
			r.Delete("/api/recordings/{id}/hold", a.release)
			r.Post("/api/recordings/holds", a.holds)
		})
	}
}

func badRequest(w http.ResponseWriter, field, problem string) {
	server.WriteJSON(w, http.StatusBadRequest, gen.Error{Error: gen.ErrorBody{Code: "bad_request",
		Message: "The " + field + " is not valid: " + problem + ".", Details: &map[string]any{"field": field}}})
}

func writeErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, recording.ErrNotFound):
		server.WriteError(w, http.StatusNotFound, "not_found", "No such object.")
	case errors.Is(err, search.ErrTimeout):
		server.WriteError(w, http.StatusServiceUnavailable, "search_timeout", search.TimeoutMessage)
	case errors.Is(err, recording.ErrNotReady):
		server.WriteError(w, http.StatusConflict, "conflict", "The recording can't be read now: it is still being recorded, or isn't on this server's disk.")
	case errors.Is(err, errArchived):
		server.WriteError(w, http.StatusConflict, "recording_archived",
			"The recording is in the archive and not on this server's disk; fetch it back with POST /api/recordings/{id}/rehydrate.")
	case errors.Is(err, recording.ErrDeleted):
		server.WriteError(w, http.StatusConflict, "recording_deleted", "The recording was deleted under its retention.")
	case errors.Is(err, recording.ErrNoArchive):
		server.WriteError(w, http.StatusConflict, "conflict", "The recording can't be fetched from the archive on this server.")
	case errors.Is(err, recording.ErrNoRoom):
		server.WriteError(w, http.StatusServiceUnavailable, "disk_full",
			"The control server's disk has no room to read the recording from the archive now; try again later.")
	case errors.Is(err, recording.ErrArchiveUnavailable):
		server.WriteError(w, http.StatusConflict, "archive_unavailable",
			"The recording is in an archive backend that isn't configured now, so it can't be fetched back until it is.")
	default:
		server.WriteError(w, http.StatusInternalServerError, "internal_error", "The server failed; the request ID names it in the server log.")
	}
}

// errArchived means a recording's local copy is gone and it is in the
// archive.
var errArchived = errors.New("recordingapi: the recording is archived")

func optional(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// optionalBytes is n, nil for 0.
func optionalBytes(n int64) *int64 {
	if n == 0 {
		return nil
	}
	return &n
}

// SessionJSON is a session as the API shows it.
func SessionJSON(s recording.Session) gen.Session {
	out := gen.Session{Id: s.ID, TargetKind: gen.SessionTargetKind(s.TargetKind), TargetId: s.TargetID, Target: s.TargetName,
		OwnerId: optional(s.OwnerID), UserId: s.UserID, User: s.Username, Login: optional(s.Login), Kind: gen.SessionKind(s.Kind),
		Path: gen.SessionPath(s.Path), Command: optional(s.Command), CommandBytes: optionalBytes(s.CommandBytes), Pty: s.PTY, StartedAt: s.StartedAt, ExitStatus: s.ExitStatus,
		ClientAddr: optional(s.ClientAddr), BytesIn: s.BytesIn, BytesOut: s.BytesOut}
	if !s.EndedAt.IsZero() {
		out.EndedAt = &s.EndedAt
	}
	out.RemoteForward = RemoteForwardJSON(s.ForwardAnswer, s.ForwardPort)
	if s.EndReason != "" {
		r := gen.SessionEndReason(s.EndReason)
		out.EndReason = &r
	}
	if r := s.Recording; r != nil {
		rec := gen.Recording{Id: r.ID, Policy: gen.RecordingPolicy(r.Policy), State: gen.RecordingState(r.State),
			Incomplete: r.Incomplete, Sha256: optional(r.SHA256), OnDisk: r.OnDisk(), ArchivedAt: optionalTime(r.ArchivedAt),
			DeletedAt: optionalTime(r.DeletedAt)}
		if r.State != recording.StateRecording {
			rec.SizeBytes = &r.Size
		}
		if r.OnDisk() {
			rec.Url = optional(CastURL(r.ID))
		}
		out.Recording = &rec
	}
	if s.Transfer != "" {
		out.Transfer = &gen.Transfer{Protocol: gen.TransferProtocol(s.Transfer)}
		// The files are kept when the session ends, and rsync's aren't
		// listed (§7.11.4).
		if s.ListsFiles() && !s.Live() {
			out.Transfer.Incomplete, out.Transfer.FilesOmitted = &s.FilesIncomplete, &s.FilesOmitted
		}
	}
	return out
}

// RemoteForwardJSON is what became of a request for a remote forward, nil
// for any other session.
func RemoteForwardJSON(answer string, port int) *gen.RemoteForward {
	if answer == "" {
		return nil
	}
	out := &gen.RemoteForward{Answer: gen.RemoteForwardAnswer(answer)}
	if port > 0 {
		out.Port = &port
	}
	return out
}

func optionalTime(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	return &t
}

// RecordingJSON is SessionJSON's recording with what the service adds:
// when its deletions are due and how fetching it back is going.
func RecordingJSON(ctx context.Context, svc *recording.Service, s recording.Session) *gen.Recording {
	rec := SessionJSON(s).Recording
	if rec == nil {
		return nil
	}
	// Those who don't see holds see a held recording's dates as if it
	// weren't held.
	sch := svc.UnheldSchedule(s)
	if SeesHolds(ctx) {
		sch = svc.Schedule(s)
	}
	rec.LocalDeleteAt, rec.DeleteAt = optionalTime(sch.LocalDeleteAt), optionalTime(sch.DeleteAt)
	eff := svc.Effective(*s.Recording)
	rec.Retention = &gen.RecordingRetention{ArchiveAfter: optional(config.FormatDuration(eff.ArchiveAfter)),
		Local: optional(config.FormatDuration(eff.Local)), Archive: optional(config.FormatDuration(eff.Archive))}
	if SeesHolds(ctx) {
		rec.LegalHold = HoldJSON(s.Recording)
	}
	if st := svc.RehydrateStatus(ctx, s); st.State != "" && st.State != recording.RehydrateDone ||
		s.Recording.State == recording.StateRehydrated {
		rec.Rehydrate = rehydrateJSON(ctx, st)
	}
	return rec
}

// rehydrateJSON is a rehydrate as the API shows it to the caller in ctx:
// a failure's whole error, with an archive script's stderr, for admins,
// and the message for everyone else.
func rehydrateJSON(ctx context.Context, st recording.RehydrateStatus) *gen.RehydrateStatus {
	msg := st.Error
	if st.Detail != "" && auth.FromContext(ctx).IsAdmin() {
		msg = st.Detail
	}
	return &gen.RehydrateStatus{State: gen.RehydrateStatusState(st.State), FetchedBytes: st.Fetched, SizeBytes: st.Size,
		Error: optional(msg)}
}

// sessionJSON is SessionJSON with RecordingJSON's recording.
func (a *api) sessionJSON(ctx context.Context, s recording.Session) gen.Session {
	out := SessionJSON(s)
	out.Recording = RecordingJSON(ctx, a.svc, s)
	return out
}

// FilesJSON is a transfer's files as the API shows them.
func FilesJSON(files []recording.TransferFile) *[]gen.TransferFile {
	out := make([]gen.TransferFile, len(files))
	for i, f := range files {
		out[i] = gen.TransferFile{Path: f.Path, Direction: gen.TransferFileDirection(f.Direction), SizeBytes: f.Size,
			TransferredBytes: f.Transferred, Outcome: gen.TransferFileOutcome(f.Outcome), Error: optional(f.Error)}
	}
	return &out
}

// Search is a parsed search: the filter's condition, and the FTS5
// expression of its text terms for snippets ("" when it has none).
type Search struct {
	Where      string
	Args       []any
	Highlights string
	// Held is set when the search names the held field.
	Held bool
}

// ParseSearch parses and compiles q for the session list. An empty q is
// no search.
func ParseSearch(q string) (Search, error) {
	n, err := query.Parse(q)
	if err != nil || n == nil {
		return Search{}, err
	}
	c, err := search.Schema.CompileNode(n)
	if err != nil {
		return Search{}, err
	}
	return Search{Where: c.Where, Args: c.Args, Highlights: search.Schema.Highlights(n), Held: usesHeld(n)}, nil
}

// ParseSearchAs is ParseSearch for the caller in ctx, refusing the held
// field to a caller who doesn't see legal holds (SeesHolds).
func ParseSearchAs(ctx context.Context, q string) (Search, error) {
	srch, err := ParseSearch(q)
	if err == nil && srch.Held && !SeesHolds(ctx) {
		return Search{}, errors.New(HeldRefusal)
	}
	return srch, err
}

// ParseTime reads an optional RFC 3339 time.
func ParseTime(v string) (time.Time, error) {
	if v == "" {
		return time.Time{}, nil
	}
	return time.Parse(time.RFC3339Nano, v)
}

// Snippets returns what the search found in each listed session's
// recording, by recording id; a recording that isn't indexed has no
// entry. It returns nil when there is no index or expr is empty.
func Snippets(ctx context.Context, index *search.Index, list []recording.Session, expr string, per int) (map[string]search.Result, error) {
	if index == nil || expr == "" {
		return nil, nil
	}
	var ids []string
	for _, s := range list {
		if s.Recording != nil {
			ids = append(ids, s.Recording.ID)
		}
	}
	return index.Snippets(ctx, ids, expr, per)
}

func (a *api) list(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	f := recording.Filter{UserID: q.Get("user"), Limit: defaultLimit}
	srch, err := ParseSearchAs(r.Context(), q.Get("q"))
	if err != nil {
		badRequest(w, "q", err.Error())
		return
	}
	f.Where, f.Args = srch.Where, srch.Args
	for _, t := range []struct {
		name string
		dst  *time.Time
	}{{"from", &f.From}, {"to", &f.To}} {
		if *t.dst, err = ParseTime(q.Get(t.name)); err != nil {
			badRequest(w, t.name, "must be an RFC 3339 time, such as 2026-12-16T12:00:00Z")
			return
		}
	}
	if id := q.Get("server"); id != "" {
		f.TargetKind, f.TargetID = pki.KindVM, id
	}
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > maxLimit {
			badRequest(w, "limit", "must be a number from 1 to 200")
			return
		}
		f.Limit = n
	}
	if c := q.Get("cursor"); c != "" {
		b, err := base64.RawURLEncoding.DecodeString(c)
		n, cerr := strconv.ParseInt(string(b), 10, 64)
		if err != nil || cerr != nil || n < 1 {
			badRequest(w, "cursor", "is not a cursor this endpoint gave")
			return
		}
		f.Before = n
	}
	p := auth.FromContext(r.Context())
	all := false
	ctx := r.Context()
	if q.Get("q") != "" {
		if all, err = SearchesAll(ctx, a.perms, p); err != nil {
			writeErr(w, err)
			return
		}
		var cancel context.CancelFunc
		ctx, cancel = a.index.Bound(ctx)
		defer cancel()
	}
	what := LevelSee
	if q.Get("q") != "" {
		what = LevelSearch
	}
	if err := NarrowShared(ctx, p, all, what, &f); err != nil {
		writeErr(w, err)
		return
	}
	limit := f.Limit
	f.Limit++
	list, err := a.svc.List(ctx, f)
	if err != nil {
		writeErr(w, search.TimedOut(ctx, err))
		return
	}
	found, err := Snippets(ctx, a.index, list[:min(len(list), limit)], srch.Highlights, listMatches)
	if err != nil {
		writeErr(w, search.TimedOut(ctx, err))
		return
	}
	page := gen.SessionPage{Items: []gen.Session{}}
	for i, s := range list {
		if i == limit {
			next := base64.RawURLEncoding.EncodeToString([]byte(strconv.FormatInt(list[i-1].Seq, 10)))
			page.NextCursor = &next
			break
		}
		out := a.sessionJSON(r.Context(), s)
		if found != nil && s.Recording != nil {
			res, ok := found[s.Recording.ID]
			out.Search = SearchJSON(res, ok)
		}
		page.Items = append(page.Items, out)
	}
	server.WriteJSON(w, http.StatusOK, page)
}

func (a *api) get(w http.ResponseWriter, r *http.Request) {
	s, err := Visible(r.Context(), a.svc, auth.FromContext(r.Context()), chi.URLParam(r, "id"))
	if err != nil {
		writeErr(w, err)
		return
	}
	out := a.sessionJSON(r.Context(), s)
	if out.Transfer != nil && out.Transfer.Incomplete != nil {
		files, err := a.svc.Files(r.Context(), s.ID)
		if err != nil {
			writeErr(w, err)
			return
		}
		out.Transfer.Files = FilesJSON(files)
	}
	server.WriteJSON(w, http.StatusOK, out)
}

func (a *api) matches(w http.ResponseWriter, r *http.Request) {
	srch, err := ParseSearchAs(r.Context(), r.URL.Query().Get("q"))
	if err == nil && srch.Highlights == "" {
		err = errors.New("it needs words or phrases to find")
	}
	if err != nil {
		badRequest(w, "q", err.Error())
		return
	}
	s, err := VisibleFor(r.Context(), a.svc, auth.FromContext(r.Context()), chi.URLParam(r, "id"), LevelSearch)
	if err != nil {
		writeErr(w, err)
		return
	}
	ctx, cancel := a.index.Bound(r.Context())
	defer cancel()
	found, err := Snippets(ctx, a.index, []recording.Session{s}, srch.Highlights, sessionMatches)
	if err != nil {
		writeErr(w, search.TimedOut(ctx, err))
		return
	}
	var res search.Result
	ok := false
	if s.Recording != nil {
		res, ok = found[s.Recording.ID]
	}
	server.WriteJSON(w, http.StatusOK, SearchJSON(res, ok))
}

func (a *api) download(w http.ResponseWriter, r *http.Request) {
	s, err := a.visibleRecording(r)
	if err != nil {
		writeErr(w, err)
		return
	}
	if rec := s.Recording; !rec.OnDisk() && (rec.State == recording.StateArchived || rec.State == recording.StateRehydrated) {
		writeErr(w, errArchived)
		return
	}
	if s.Recording.State == recording.StateDeleted {
		writeErr(w, recording.ErrDeleted)
		return
	}
	f, err := a.svc.OpenFile(*s.Recording)
	if err != nil {
		writeErr(w, err)
		return
	}
	defer func() { _ = f.Close() }()
	h := w.Header()
	h.Set("Content-Type", "application/x-asciicast")
	h.Set("Content-Disposition", `attachment; filename="`+s.Recording.ID+`.cast"`)
	h.Set("Content-Length", strconv.FormatInt(s.Recording.Size, 10))
	h.Set("Cache-Control", "private, no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	// The file was closed and fsynced before it was marked local, so its
	// size is the recorded one.
	_, _ = io.CopyN(w, f, s.Recording.Size)
}

// visibleRecording returns the session of the recording with the id when
// the caller sees it.
func (a *api) visibleRecording(r *http.Request) (recording.Session, error) {
	s, err := a.svc.ByRecording(r.Context(), chi.URLParam(r, "id"))
	if err != nil {
		return s, err
	}
	ok, err := SeesShared(r.Context(), auth.FromContext(r.Context()), s, LevelWatch)
	if err == nil && !ok {
		err = recording.ErrNotFound
	}
	return s, err
}

// RetryAfter is the seconds a client waits before asking again how a
// rehydrate is going.
const RetryAfter = "2"

func (a *api) rehydrate(w http.ResponseWriter, r *http.Request) {
	s, err := a.visibleRecording(r)
	if err != nil {
		writeErr(w, err)
		return
	}
	actor := auth.FromContext(r.Context()).Actor()
	st, err := a.svc.Rehydrate(r.Context(), s, &actor, r.URL.Query().Get("retry") == "1")
	if err != nil {
		writeErr(w, err)
		return
	}
	if st.State == recording.RehydrateDone {
		// Read again: the copy may have landed since.
		if fresh, ferr := a.svc.ByRecording(r.Context(), s.Recording.ID); ferr == nil {
			s = fresh
		}
		server.WriteJSON(w, http.StatusOK, RecordingJSON(r.Context(), a.svc, s))
		return
	}
	rec := RecordingJSON(r.Context(), a.svc, s)
	rec.Rehydrate = rehydrateJSON(r.Context(), st)
	if st.State != recording.RehydrateFailed {
		w.Header().Set("Retry-After", RetryAfter)
	}
	server.WriteJSON(w, http.StatusAccepted, rec)
}

// rehydrateStatus answers how fetching a recording back is going,
// without starting it: the recording, with its rehydrate while one was
// asked for, and a Retry-After while it is queued or running.
func (a *api) rehydrateStatus(w http.ResponseWriter, r *http.Request) {
	s, err := a.visibleRecording(r)
	if err != nil {
		writeErr(w, err)
		return
	}
	rec := RecordingJSON(r.Context(), a.svc, s)
	if st := rec.Rehydrate; st != nil && (st.State == gen.RehydrateStatusStateQueued || st.State == gen.RehydrateStatusStateRunning) {
		w.Header().Set("Retry-After", RetryAfter)
	}
	server.WriteJSON(w, http.StatusOK, rec)
}
