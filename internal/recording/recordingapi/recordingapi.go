// Package recordingapi serves sessions and their recordings (PRD §7.15,
// §13.4): listing and reading sessions under /api/sessions, and
// downloading a recording as its .cast file. A developer sees their own
// sessions and the sessions on their servers; an admin acting as one
// sees every session, and an API token limited to servers only the
// sessions on those, as for servers (§13.2). A session the caller can't
// see answers 404, as one that doesn't exist does. Who may watch,
// search and export which recordings by permission set comes with
// §7.30.2.
package recordingapi

import (
	"context"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"strconv"

	"github.com/go-chi/chi/v5"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/pki"
	"github.com/josegonzalez/tidepool/internal/recording"
	"github.com/josegonzalez/tidepool/internal/server"
)

// Page sizes, PRD §13.1.
const (
	defaultLimit = 50
	maxLimit     = 200
)

// Sees reports whether the principal may see the session: its user, the
// owner of its server, or an admin acting as one, through a token that
// isn't limited to other servers.
func Sees(p *auth.Principal, s recording.Session) bool {
	if p == nil || (s.TargetKind == pki.KindVM && !p.AllowsServer(s.TargetID)) {
		return false
	}
	return p.ActsAsAdmin() || s.UserID == p.User.ID || (s.OwnerID != "" && s.OwnerID == p.User.ID)
}

// Visible returns the session with the id when the principal sees it,
// and recording.ErrNotFound when it doesn't.
func Visible(ctx context.Context, svc *recording.Service, p *auth.Principal, id string) (recording.Session, error) {
	s, err := svc.Get(ctx, id)
	if err != nil {
		return recording.Session{}, err
	}
	if !Sees(p, s) {
		return recording.Session{}, recording.ErrNotFound
	}
	return s, nil
}

// Narrow limits f to the sessions the principal sees.
func Narrow(p *auth.Principal, f *recording.Filter) {
	if !p.ActsAsAdmin() {
		f.VisibleTo = p.User.ID
	}
	if p.Method == auth.MethodToken && len(p.Servers) > 0 {
		f.TargetIDs = p.Servers
	}
}

// CastURL is where a recording is downloaded.
func CastURL(id string) string { return "/api/recordings/" + id + ".cast" }

// Options configures the routes.
type Options struct {
	// Service is sessions and recordings. Required.
	Service *recording.Service
}

type api struct{ svc *recording.Service }

// Mount returns the function that adds the routes to a router, for
// server.Options.Mount. The routes rely on auth.Service.Middleware for
// sign-in and the route policy for the token scopes.
func Mount(o Options) func(chi.Router) {
	a := &api{svc: o.Service}
	return func(r chi.Router) {
		r.Get("/api/sessions", a.list)
		r.Get("/api/sessions/{id}", a.get)
		r.Get("/api/recordings/{id}.cast", a.download)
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
	case errors.Is(err, recording.ErrNotReady):
		server.WriteError(w, http.StatusConflict, "conflict", "The recording can't be read now: it is still being recorded, or isn't on this server's disk.")
	default:
		server.WriteError(w, http.StatusInternalServerError, "internal_error", "The server failed; the request ID names it in the server log.")
	}
}

func optional(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// SessionJSON is a session as the API shows it.
func SessionJSON(s recording.Session) gen.Session {
	out := gen.Session{Id: s.ID, TargetKind: gen.SessionTargetKind(s.TargetKind), TargetId: s.TargetID, Target: s.TargetName,
		OwnerId: optional(s.OwnerID), UserId: s.UserID, User: s.Username, Login: optional(s.Login), Kind: gen.SessionKind(s.Kind),
		Path: gen.SessionPath(s.Path), Command: optional(s.Command), Pty: s.PTY, StartedAt: s.StartedAt, ExitStatus: s.ExitStatus,
		ClientAddr: optional(s.ClientAddr), BytesIn: s.BytesIn, BytesOut: s.BytesOut}
	if !s.EndedAt.IsZero() {
		out.EndedAt = &s.EndedAt
	}
	if s.EndReason != "" {
		r := gen.SessionEndReason(s.EndReason)
		out.EndReason = &r
	}
	if r := s.Recording; r != nil {
		rec := gen.Recording{Id: r.ID, Policy: gen.RecordingPolicy(r.Policy), State: gen.RecordingState(r.State),
			Incomplete: r.Incomplete, Sha256: optional(r.SHA256)}
		if r.State != recording.StateRecording {
			rec.SizeBytes = &r.Size
		}
		if r.State == recording.StateLocal {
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

// FilesJSON is a transfer's files as the API shows them.
func FilesJSON(files []recording.TransferFile) *[]gen.TransferFile {
	out := make([]gen.TransferFile, len(files))
	for i, f := range files {
		out[i] = gen.TransferFile{Path: f.Path, Direction: gen.TransferFileDirection(f.Direction), SizeBytes: f.Size,
			TransferredBytes: f.Transferred, Outcome: gen.TransferFileOutcome(f.Outcome), Error: optional(f.Error)}
	}
	return &out
}

func (a *api) list(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	f := recording.Filter{UserID: q.Get("user"), Limit: defaultLimit}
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
	Narrow(auth.FromContext(r.Context()), &f)
	limit := f.Limit
	f.Limit++
	list, err := a.svc.List(r.Context(), f)
	if err != nil {
		writeErr(w, err)
		return
	}
	page := gen.SessionPage{Items: []gen.Session{}}
	for i, s := range list {
		if i == limit {
			next := base64.RawURLEncoding.EncodeToString([]byte(strconv.FormatInt(list[i-1].Seq, 10)))
			page.NextCursor = &next
			break
		}
		page.Items = append(page.Items, SessionJSON(s))
	}
	server.WriteJSON(w, http.StatusOK, page)
}

func (a *api) get(w http.ResponseWriter, r *http.Request) {
	s, err := Visible(r.Context(), a.svc, auth.FromContext(r.Context()), chi.URLParam(r, "id"))
	if err != nil {
		writeErr(w, err)
		return
	}
	out := SessionJSON(s)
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

func (a *api) download(w http.ResponseWriter, r *http.Request) {
	s, err := a.svc.ByRecording(r.Context(), chi.URLParam(r, "id"))
	if err == nil && !Sees(auth.FromContext(r.Context()), s) {
		err = recording.ErrNotFound
	}
	if err != nil {
		writeErr(w, err)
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
