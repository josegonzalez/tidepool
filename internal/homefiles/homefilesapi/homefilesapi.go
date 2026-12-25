// Package homefilesapi serves the signed-in user's home files and
// archives (PRD §7.9.2.1, §13.7): /api/me/home-files and
// /api/me/home-archives. Reads take any token; writes need a browser
// session, as the account's other settings do.
package homefilesapi

import (
	"errors"
	"log/slog"
	"mime"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/homefiles"
	"github.com/josegonzalez/tidepool/internal/homeseed"
	"github.com/josegonzalez/tidepool/internal/server"
)

// MaxBody caps a home file's JSON body: 64 KiB of text, which escaping
// can grow.
const MaxBody = 512 << 10

// UploadTimeout is how long a client has to send an archive.
const UploadTimeout = 5 * time.Minute

// Options configures the routes.
type Options struct {
	// Service is home files. Required.
	Service *homefiles.Service
	Logger  *slog.Logger
}

type api struct {
	svc *homefiles.Service
	log *slog.Logger
}

// Mount returns the function that adds the routes to a router, for
// server.Options.Mount.
func Mount(o Options) func(chi.Router) {
	a := &api{svc: o.Service, log: o.Logger}
	if a.log == nil {
		a.log = slog.Default()
	}
	return func(r chi.Router) {
		r.Get("/api/me/home-files", a.listFiles)
		r.Get("/api/me/home-files/{id}", a.getFile)
		r.Get("/api/me/home-archives", a.listArchives)
		r.Group(func(r chi.Router) {
			r.Use(auth.RequireSession)
			r.Post("/api/me/home-files", a.createFile)
			r.Patch("/api/me/home-files/{id}", a.updateFile)
			r.Delete("/api/me/home-files/{id}", a.deleteFile)
			r.Post("/api/me/home-archives", a.uploadArchive)
			r.Delete("/api/me/home-archives/{id}", a.deleteArchive)
		})
	}
}

func userID(r *http.Request) string { return auth.FromContext(r.Context()).User.ID }

// writeErr answers err with its status and code.
func (a *api) writeErr(w http.ResponseWriter, r *http.Request, err error) {
	if ie, ok := errors.AsType[*homefiles.InputError](err); ok {
		server.WriteJSON(w, http.StatusBadRequest, gen.Error{Error: gen.ErrorBody{Code: "bad_request",
			Message: "The " + ie.Field + " " + ie.Msg + ".", Details: &map[string]any{"field": ie.Field}}})
		return
	}
	switch {
	case errors.Is(err, homefiles.ErrNotFound):
		server.WriteError(w, http.StatusNotFound, "not_found", "No such home file or archive.")
	case errors.Is(err, homefiles.ErrPathTaken):
		server.WriteError(w, http.StatusConflict, "path_taken", "You have a home file with that path.")
	case errors.Is(err, homefiles.ErrTooManyFiles):
		server.WriteError(w, http.StatusConflict, "too_many_files", "You may have at most 100 home files, of 256 KiB of text in all.")
	case errors.Is(err, homefiles.ErrArchivesFull):
		server.WriteError(w, http.StatusConflict, "archives_full", "Your archives may hold at most 200MB, in at most 100 archives.")
	case errors.Is(err, homefiles.ErrArchiveTooLarge):
		server.WriteError(w, http.StatusRequestEntityTooLarge, "payload_too_large", "An archive may be at most 50MB.")
	case errors.Is(err, homefiles.ErrUploadBusy):
		server.WriteError(w, http.StatusTooManyRequests, "upload_busy",
			"An archive upload is already in progress; try again once it is done.")
	default:
		a.log.Error("homefiles: a request failed", slog.String("path", r.URL.Path), slog.String("error", err.Error()))
		server.WriteError(w, http.StatusInternalServerError, "internal_error", "The server failed; the request ID names it in the server log.")
	}
}

// FileJSON is a home file as the API shows it.
func FileJSON(f homefiles.File) gen.HomeFile {
	out := gen.HomeFile{Id: f.ID, Path: f.Path, Mode: homeseed.FormatMode(f.Mode), Content: f.Content,
		CreatedAt: f.CreatedAt, UpdatedAt: f.UpdatedAt}
	if f.Secret != "" {
		out.Secret = &f.Secret
	}
	return out
}

// ArchiveJSON is an archive as the API shows it.
func ArchiveJSON(x homefiles.Archive) gen.HomeArchive {
	return gen.HomeArchive{Id: x.ID, Name: x.Name, Format: gen.HomeArchiveFormat(x.Format), SizeBytes: x.Size, Sha256: x.SHA256,
		UploadedAt: x.UploadedAt}
}

func (a *api) listFiles(w http.ResponseWriter, r *http.Request) {
	files, err := a.svc.Files(r.Context(), userID(r))
	if err != nil {
		a.writeErr(w, r, err)
		return
	}
	out := gen.HomeFileList{Items: make([]gen.HomeFile, len(files))}
	for i, f := range files {
		out.Items[i] = FileJSON(f)
	}
	server.WriteJSON(w, http.StatusOK, out)
}

func (a *api) getFile(w http.ResponseWriter, r *http.Request) {
	f, err := a.svc.File(r.Context(), userID(r), chi.URLParam(r, "id"))
	if err != nil {
		a.writeErr(w, r, err)
		return
	}
	server.WriteJSON(w, http.StatusOK, FileJSON(f))
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

func (a *api) createFile(w http.ResponseWriter, r *http.Request) {
	var body gen.HomeFileCreate
	if !server.DecodeJSON(w, r, MaxBody, &body) {
		return
	}
	f, err := a.svc.CreateFile(r.Context(), userID(r), homeseed.File{Path: body.Path, Mode: deref(body.Mode),
		Content: deref(body.Content), Secret: deref(body.Secret)})
	if err != nil {
		a.writeErr(w, r, err)
		return
	}
	server.WriteJSON(w, http.StatusCreated, FileJSON(f))
}

func (a *api) updateFile(w http.ResponseWriter, r *http.Request) {
	var body gen.HomeFileUpdate
	if !server.DecodeJSON(w, r, MaxBody, &body) {
		return
	}
	f, err := a.svc.UpdateFile(r.Context(), userID(r), chi.URLParam(r, "id"),
		homefiles.Change{Path: body.Path, Mode: body.Mode, Content: body.Content, Secret: body.Secret})
	if err != nil {
		a.writeErr(w, r, err)
		return
	}
	server.WriteJSON(w, http.StatusOK, FileJSON(f))
}

func (a *api) deleteFile(w http.ResponseWriter, r *http.Request) {
	if err := a.svc.DeleteFile(r.Context(), userID(r), chi.URLParam(r, "id")); err != nil {
		a.writeErr(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *api) listArchives(w http.ResponseWriter, r *http.Request) {
	list, err := a.svc.Archives(r.Context(), userID(r))
	if err != nil {
		a.writeErr(w, r, err)
		return
	}
	out := gen.HomeArchiveList{Items: make([]gen.HomeArchive, len(list)), LimitBytes: homeseed.MaxArchivesBytes,
		ArchiveLimitBytes: homeseed.MaxArchiveBytes}
	for i, x := range list {
		out.Items[i] = ArchiveJSON(x)
		out.UsedBytes += x.Size
	}
	server.WriteJSON(w, http.StatusOK, out)
}

// archiveTypes are the content types an upload may have. None of them
// is one a cross-site form can send without a preflight.
var archiveTypes = map[string]bool{"application/octet-stream": true, "application/zip": true, "application/x-tar": true,
	"application/gzip": true}

func (a *api) uploadArchive(w http.ResponseWriter, r *http.Request) {
	if mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || !archiveTypes[mt] {
		server.WriteError(w, http.StatusUnsupportedMediaType, "unsupported_media_type",
			"The body must be the archive, sent as application/octet-stream, application/zip, application/x-tar or application/gzip.")
		return
	}
	_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(UploadTimeout))
	x, err := a.svc.AddArchive(r.Context(), userID(r), r.URL.Query().Get("name"), r.Body)
	if err != nil {
		a.writeErr(w, r, err)
		return
	}
	server.WriteJSON(w, http.StatusCreated, ArchiveJSON(x))
}

func (a *api) deleteArchive(w http.ResponseWriter, r *http.Request) {
	if err := a.svc.DeleteArchive(r.Context(), userID(r), chi.URLParam(r, "id")); err != nil {
		a.writeErr(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
