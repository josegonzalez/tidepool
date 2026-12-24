// Package homecredsapi serves users' home credentials to admins (PRD
// §7.9.6.1, §13.7) under /api/users/{id}/home-credentials: listing them
// by name, with whether each is set and the templates that name it, and
// setting and unsetting one. Values are written, never read back.
// Request bodies are JSON (415 otherwise) and capped in size; each write
// is recorded in the audit log by the service, naming the credential
// only.
package homecredsapi

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/homecreds"
	"github.com/josegonzalez/tidepool/internal/server"
	"github.com/josegonzalez/tidepool/internal/templates"
)

// MaxBody caps the request bodies: a value of homecreds.MaxValue bytes
// in base64, with room for the rest.
const MaxBody = homecreds.MaxValue*4/3 + 4<<10

// Options configures the routes.
type Options struct {
	// Service keeps the credentials. Required.
	Service *homecreds.Service
	// Templates lists the templates, whose network homes name
	// credentials. Required.
	Templates func(ctx context.Context) ([]templates.Template, error)
}

type api struct {
	svc  *homecreds.Service
	tpls func(ctx context.Context) ([]templates.Template, error)
}

// Mount returns the function that adds the routes to a router, for
// server.Options.Mount. The routes rely on auth.Service.Middleware for
// sign-in.
func Mount(o Options) func(chi.Router) {
	a := &api{svc: o.Service, tpls: o.Templates}
	return func(r chi.Router) {
		r.Group(func(r chi.Router) {
			r.Use(auth.RequireAdmin)
			r.Get("/api/users/{id}/home-credentials", a.list)
			r.Put("/api/users/{id}/home-credentials/{name}", a.set)
			r.Delete("/api/users/{id}/home-credentials/{name}", a.unset)
		})
	}
}

// writeErr answers err with its status and code.
func writeErr(w http.ResponseWriter, err error) {
	if ie, ok := errors.AsType[*homecreds.InputError](err); ok {
		server.WriteJSON(w, http.StatusBadRequest, gen.Error{Error: gen.ErrorBody{Code: "bad_request",
			Message: "The " + ie.Field + " " + ie.Msg + ".", Details: &map[string]any{"field": ie.Field}}})
		return
	}
	switch {
	case errors.Is(err, homecreds.ErrUnknownUser):
		server.WriteError(w, http.StatusNotFound, "not_found", "No such object.")
	case errors.Is(err, homecreds.ErrNotSet):
		server.WriteError(w, http.StatusNotFound, "not_found", "The user has no home credential of that name.")
	default:
		server.WriteError(w, http.StatusInternalServerError, "internal_error", "The server failed; the request ID names it in the server log.")
	}
}

// Entries is the API's view of a user's credentials.
func Entries(es []homecreds.Entry) gen.HomeCredentialList {
	out := gen.HomeCredentialList{Items: make([]gen.HomeCredential, len(es))}
	for i, e := range es {
		c := gen.HomeCredential{Name: e.Name, Set: e.Set, Templates: e.Templates}
		if e.Set {
			at := e.SetAt.UTC().Truncate(time.Second)
			c.SetAt = &at
			if e.SetBy != "" {
				c.SetBy = &e.SetBy
			}
		}
		out.Items[i] = c
	}
	return out
}

func (a *api) list(w http.ResponseWriter, r *http.Request) {
	tpls, err := a.tpls(r.Context())
	if err != nil {
		writeErr(w, err)
		return
	}
	es, err := a.svc.Overview(r.Context(), chi.URLParam(r, "id"), tpls)
	if err != nil {
		writeErr(w, err)
		return
	}
	server.WriteJSON(w, http.StatusOK, Entries(es))
}

func (a *api) set(w http.ResponseWriter, r *http.Request) {
	var body gen.HomeCredentialSet
	if !server.DecodeJSON(w, r, MaxBody, &body) {
		return
	}
	if err := a.svc.Set(r.Context(), chi.URLParam(r, "id"), chi.URLParam(r, "name"), body.Value); err != nil {
		writeErr(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *api) unset(w http.ResponseWriter, r *http.Request) {
	if err := a.svc.Unset(r.Context(), chi.URLParam(r, "id"), chi.URLParam(r, "name")); err != nil {
		writeErr(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
