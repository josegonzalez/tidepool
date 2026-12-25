// Package dotfilesapi serves the signed-in user's dotfiles settings
// (PRD §7.20.1, §13.7): /api/me/dotfiles. Reads take any token; writes
// need a browser session, as the account's other settings do, since
// what they name runs as the user on their servers.
package dotfilesapi

import (
	"errors"
	"log/slog"
	"net/http"

	"github.com/go-chi/chi/v5"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/dotfiles"
	"github.com/josegonzalez/tidepool/internal/server"
)

// MaxBody caps the settings' JSON body: 64 KiB of script, which
// escaping can grow.
const MaxBody = 512 << 10

// Options configures the routes.
type Options struct {
	// Service is dotfiles. Required.
	Service *dotfiles.Service
	Logger  *slog.Logger
}

// Mount returns the function that adds the routes to a router, for
// server.Options.Mount.
func Mount(o Options) func(chi.Router) {
	log := o.Logger
	if log == nil {
		log = slog.Default()
	}
	fail := func(w http.ResponseWriter, r *http.Request, err error) {
		if ie, ok := errors.AsType[*dotfiles.InputError](err); ok {
			server.WriteJSON(w, http.StatusBadRequest, gen.Error{Error: gen.ErrorBody{Code: "bad_request",
				Message: "The " + ie.Field + " " + ie.Msg + ".", Details: &map[string]any{"field": ie.Field}}})
			return
		}
		log.Error("dotfiles: a request failed", slog.String("path", r.URL.Path), slog.String("error", err.Error()))
		server.WriteError(w, http.StatusInternalServerError, "internal_error", "The server failed; the request ID names it in the server log.")
	}
	userID := func(r *http.Request) string { return auth.FromContext(r.Context()).User.ID }
	return func(r chi.Router) {
		r.Get("/api/me/dotfiles", func(w http.ResponseWriter, r *http.Request) {
			set, err := o.Service.Get(r.Context(), userID(r))
			if err != nil {
				fail(w, r, err)
				return
			}
			server.WriteJSON(w, http.StatusOK, JSON(set))
		})
		r.With(auth.RequireSession).Put("/api/me/dotfiles", func(w http.ResponseWriter, r *http.Request) {
			var body gen.DotfilesInput
			if !server.DecodeJSON(w, r, MaxBody, &body) {
				return
			}
			set, err := o.Service.Set(r.Context(), userID(r), dotfiles.Settings{Repo: deref(body.Repo), Command: deref(body.Command),
				Script: deref(body.Script)})
			if err != nil {
				fail(w, r, err)
				return
			}
			server.WriteJSON(w, http.StatusOK, JSON(set))
		})
	}
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// JSON is a user's settings as the API shows them.
func JSON(s dotfiles.Settings) gen.Dotfiles {
	out := gen.Dotfiles{Repo: s.Repo, Command: s.Command, Script: s.Script}
	if !s.UpdatedAt.IsZero() {
		out.UpdatedAt = &s.UpdatedAt
	}
	return out
}
