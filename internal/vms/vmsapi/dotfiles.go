package vmsapi

import (
	"errors"
	"log/slog"
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/enroll/enrollapi"
	"github.com/josegonzalez/tidepool/internal/pki"
	"github.com/josegonzalez/tidepool/internal/server"
	"github.com/josegonzalez/tidepool/internal/vms"
)

// mountDotfiles adds the agent's dotfiles route (§7.20.1): GET
// /agent/dotfiles, the settings of the server's owner.
func mountDotfiles(r chi.Router, svc *vms.Service, log *slog.Logger) {
	r.Get("/agent/dotfiles", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		agent, _ := enrollapi.AgentFrom(r.Context())
		if agent.Identity.Kind != pki.KindVM {
			server.WriteError(w, http.StatusForbidden, "not_a_server", "Only servers' agents run dotfiles.")
			return
		}
		set, err := svc.Dotfiles(r.Context(), agent.Identity.ID)
		if errors.Is(err, vms.ErrUnknown) {
			server.WriteError(w, http.StatusNotFound, "unknown_server", "No live server with an owner has this agent's id.")
			return
		}
		if err != nil {
			log.Error("vms: reading an owner's dotfiles", slog.String("vm", agent.Identity.ID), slog.String("error", err.Error()))
			server.WriteError(w, http.StatusInternalServerError, "internal_error", "The server failed; the request ID names it in the server log.")
			return
		}
		server.WriteJSON(w, http.StatusOK, gen.AgentDotfiles{Repo: set.Repo, Command: set.Command, Script: set.Script})
	})
}

// runDotfiles answers POST /api/vms/{id}/dotfiles/run: only the
// server's owner runs their dotfiles again. The run is started, and
// goes on after the answer.
func (a *api) runDotfiles(w http.ResponseWriter, r *http.Request) {
	v, err := a.visible(r)
	if err != nil {
		writeErr(w, err)
		return
	}
	if v.OwnerID != auth.FromContext(r.Context()).User.ID {
		server.WriteError(w, http.StatusForbidden, "not_owner", "Only the server's owner can run their dotfiles.")
		return
	}
	run, err := a.svc.RunDotfiles(r.Context(), v.ID)
	if status, msg := DotfilesRunProblem(err); status != 0 {
		code := "conflict"
		if status == http.StatusTooManyRequests {
			code = "too_many_requests"
		}
		server.WriteError(w, status, code, msg)
		return
	}
	if err != nil {
		writeErr(w, err)
		return
	}
	server.WriteJSON(w, http.StatusAccepted, gen.DotfilesRunStarted{EventId: run.EventID})
}

// DotfilesRunProblem is the status and message of a dotfiles run that
// couldn't be started for a reason the caller can act on, 0 for another
// error or none.
func DotfilesRunProblem(err error) (int, string) {
	switch {
	case errors.Is(err, vms.ErrDotfilesBusy):
		return http.StatusTooManyRequests, "You asked for too many dotfiles runs. Try again in a minute."
	case errors.Is(err, vms.ErrDotfilesRunning):
		return http.StatusConflict, "A dotfiles run is under way on this server. Its progress log shows it; try again once it is done."
	case errors.Is(err, vms.ErrNoDotfilesRun):
		if why, ok := strings.CutPrefix(err.Error(), vms.ErrNoDotfilesRun.Error()+": "); ok {
			return http.StatusConflict, "The dotfiles can't be run: " + why + "."
		}
		return http.StatusConflict, "The dotfiles can't be run: the server must be running with its agent connected."
	}
	return 0, ""
}
