package vmsapi

import (
	"errors"
	"net/http"
	"strings"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/server"
	"github.com/josegonzalez/tidepool/internal/vms"
)

// refreshSecrets answers POST /api/vms/{id}/secrets/refresh: only the
// server's owner refreshes its secrets (§7.19.2). The refresh is
// started, and goes on after the answer.
func (a *api) refreshSecrets(w http.ResponseWriter, r *http.Request) {
	v, err := a.visible(r)
	if err != nil {
		writeErr(w, err)
		return
	}
	if v.OwnerID != auth.FromContext(r.Context()).User.ID {
		server.WriteError(w, http.StatusForbidden, "not_owner", "Only the server's owner can refresh its secrets.")
		return
	}
	run, err := a.svc.RefreshSecrets(r.Context(), v.ID)
	if status, msg := SecretsRefreshProblem(err); status != 0 {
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
	server.WriteJSON(w, http.StatusAccepted, gen.SecretsRefreshStarted{EventId: run.EventID})
}

// SecretsRefreshProblem is the status and message of a secrets refresh
// that couldn't be started for a reason the caller can act on, 0 for
// another error or none.
func SecretsRefreshProblem(err error) (int, string) {
	switch {
	case errors.Is(err, vms.ErrSecretsRefreshBusy):
		return http.StatusTooManyRequests, "You asked for too many secrets refreshes. Try again in a minute."
	case errors.Is(err, vms.ErrSecretsRefreshing):
		return http.StatusConflict, "A secrets refresh is under way on this server. Its progress log shows it; try again once it is done."
	case errors.Is(err, vms.ErrNoSecretsRefresh):
		if why, ok := strings.CutPrefix(err.Error(), vms.ErrNoSecretsRefresh.Error()+": "); ok {
			return http.StatusConflict, "The secrets can't be refreshed: " + why + "."
		}
		return http.StatusConflict, "The secrets can't be refreshed: the server must be running with its agent connected."
	}
	return 0, ""
}
