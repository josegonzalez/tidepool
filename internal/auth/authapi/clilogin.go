package authapi

import (
	"errors"
	"net/http"
	"strconv"

	"github.com/go-chi/chi/v5"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/server"
)

// startCLILogin registers a `tidepool login` request (PRD §7.26.3).
func (a *api) startCLILogin(w http.ResponseWriter, r *http.Request) {
	var body gen.CLILoginStart
	if !server.DecodeJSON(w, r, MaxBody, &body) {
		return
	}
	in := auth.NewCLILogin{Device: body.Device, Client: body.Client, Scope: string(body.Scope), Challenge: body.CodeChallenge}
	if body.Port != nil {
		in.Port = *body.Port
	}
	if body.State != nil {
		in.State = *body.State
	}
	c, code, err := a.svc.StartCLILogin(r, in)
	if errors.Is(err, auth.ErrCLILoginFull) {
		w.Header().Set("Retry-After", strconv.Itoa(int(auth.CLILoginLifetime.Seconds())))
		server.WriteError(w, http.StatusTooManyRequests, "rate_limited", "Too many sign-in requests are waiting; try again in a few minutes.")
		return
	}
	if err != nil {
		writeErr(w, err)
		return
	}
	server.WriteJSON(w, http.StatusCreated, gen.CLILogin{Id: c.ID, UserCode: optional(code), CheckCode: optional(c.CheckCode),
		ExpiresIn: int(auth.CLILoginLifetime.Seconds()), Interval: int(auth.CLILoginPoll.Seconds())})
}

// collectCLILogin answers an approved request's token, once.
func (a *api) collectCLILogin(w http.ResponseWriter, r *http.Request) {
	var body gen.CLILoginCollect
	if !server.DecodeJSON(w, r, MaxBody, &body) {
		return
	}
	code := ""
	if body.Code != nil {
		code = *body.Code
	}
	value, t, u, err := a.svc.CollectCLILogin(r, chi.URLParam(r, "id"), body.CodeVerifier, code)
	if errors.Is(err, auth.ErrCLILoginPending) {
		audit.Skip(r.Context())
		server.WriteJSON(w, http.StatusAccepted, gen.CLILoginPending{Status: gen.CLILoginPendingStatusPending})
		return
	}
	if err != nil {
		writeErr(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	server.WriteJSON(w, http.StatusOK, gen.CLILoginToken{Token: tokenJSON(t), Value: value, Username: u.Username})
}

// cancelCLILogin drops the request of a CLI that was interrupted.
func (a *api) cancelCLILogin(w http.ResponseWriter, r *http.Request) {
	var body gen.CLILoginCancel
	if !server.DecodeJSON(w, r, MaxBody, &body) {
		return
	}
	if err := a.svc.CancelCLILogin(r, chi.URLParam(r, "id"), body.CodeVerifier); err != nil {
		writeErr(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
