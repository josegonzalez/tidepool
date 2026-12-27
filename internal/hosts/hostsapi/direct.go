package hostsapi

import (
	"errors"
	"log/slog"
	"math"
	"net/http"
	"strconv"

	"github.com/go-chi/chi/v5"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/enroll/enrollapi"
	"github.com/josegonzalez/tidepool/internal/hosts"
	"github.com/josegonzalez/tidepool/internal/pki"
	"github.com/josegonzalez/tidepool/internal/server"
)

// directJSON is whether the host takes direct logins (§7.35.4) in the API's
// form.
func directJSON(h hosts.Host, d hosts.Direct, admin bool) *gen.HostDirect {
	out := &gen.HostDirect{Address: optional(h.DirectAddress), Available: d.Reason == ""}
	if h.DirectAddress != "" {
		out.Port = &h.DirectPort
	}
	if d.Reason != "" {
		r := gen.HostDirectReason(d.Reason)
		out.Reason = &r
	}
	if admin {
		out.Error = optional(d.Error)
	}
	return out
}

// directReasons say why a host takes no direct logins.
var directReasons = map[string]string{
	hosts.DirectOff:       "This Tidepool issues no certificates for direct logins.",
	hosts.DirectAgentless: "The host has no agent, so nobody logs in to it directly with Tidepool's certificates.",
	hosts.DirectProfile:   "The host's profile allows logins only through the gateway.",
	hosts.DirectNoAddress: "No admin has set an address for direct logins to this host.",
	hosts.DirectNoHostKey: "The host has no pinned SSH host key, so your client couldn't tell it from another.",
	hosts.DirectWaiting:   "The host's agent hasn't said that its sshd takes direct logins; it may not be connected, or be too old.",
	hosts.DirectFailed:    "The host's agent couldn't have its sshd take direct logins; an admin sees why with `tidepool hosts show`.",
}

// writeDirectErr answers with an error only direct logins have.
func writeDirectErr(w http.ResponseWriter, err error) bool {
	var off *hosts.DirectUnavailableError
	var account *hosts.DirectAccountError
	var often *hosts.DirectRateError
	switch {
	case errors.As(err, &off) && off.Reason == hosts.DirectWaiting:
		// It may take them again in a moment, and one that has a certificate
		// can still use it.
		server.WriteError(w, http.StatusConflict, "direct_waiting", directReasons[off.Reason]+" Try again, or connect through the gateway.")
	case errors.As(err, &off):
		server.WriteError(w, http.StatusConflict, "direct_unavailable", directReasons[off.Reason]+" Connect through the gateway.")
	case errors.Is(err, hosts.ErrDirectRoot):
		server.WriteError(w, http.StatusConflict, "root_login_refused",
			"This login is root on the host, whose sshd lets root in for no shell: its PermitRootLogin says no or forced-commands-only. Use another login.")
	case errors.As(err, &account):
		server.WriteError(w, http.StatusConflict, "account_failed", "Your account on the host couldn't be made: "+account.Message)
	case errors.As(err, &often):
		w.Header().Set("Retry-After", strconv.Itoa(int(math.Ceil(often.Wait.Seconds()))))
		server.WriteError(w, http.StatusTooManyRequests, "rate_limited", "You asked for too many certificates; wait a little.")
	default:
		return false
	}
	return true
}

func (a *api) directCertificate(w http.ResponseWriter, r *http.Request) {
	var body gen.HostDirectCertificateRequest
	if !server.DecodeJSON(w, r, MaxBody, &body) {
		return
	}
	a.withCaller(w, r, func(c hosts.Caller) error {
		key, _, _, err := auth.ParsePublicKey(body.PublicKey)
		if err != nil {
			server.WriteError(w, http.StatusBadRequest, "bad_request", "public_key isn't an SSH public key that can be registered.")
			return nil
		}
		d, err := a.svc.DirectCertificate(r.Context(), c.UserID, chi.URLParam(r, "id"), body.Login, key)
		if err != nil {
			if errors.Is(err, hosts.ErrDirectAgent) {
				a.log.Warn("hosts: letting in a direct login", slog.String("host", chi.URLParam(r, "id")), slog.String("error", err.Error()))
			}
			return err
		}
		server.WriteJSON(w, http.StatusCreated, gen.HostDirectCertificate{Certificate: d.Certificate, Login: d.Login, Address: d.Host.DirectAddress,
			Port: d.Host.DirectPort, HostKeys: d.HostKeys, ExpiresAt: d.ExpiresAt, AgentForwarding: d.AgentForwarding})
		return nil
	})
}

// agentDirect is POST /agent/host-direct: a host's agent says whether its
// sshd takes the certificates of direct logins.
func agentDirect(svc *hosts.Service, log *slog.Logger) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		agent, _ := enrollapi.AgentFrom(r.Context())
		if agent.Identity.Kind != pki.KindHost {
			server.WriteError(w, http.StatusForbidden, "not_a_host", "Only registered hosts' agents say what their sshd takes.")
			return
		}
		var body gen.AgentHostDirect
		if !server.DecodeJSON(w, r, MaxBody, &body) {
			return
		}
		problem := ""
		if body.Problem != nil {
			problem = *body.Problem
		}
		ok, wait, err := svc.DirectReported(r.Context(), agent.Identity.ID, body.Ready, problem)
		switch {
		case errors.Is(err, hosts.ErrNotFound):
			server.WriteError(w, http.StatusNotFound, "unknown_host", "No live host has this agent's id.")
		case err != nil:
			log.Error("hosts: keeping what a host's agent says of direct logins", slog.String("host", agent.Identity.ID), slog.String("error", err.Error()))
			server.WriteError(w, http.StatusInternalServerError, "internal_error", "The server failed; the request ID names it in the server log.")
		case !ok:
			w.Header().Set("Retry-After", strconv.Itoa(int(math.Ceil(wait.Seconds()))))
			server.WriteError(w, http.StatusTooManyRequests, "rate_limited", "The agent calls this too often.")
		default:
			w.WriteHeader(http.StatusNoContent)
		}
	}
}

// agentDirectPlan is the plan's direct logins, nil while there are none on
// this control server.
func agentDirectPlan(svc *hosts.Service, r *http.Request, id string) (*gen.AgentHostDirectPlan, error) {
	set, on, ok, err := svc.DirectPlan(r.Context(), id)
	if err != nil || !ok {
		return nil, err
	}
	out := &gen.AgentHostDirectPlan{Enabled: on, Revision: set.Revision, Logins: make([]gen.AgentHostDirectLogin, len(set.Logins)), Ended: set.Ended}
	for i, l := range set.Logins {
		out.Logins[i] = gen.AgentHostDirectLogin{Lease: l.Lease, Login: l.Login, AgentForwarding: l.AgentForwarding,
			Recording: gen.AgentHostDirectLoginRecording(l.Recording)}
	}
	return out, nil
}
