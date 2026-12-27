package hostsapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/go-chi/chi/v5"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/enroll/enrollapi"
	"github.com/josegonzalez/tidepool/internal/hosts"
	"github.com/josegonzalez/tidepool/internal/pki"
	"github.com/josegonzalez/tidepool/internal/server"
	"github.com/josegonzalez/tidepool/internal/tunnel"
)

// AgentPlan answers GET /agent/bootstrap for a registered host's agent,
// for vmsapi.AgentOptions.Host: the SSH CA keys sshd trusts and the TLS
// CA bundle, which trust returns, read at each request so a rotation
// (PRD §8.7.4) applies at once, how users log in (§7.35.4), and the heartbeat. It holds none of a
// server's steps.
func AgentPlan(svc *hosts.Service, trust func() (sshCAKeys []string, caBundle []byte), log *slog.Logger) func(http.ResponseWriter, *http.Request, string) {
	return func(w http.ResponseWriter, r *http.Request, id string) {
		policy, hostKeys, ok, err := svc.AgentPolicy(r.Context(), id)
		if err != nil {
			log.Error("hosts: reading an agent's plan", slog.String("host", id), slog.String("error", err.Error()))
			server.WriteError(w, http.StatusInternalServerError, "internal_error", "The server failed; the request ID names it in the server log.")
			return
		}
		if !ok {
			server.WriteError(w, http.StatusNotFound, "unknown_host", "No live host has this agent's id.")
			return
		}
		enforce := gen.AgentHostPlanEnforcementKeep
		if policy != "" {
			enforce = gen.AgentHostPlanEnforcement(policy)
		}
		// Also without a policy: the host may be closed.
		mode, own, err := svc.OwnLogins(r.Context(), id)
		if err != nil {
			log.Error("hosts: reading an agent's plan", slog.String("host", id), slog.String("error", err.Error()))
			server.WriteError(w, http.StatusInternalServerError, "internal_error", "The server failed; the request ID names it in the server log.")
			return
		}
		gatewaySSHD, err := svc.GatewaySSHD(r.Context(), id)
		if err != nil {
			log.Error("hosts: reading an agent's plan", slog.String("host", id), slog.String("error", err.Error()))
			server.WriteError(w, http.StatusInternalServerError, "internal_error", "The server failed; the request ID names it in the server log.")
			return
		}
		var name *string
		switch prefix, err := svc.AgentCertPrefix(r.Context(), id); {
		case err != nil:
			log.Error("hosts: reading an agent's plan", slog.String("host", id), slog.String("error", err.Error()))
			server.WriteError(w, http.StatusInternalServerError, "internal_error", "The server failed; the request ID names it in the server log.")
			return
		case prefix != "":
			name = &prefix
		}
		direct, err := agentDirectPlan(svc, r, id)
		if err != nil {
			log.Error("hosts: reading an agent's plan", slog.String("host", id), slog.String("error", err.Error()))
			server.WriteError(w, http.StatusInternalServerError, "internal_error", "The server failed; the request ID names it in the server log.")
			return
		}
		keys, bundle := trust()
		server.WriteJSON(w, http.StatusOK, gen.AgentHostPlan{SshCaKeys: keys, CaBundle: string(bundle),
			Enforcement: enforce, GatewaySshd: gatewaySSHD, HostKeys: hostKeys, LoginMode: gen.AgentHostPlanLoginMode(mode), OwnLogins: own, CertificateName: name, Direct: direct,
			Heartbeat: gen.AgentHeartbeatPlan{IntervalSeconds: int(hosts.HeartbeatEvery / time.Second),
				Signals: []gen.AgentHeartbeatPlanSignals{}, Processes: []string{}}})
	}
}

// MountAgent returns the function that adds POST /agent/host-names, which a
// host's agent sends once it had sshd take certificates that name the host
// (§7.35.3), or before it no longer does, and POST /agent/host-direct, for
// those of direct logins (§7.35.4). Their access rules (Agent rules) are in internal/auth's route policy.
func MountAgent(svc *hosts.Service, log *slog.Logger) func(chi.Router) {
	return func(r chi.Router) {
		r.Post("/agent/host-direct", agentDirect(svc, log))
		r.Post("/agent/host-names", func(w http.ResponseWriter, r *http.Request) {
			agent, _ := enrollapi.AgentFrom(r.Context())
			if agent.Identity.Kind != pki.KindHost {
				server.WriteError(w, http.StatusForbidden, "not_a_host", "Only registered hosts' agents say what their sshd takes.")
				return
			}
			var body gen.AgentHostNames
			if !server.DecodeJSON(w, r, MaxBody, &body) {
				return
			}
			ok, wait, err := svc.NamesCall(r.Context(), agent.Identity.ID, body.Login == nil)
			if err == nil && !ok {
				w.Header().Set("Retry-After", strconv.Itoa(int((wait+time.Second-1)/time.Second)))
				server.WriteError(w, http.StatusTooManyRequests, "rate_limited", "The agent calls this too often.")
				return
			}
			ok = false
			switch {
			case err != nil:
			case body.Login == nil:
				problem := ""
				if body.Problem != nil {
					problem = *body.Problem
				}
				err = svc.NamesLost(r.Context(), agent.Identity.ID, problem)
			case !validLogin(*body.Login):
				server.WriteError(w, http.StatusBadRequest, "bad_request", "The login isn't valid.")
				return
			default:
				ok, err = svc.TryNames(r.Context(), agent.Identity.ID, *body.Login)
			}
			switch {
			case err == nil:
				server.WriteJSON(w, http.StatusOK, gen.AgentHostNamesAnswer{Accepted: ok})
			case errors.Is(err, hosts.ErrNotFound):
				server.WriteError(w, http.StatusNotFound, "unknown_host", "No live host has this agent's id.")
			case errors.Is(err, hosts.ErrNamesBusy):
				server.WriteError(w, http.StatusConflict, "busy", "The host's sshd is being asked already.")
			case errors.Is(err, hosts.ErrNamesTry):
				log.Warn("hosts: asking a host's sshd about its certificates", slog.String("host", agent.Identity.ID), slog.String("error", err.Error()))
				server.WriteError(w, http.StatusBadGateway, "host_unanswered", "The host's sshd didn't answer.")
			default:
				log.Error("hosts: keeping what a host's certificates name", slog.String("host", agent.Identity.ID), slog.String("error", err.Error()))
				server.WriteError(w, http.StatusInternalServerError, "internal_error", "The server failed; the request ID names it in the server log.")
			}
		})
	}
}

// validLogin reports whether an account an agent names may be tried.
func validLogin(login string) bool {
	return login != "" && len(login) <= 256 && utf8.ValidString(login) && !strings.ContainsFunc(login, func(r rune) bool { return !unicode.IsPrint(r) })
}

// AgentMessages are the servers' control messages with a host's
// heartbeat and its trust and enforcement reports handled too. A host's
// agent sends no other message but its SSH host keys, which hostkeysapi's
// handler takes from both, so the servers' handlers refuse the rest, and the
// tunnel's message budget counts a host's heartbeats as it does a server's.
func AgentMessages(svc *hosts.Service, servers map[string]tunnel.MessageType) map[string]tunnel.MessageType {
	out := maps.Clone(servers)
	next := servers[tunnel.MessageHeartbeat]
	out[tunnel.MessageHeartbeat] = tunnel.MessageType{MaxBody: next.MaxBody,
		Handle: func(ctx context.Context, agent pki.Identity, body json.RawMessage) error {
			if agent.Kind != pki.KindHost {
				return next.Handle(ctx, agent, body)
			}
			var m gen.AgentHeartbeatMessage
			if err := json.Unmarshal(body, &m); err != nil {
				return fmt.Errorf("the body isn't valid: %w", tunnel.ErrProtocol)
			}
			return svc.Heartbeat(ctx, agent.ID)
		}}
	out[tunnel.MessageHostTrust] = tunnel.MessageType{MaxBody: tunnel.MaxHostTrustBody,
		Handle: func(ctx context.Context, agent pki.Identity, body json.RawMessage) error {
			var m gen.AgentHostTrustMessage
			if err := json.Unmarshal(body, &m); err != nil {
				return fmt.Errorf("the body isn't valid: %w", tunnel.ErrProtocol)
			}
			if agent.Kind != pki.KindHost {
				return fmt.Errorf("only a host reports its trust: %w", tunnel.ErrProtocol)
			}
			return svc.TrustReported(ctx, agent.ID, m.Error, m.MatchCa, m.Warning)
		}}
	out[tunnel.MessageHostEnforcement] = tunnel.MessageType{MaxBody: tunnel.MaxHostEnforcementBody,
		Handle: func(ctx context.Context, agent pki.Identity, body json.RawMessage) error {
			var m gen.AgentHostEnforcementMessage
			if err := json.Unmarshal(body, &m); err != nil {
				return fmt.Errorf("the body isn't valid: %w", tunnel.ErrProtocol)
			}
			if agent.Kind != pki.KindHost {
				return fmt.Errorf("only a host reports how users log in: %w", tunnel.ErrProtocol)
			}
			return svc.EnforcementReported(ctx, agent.ID, m.GatewayOnly, m.Closed, m.Error)
		}}
	return out
}

// AgentOpened records each host's agent as its tunnel opens, when it was
// seen and its version, and hands servers' to next.
func AgentOpened(svc *hosts.Service, log *slog.Logger, next func(context.Context, pki.Identity, tunnel.Hello)) func(context.Context, pki.Identity, tunnel.Hello) {
	return func(ctx context.Context, agent pki.Identity, h tunnel.Hello) {
		if agent.Kind != pki.KindHost {
			next(ctx, agent, h)
			return
		}
		if err := svc.AgentConnected(context.WithoutCancel(ctx), agent.ID, h.Version); err != nil {
			log.Error("hosts: recording a host's agent", slog.String("host", agent.ID), slog.String("error", err.Error()))
		}
	}
}
