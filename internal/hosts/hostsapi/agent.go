package hostsapi

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"time"

	"github.com/josegonzalez/tidepool/internal/api/gen"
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
		keys, bundle := trust()
		server.WriteJSON(w, http.StatusOK, gen.AgentHostPlan{SshCaKeys: keys, CaBundle: string(bundle),
			Enforcement: enforce, GatewaySshd: gatewaySSHD, HostKeys: hostKeys, LoginMode: gen.AgentHostPlanLoginMode(mode), OwnLogins: own,
			Heartbeat: gen.AgentHeartbeatPlan{IntervalSeconds: int(hosts.HeartbeatEvery / time.Second),
				Signals: []gen.AgentHeartbeatPlanSignals{}, Processes: []string{}}})
	}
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
