package vmsapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net/http"
	"slices"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/enroll"
	"github.com/josegonzalez/tidepool/internal/enroll/enrollapi"
	"github.com/josegonzalez/tidepool/internal/pki"
	"github.com/josegonzalez/tidepool/internal/secrets"
	"github.com/josegonzalez/tidepool/internal/server"
	"github.com/josegonzalez/tidepool/internal/tunnel"
	"github.com/josegonzalez/tidepool/internal/vms"
)

// AgentOptions configures the agent's route and messages.
type AgentOptions struct {
	// Service is servers. Required.
	Service *vms.Service
	Logger  *slog.Logger
	// Trust returns the SSH CA keys sshd trusts and the TLS CA bundle,
	// read at each request so a rotation (PRD §8.7.4) applies at once:
	// pki.PKI's SSHCAPublicKeys and TLSCAPEM. When nil, the plan names
	// only the service's SSH CA key and no bundle.
	Trust func() (sshCAKeys []string, caBundle []byte)
	// Forwarding returns what the user with the id may forward, which
	// their keys for direct access allow (PRD §7.12): auth's
	// permissions, everything for an admin. A failure answers 500.
	// When nil, direct keys allow no forwarding.
	Forwarding func(ctx context.Context, userID string) (port, agent bool, err error)
	// DirectAllowed reports whether the user with the id may log in to
	// their servers directly: not an account of the auth proxy whose
	// proxy sign-in is stale, whose keys the gateway refuses too
	// (§7.26.3). A failure answers 500. When nil, every owner may.
	DirectAllowed func(ctx context.Context, userID string) (bool, error)
	// Host answers a registered host's agent with the host's plan
	// (§7.35.1), given the host's id. When nil, hosts have no plan.
	Host func(w http.ResponseWriter, r *http.Request, id string)
}

// MountAgent returns the function that adds GET /agent/bootstrap, for
// server.Options.MountAgent. Its access rule (an Agent rule) is in
// internal/auth's route policy, checked by auth.AgentGate.
func MountAgent(o AgentOptions) func(chi.Router) {
	log := o.Logger
	if log == nil {
		log = slog.Default()
	}
	return func(r chi.Router) {
		r.Get("/agent/bootstrap", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Cache-Control", "no-store")
			// AgentGate's authenticator always sets the agent on this route.
			agent, _ := enrollapi.AgentFrom(r.Context())
			if agent.Identity.Kind != pki.KindVM {
				if o.Host != nil {
					o.Host(w, r, agent.Identity.ID)
					return
				}
				server.WriteError(w, http.StatusForbidden, "not_a_server", "Only servers' agents bootstrap.")
				return
			}
			p, err := o.Service.Plan(r.Context(), agent.Identity.ID, agent.Serial)
			if errors.Is(err, vms.ErrUnknown) {
				server.WriteError(w, http.StatusNotFound, "unknown_server", "No live server has this agent's id.")
				return
			}
			if errors.Is(err, enroll.ErrCertInvalid) {
				server.WriteError(w, http.StatusUnauthorized, "invalid_certificate", replacedAgent)
				return
			}
			if err != nil {
				log.Error("vms: reading an agent's plan", slog.String("vm", agent.Identity.ID), slog.String("error", err.Error()))
				server.WriteError(w, http.StatusInternalServerError, "internal_error", "The server failed; the request ID names it in the server log.")
				return
			}
			// What can't be read fails the request, so the agent keeps its
			// last plan and asks again, rather than taking keys away.
			if o.DirectAllowed != nil && len(p.DirectKeys) > 0 {
				ok, err := o.DirectAllowed(r.Context(), p.OwnerID)
				if err != nil {
					log.Error("vms: reading whether an owner may log in directly", slog.String("vm", agent.Identity.ID),
						slog.String("error", err.Error()))
					server.WriteError(w, http.StatusInternalServerError, "internal_error", "The server failed; the request ID names it in the server log.")
					return
				}
				if !ok {
					p.DirectKeys = nil
				}
			}
			out := PlanJSON(p)
			if o.Forwarding != nil && len(p.DirectKeys) > 0 {
				port, agentFwd, err := o.Forwarding(r.Context(), p.OwnerID)
				if err != nil {
					log.Error("vms: reading an owner's forwarding permissions", slog.String("vm", agent.Identity.ID),
						slog.String("error", err.Error()))
					server.WriteError(w, http.StatusInternalServerError, "internal_error", "The server failed; the request ID names it in the server log.")
					return
				}
				out.DirectPortForwarding, out.DirectAgentForwarding = &port, &agentFwd
			}
			if o.Trust != nil {
				keys, bundle := o.Trust()
				out.SshCaKey, out.SshCaKeys, out.CaBundle = keys[0], keys, string(bundle)
			}
			WritePlan(w, out)
		})
		mountHomeSeed(r, o.Service, log)
		mountDotfiles(r, o.Service, log)
	}
}

// WritePlan writes a plan as GET /agent/bootstrap's answer. Its scripts
// keep <, > and & as they are rather than escaped six bytes each, so
// the largest plan fits what the agent reads (§7.9.6.1).
func WritePlan(w http.ResponseWriter, out gen.AgentBootstrap) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(out)
}

// seconds is d in whole seconds, rounded up, so a wait of less than a
// second isn't none.
func seconds(d time.Duration) int { return int(math.Ceil(d.Seconds())) }

// PlanJSON is a plan as the agent reads it.
func PlanJSON(p vms.Plan) gen.AgentBootstrap {
	out := gen.AgentBootstrap{Bootstrap: p.Bootstrap, Run: optional(p.Run), Steps: make([]gen.BootstrapStep, len(p.Steps)),
		Account:  AccountJSON(p.Account),
		SshCaKey: p.CAKey, SshCaKeys: []string{p.CAKey}, SetupScript: p.SetupScript, Attempts: p.Attempts, BackoffSeconds: seconds(p.Backoff),
		Heartbeat: gen.AgentHeartbeatPlan{IntervalSeconds: seconds(p.Heartbeat.Interval),
			Signals: make([]gen.AgentHeartbeatPlanSignals, len(p.Heartbeat.Signals)), CpuPercent: p.Heartbeat.CPUPercent,
			WindowSeconds: seconds(p.Heartbeat.Window), Processes: list(p.Heartbeat.Processes)}}
	if p.OfflineGrace > 0 {
		out.Offline = &gen.AgentOfflinePlan{GraceSeconds: seconds(p.OfflineGrace), Action: gen.AgentOfflinePlanAction(p.OfflineAction)}
	}
	for i, s := range p.Steps {
		out.Steps[i] = gen.BootstrapStep(s)
	}
	for i, s := range p.Heartbeat.Signals {
		out.Heartbeat.Signals[i] = gen.AgentHeartbeatPlanSignals(s)
	}
	// A policy this release doesn't know records output, so a session
	// is never recorded less than asked, as on the gateway.
	rec := gen.AgentBootstrapRecording(p.Recording)
	if !rec.Valid() {
		rec = gen.AgentBootstrapRecordingOutput
	}
	out.Recording = &rec
	keys := slices.Clone(p.DirectKeys)
	if keys == nil {
		keys = []string{}
	}
	out.DirectKeys = &keys
	vols := make([]gen.AgentVolume, len(p.Volumes))
	for i, v := range p.Volumes {
		vols[i] = gen.AgentVolume{Kind: gen.AgentVolumeKind(v.Kind), MountPath: v.MountPath}
	}
	out.Volumes = &vols
	if p.Sync != nil {
		sync := syncPlanJSON(*p.Sync)
		out.Sync = &sync
	}
	if p.HomeSeed != nil {
		onlyIfNew := p.HomeSeed.OnlyIfNew
		out.HomeSeed = &gen.AgentHomeSeedPlan{OnlyIfNew: &onlyIfNew}
	}
	out.NetworkHome = NetworkHomeJSON(p.NetworkHome)
	out.Secrets = SecretsJSON(p.Secrets)
	if p.Dotfiles != nil {
		onlyIfNew := p.Dotfiles.OnlyIfNew
		out.Dotfiles = &gen.AgentDotfilesPlan{OnlyIfNew: &onlyIfNew}
	}
	if p.Repo != nil {
		out.Repo = &gen.AgentRepoPlan{Url: p.Repo.URL, Branch: optional(p.Repo.Branch), Dir: p.Repo.Dir}
	}
	return out
}

// syncPlanJSON is a sync home's settings as the agent reads them.
func syncPlanJSON(p vms.SyncPlan) gen.AgentSyncPlan {
	return gen.AgentSyncPlan{Home: p.Home, PushIntervalSeconds: max(seconds(p.PushInterval), 1), Excludes: list(p.Excludes),
		MaxBytes: p.MaxBytes}
}

// SecretStoresJSON are secret stores as the agent logs in to them.
func SecretStoresJSON(stores []secrets.Store) []gen.AgentSecretStore {
	out := make([]gen.AgentSecretStore, len(stores))
	for i, st := range stores {
		out[i] = gen.AgentSecretStore{Name: st.Name, Type: st.Type, Audience: st.Audience, Address: optional(st.Address),
			Role: optional(st.Role), Region: optional(st.Region), Mount: optional(st.Mount), Namespace: optional(st.Namespace),
			Tenant: optional(st.Tenant)}
		if st.StoredCredential {
			out[i].Credential = &st.StoredCredential
		}
	}
	return out
}

// SecretSourceJSON is where the agent fetches one secret from.
func SecretSourceJSON(f vms.SecretFetch) gen.AgentSecretSource {
	return gen.AgentSecretSource{Name: f.Name, Store: f.Store, Path: f.Path, Key: optional(f.Key), User: f.User, Available: f.Available}
}

// SecretsJSON is what the secrets step fetches, as the agent reads it:
// where each secret is, never a value. Nil for none.
func SecretsJSON(p *vms.SecretsPlan) *gen.AgentSecrets {
	if p == nil {
		return nil
	}
	out := &gen.AgentSecrets{Stores: SecretStoresJSON(p.Stores), Refs: make([]gen.AgentSecretRef, len(p.Refs))}
	for i, r := range p.Refs {
		out.Refs[i] = gen.AgentSecretRef{Source: SecretSourceJSON(r), Env: optional(r.Env), File: optional(r.File)}
		if r.File != "" {
			out.Refs[i].Mode = new(r.FileMode())
		}
	}
	return out
}

// AccountJSON is an account as the agent reads it.
func AccountJSON(a vms.Account) gen.AgentAccount {
	out := gen.AgentAccount{Login: a.Login, Uid: a.UID, Gid: a.GID, Principal: a.Principal, Sudo: a.Sudo}
	if a.Shell != "" {
		out.Shell = &a.Shell
	}
	return out
}

// NetworkHomeJSON is a network home's plan as the agent reads it, in its
// plan and in an unmount request, nil for none. Its credential values
// are the owner's secrets: never logged.
func NetworkHomeJSON(n *vms.NetworkHomePlan) *gen.AgentNetworkHome {
	if n == nil {
		return nil
	}
	unreachable := gen.AgentNetworkHomeUnreachableFail
	if n.Local {
		unreachable = gen.AgentNetworkHomeUnreachableLocal
	}
	out := &gen.AgentNetworkHome{Home: n.Home, MountScript: n.MountScript, UnmountScript: n.UnmountScript,
		Unreachable: unreachable, Credentials: list(n.Credentials), CredentialValues: map[string][]byte{}}
	for k, v := range n.Values {
		out.CredentialValues[k] = v
	}
	if n.Mode != "" {
		m := gen.AgentNetworkHomeMode(n.Mode)
		out.Mode = &m
	}
	return out
}

// AgentMessages are the control messages of servers' agents: bootstrap
// steps, the bootstrap's end and heartbeats, each bounded in size. A body
// that isn't its type's, or names an unknown step or status, breaks the
// protocol and closes the tunnel. A host's agent sends none of them.
func AgentMessages(svc *vms.Service) map[string]tunnel.MessageType {
	return map[string]tunnel.MessageType{
		tunnel.MessageStep: {MaxBody: tunnel.MaxStepBody, Handle: forServer(func(ctx context.Context, id string, m gen.AgentStepMessage) error {
			r := vms.StepReport{Run: m.Run, Step: string(m.Step), Status: string(m.Status), Detail: deref(m.Detail)}
			if m.Home != nil {
				r.Home = string(*m.Home)
			}
			r.DotfilesPending = m.DotfilesPending != nil && *m.DotfilesPending
			return svc.ReportStep(ctx, id, r)
		})},
		tunnel.MessageHome: {MaxBody: tunnel.MaxHomeBody, Handle: forServer(func(ctx context.Context, id string, m gen.AgentHomeMessage) error {
			return svc.ReportHome(ctx, id, vms.HomeReport{Home: string(m.Home), Detail: deref(m.Detail), Tunnel: tunnel.From(ctx)})
		})},
		tunnel.MessageDotfiles: {MaxBody: tunnel.MaxDotfilesBody, Handle: forServer(func(ctx context.Context, id string, m gen.AgentDotfilesMessage) error {
			return svc.ReportDotfiles(ctx, id, vms.DotfilesReport{Run: m.Run, Status: string(m.Status), Detail: deref(m.Detail)})
		})},
		tunnel.MessageSecrets: {MaxBody: tunnel.MaxSecretsBody, Handle: forServer(func(ctx context.Context, id string, m gen.AgentSecretsMessage) error {
			return svc.ReportSecrets(ctx, id, vms.SecretsReport{Run: m.Run, Status: string(m.Status), Detail: deref(m.Detail)})
		})},
		tunnel.MessageBootstrap: {MaxBody: tunnel.MaxBootstrapBody, Handle: forServer(func(ctx context.Context, id string, m gen.AgentBootstrapMessage) error {
			step := ""
			if m.Step != nil {
				step = string(*m.Step)
			}
			return svc.Bootstrapped(ctx, id, vms.Result{Run: m.Run, OK: m.Ok, Step: step, Error: deref(m.Error)})
		})},
		tunnel.MessageHeartbeat: {MaxBody: tunnel.MaxHeartbeatBody, Handle: forServer(func(ctx context.Context, id string, m gen.AgentHeartbeatMessage) error {
			hb := vms.Heartbeat{Sessions: m.Sessions}
			if m.InputAt != nil {
				hb.InputAt = *m.InputAt
			}
			if m.CpuPercent != nil {
				hb.CPUPercent = float64(*m.CpuPercent)
			}
			if m.Processes != nil {
				hb.Processes = *m.Processes
			}
			return svc.Heartbeat(ctx, id, hb)
		})},
	}
}

// forServer decodes a message's body into T and hands it to fn with the
// server's id, which comes from the agent's certificate, never from the
// body. A body that doesn't decode, or that fn finds invalid, is a
// protocol violation; a host's message is one too. Unknown fields are
// ignored, as in the hello, so an agent of another version keeps its
// tunnel until it upgrades.
func forServer[T any](fn func(ctx context.Context, id string, m T) error) tunnel.MessageHandler {
	return func(ctx context.Context, agent pki.Identity, body json.RawMessage) error {
		if agent.Kind != pki.KindVM {
			return fmt.Errorf("a host's agent sent a server's message: %w", tunnel.ErrProtocol)
		}
		var m T
		dec := json.NewDecoder(bytes.NewReader(body))
		if err := dec.Decode(&m); err != nil {
			return fmt.Errorf("the body isn't valid: %w", tunnel.ErrProtocol)
		}
		err := fn(ctx, agent.ID, m)
		if errors.Is(err, vms.ErrBadReport) {
			return fmt.Errorf("%w: %w", err, tunnel.ErrProtocol)
		}
		return err
	}
}

// AgentOpened records each server's agent as its tunnel opens: when it
// was seen and its version.
func AgentOpened(svc *vms.Service, log *slog.Logger) func(ctx context.Context, agent pki.Identity, h tunnel.Hello) {
	return func(ctx context.Context, agent pki.Identity, h tunnel.Hello) {
		if agent.Kind != pki.KindVM {
			return
		}
		if err := svc.AgentConnected(context.WithoutCancel(ctx), agent.ID, h.Version); err != nil {
			log.Error("vms: recording a server's agent", slog.String("vm", agent.ID), slog.String("error", err.Error()))
		}
		// The tunnel may report the server's home once, until it closes.
		if t := tunnel.From(ctx); t != nil {
			svc.HomeTunnelOpened(agent.ID, t)
			go func() {
				<-t.Done()
				svc.HomeTunnelClosed(agent.ID, t)
			}()
		}
	}
}
