// Package hostkeysapi serves the SSH host keys of servers (PRD §7.11.7,
// those of registered hosts are hostsapi's,
// §13.2): GET /api/vms/{id}/host-keys for those who may read the server,
// and the admin's decisions on a key a server presented, accept and
// dismiss, under /api/admin/vms/{id}/host-keys. The decisions are
// audited by the service.
package hostkeysapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"

	"github.com/go-chi/chi/v5"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/hostkeys"
	"github.com/josegonzalez/tidepool/internal/pki"
	"github.com/josegonzalez/tidepool/internal/server"
	"github.com/josegonzalez/tidepool/internal/tunnel"
	"github.com/josegonzalez/tidepool/internal/vms"
	"github.com/josegonzalez/tidepool/internal/vms/vmsapi"
)

// Options configures the routes.
type Options struct {
	// Service is the host keys. Required.
	Service *hostkeys.Service
	// VMs finds the servers. Required.
	VMs *vms.Service
}

type api struct {
	svc *hostkeys.Service
	vms *vms.Service
}

// Mount returns the function that adds the routes to a router, for
// server.Options.Mount. The routes rely on auth.Service.Middleware for
// sign-in.
func Mount(o Options) func(chi.Router) {
	a := &api{svc: o.Service, vms: o.VMs}
	return func(r chi.Router) {
		r.Get("/api/vms/{id}/host-keys", a.list)
		r.Group(func(r chi.Router) {
			r.Use(auth.RequireAdmin)
			r.Post("/api/admin/vms/{id}/host-keys/{key_id}/accept", a.decide(a.accept))
			r.Post("/api/admin/vms/{id}/host-keys/{key_id}/dismiss", a.decide(a.svc.Dismiss))
		})
	}
}

// writeErr answers err with its status and code.
func writeErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, vms.ErrNotFound), errors.Is(err, hostkeys.ErrNotFound):
		server.WriteError(w, http.StatusNotFound, "not_found", "No such object.")
	case errors.Is(err, hostkeys.ErrState):
		server.WriteError(w, http.StatusConflict, "conflict", "The key isn't waiting for a decision: it was accepted, dismissed or reported since.")
	default:
		server.WriteError(w, http.StatusInternalServerError, "internal_error", "The server failed; the request ID names it in the server log.")
	}
}

// KeyJSON is a key as the API shows it.
func KeyJSON(k hostkeys.Key) gen.HostKey {
	out := gen.HostKey{Id: k.ID, Algorithm: k.Algorithm, PublicKey: k.PublicKey, Fingerprint: k.Fingerprint,
		Source: gen.HostKeySource(k.Source), State: gen.HostKeyState(k.State), SeenAt: k.SeenAt, DecidedAt: k.DecidedAt}
	if k.State == hostkeys.StatePending || k.State == hostkeys.StateChanged {
		// Nobody decided about it yet: what is kept is that the agent
		// reported it.
		out.DecidedAt = nil
	} else if k.DecidedBy != "" {
		by := k.DecidedBy
		out.DecidedBy = &by
	}
	return out
}

// KnownJSON is what is known of keys at other machines as the API shows
// it.
func KnownJSON(ks []hostkeys.Known) []gen.KnownHostKey {
	out := make([]gen.KnownHostKey, len(ks))
	for i, k := range ks {
		out[i] = gen.KnownHostKey{Fingerprint: k.Fingerprint, State: gen.KnownHostKeyState(k.State), Kind: gen.KnownHostKeyKind(k.Kind),
			Id: k.ID, Name: k.Name, By: k.By, ByAdmin: k.ByAdmin, Deregistered: k.Deregistered}
	}
	return out
}

// DecisionJSON is a decision about a registered host's keys as the API
// shows it.
func DecisionJSON(d hostkeys.Decision) gen.HostKeyDecision {
	out := gen.HostKeyDecision{KeyId: d.Key.ID, Keys: make([]gen.HostKeyDecisionKey, len(d.Keys))}
	if d.Sharing != "" {
		out.Sharing = &d.Sharing
	}
	for i, k := range d.Keys {
		out.Keys[i] = gen.HostKeyDecisionKey{Id: k.ID, Algorithm: k.Algorithm, Fingerprint: k.Fingerprint,
			Known: KnownJSON(d.At(k.Fingerprint)), KnownTotal: d.Totals[k.Fingerprint]}
	}
	return out
}

// WaitingJSON is a machine's keys waiting for a decision as the needs
// attention list shows them, one entry for each decision.
func WaitingJSON(w hostkeys.Waiting) []gen.NeedsAttentionHostKey {
	pinned := w.Pinned
	if pinned == nil {
		pinned = []string{}
	}
	out := make([]gen.NeedsAttentionHostKey, len(w.Decisions))
	for i, d := range w.Decisions {
		out[i] = gen.NeedsAttentionHostKey{Key: KeyJSON(d.Key), Owner: w.Owner, Pinned: pinned}
		if w.TargetKind != pki.KindHost {
			out[i].VmId, out[i].VmName = &w.TargetID, &w.Name
			continue
		}
		decision := DecisionJSON(d)
		out[i].HostId, out[i].HostName, out[i].EnrolledByAdmin, out[i].Decision = &w.TargetID, &w.Name, &w.ByAdmin, &decision
	}
	return out
}

func (a *api) list(w http.ResponseWriter, r *http.Request) {
	v, _, err := vmsapi.Allowed(r.Context(), a.vms, auth.FromContext(r.Context()), chi.URLParam(r, "id"), "")
	if err != nil {
		writeErr(w, err)
		return
	}
	ks, err := a.svc.List(r.Context(), pki.KindVM, v.ID)
	if err != nil {
		writeErr(w, err)
		return
	}
	out := gen.HostKeyList{Items: make([]gen.HostKey, len(ks))}
	for i, k := range ks {
		out.Items[i] = KeyJSON(k)
	}
	server.WriteJSON(w, http.StatusOK, out)
}

// accept pins a server's key, which no other machine's matter to.
func (a *api) accept(ctx context.Context, kind, id, keyID string) (hostkeys.Key, error) {
	return a.svc.Accept(ctx, kind, id, keyID, hostkeys.Confirm{})
}

// decide runs an admin's decision on a server's key.
func (a *api) decide(fn func(ctx context.Context, kind, id, keyID string) (hostkeys.Key, error)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		v, err := vmsapi.Visible(r.Context(), a.vms, auth.FromContext(r.Context()), chi.URLParam(r, "id"))
		if err != nil {
			writeErr(w, err)
			return
		}
		k, err := fn(r.Context(), pki.KindVM, v.ID, chi.URLParam(r, "key_id"))
		if err != nil {
			writeErr(w, err)
			return
		}
		server.WriteJSON(w, http.StatusOK, KeyJSON(k))
	}
}

// AgentMessages handles the agents' host_keys control message (PRD
// §7.11.7): the agent of a server or a registered host reporting its sshd
// host keys over its mTLS tunnel, which replace the keys pinned for the
// machine. The machine is the one the agent's certificate names, never one
// the body names. A body that doesn't decode or a report the service
// refuses breaks the protocol, which closes the tunnel.
func AgentMessages(svc *hostkeys.Service) map[string]tunnel.MessageType {
	return map[string]tunnel.MessageType{
		tunnel.MessageHostKeys: {MaxBody: tunnel.MaxHostKeysBody, Handle: func(ctx context.Context, agent pki.Identity, body json.RawMessage) error {
			var m gen.AgentHostKeysMessage
			if err := json.Unmarshal(body, &m); err != nil {
				return fmt.Errorf("the body isn't valid: %w", tunnel.ErrProtocol)
			}
			err := svc.Report(ctx, agent, m.Keys)
			if errors.Is(err, hostkeys.ErrBadReport) {
				return fmt.Errorf("%w: %w", err, tunnel.ErrProtocol)
			}
			return err
		}},
	}
}
