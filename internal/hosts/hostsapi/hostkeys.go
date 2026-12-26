package hostsapi

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/hostkeys"
	"github.com/josegonzalez/tidepool/internal/hostkeys/hostkeysapi"
	"github.com/josegonzalez/tidepool/internal/hosts"
	"github.com/josegonzalez/tidepool/internal/pki"
	"github.com/josegonzalez/tidepool/internal/server"
)

// mountHostKeys adds the routes of the hosts' SSH host keys (§7.11.7).
func (a *api) mountHostKeys(r chi.Router) {
	r.Get("/api/hosts/{id}/host-keys", a.hostKeys)
	r.With(auth.RequireAdmin).Post("/api/hosts/{id}/host-keys", a.pinHostKey)
	r.With(auth.RequireAdmin).Post("/api/admin/hosts/{id}/host-keys/{key_id}/accept", a.acceptHostKey)
	r.With(auth.RequireAdmin).Post("/api/admin/hosts/{id}/host-keys/{key_id}/dismiss", a.decideHostKey(a.keys.Dismiss))
}

// writeHostKeys answers with the host's keys, and for an admin what they
// can decide about them.
func (a *api) writeHostKeys(w http.ResponseWriter, r *http.Request, c hosts.Caller, id string) error {
	ks, err := a.keys.List(r.Context(), pki.KindHost, id)
	if err != nil {
		return err
	}
	out := gen.HostKeyList{Items: make([]gen.HostKey, len(ks))}
	for i, k := range ks {
		out.Items[i] = hostkeysapi.KeyJSON(k)
	}
	if c.Admin {
		ds, err := a.keys.Decisions(r.Context(), id)
		if err != nil {
			return err
		}
		list := make([]gen.HostKeyDecision, len(ds))
		for i, d := range ds {
			list[i] = hostkeysapi.DecisionJSON(d)
		}
		out.Decisions = &list
	}
	server.WriteJSON(w, http.StatusOK, out)
	return nil
}

func (a *api) hostKeys(w http.ResponseWriter, r *http.Request) {
	a.withCaller(w, r, func(c hosts.Caller) error {
		h, err := a.svc.Host(r.Context(), c, chi.URLParam(r, "id"))
		if err != nil {
			return err
		}
		return a.writeHostKeys(w, r, c, h.ID)
	})
}

func (a *api) pinHostKey(w http.ResponseWriter, r *http.Request) {
	var body gen.HostKeyPin
	if !server.DecodeJSON(w, r, MaxBody, &body) {
		return
	}
	a.withCaller(w, r, func(c hosts.Caller) error {
		id := chi.URLParam(r, "id")
		sharing := ""
		if body.Sharing != nil {
			sharing = *body.Sharing
		}
		if _, err := a.svc.PinKey(r.Context(), c, id, body.HostKey, body.Replace != nil && *body.Replace, sharing); err != nil {
			return err
		}
		return a.writeHostKeys(w, r, c, id)
	})
}

func (a *api) acceptHostKey(w http.ResponseWriter, r *http.Request) {
	var body gen.HostKeyAccept
	if !server.DecodeJSON(w, r, MaxBody, &body) {
		return
	}
	c := confirmOf(body)
	a.decideHostKey(func(ctx context.Context, kind, id, keyID string) (hostkeys.Key, error) {
		return a.keys.Accept(ctx, kind, id, keyID, c)
	})(w, r)
}

// confirmOf is what an admin saw of a host's keys.
func confirmOf(body gen.HostKeyAccept) hostkeys.Confirm {
	c := hostkeys.Confirm{Fingerprints: body.Fingerprints}
	if body.Sharing != nil {
		c.Sharing = *body.Sharing
	}
	return c
}

// decideHostKey runs an admin's decision on a live host's key.
func (a *api) decideHostKey(fn func(ctx context.Context, kind, id, keyID string) (hostkeys.Key, error)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		a.withCaller(w, r, func(c hosts.Caller) error {
			h, err := a.svc.Host(r.Context(), c, chi.URLParam(r, "id"))
			if err != nil {
				return err
			}
			if h.State != hosts.StateActive {
				return hosts.ErrDeregistered
			}
			k, err := fn(r.Context(), pki.KindHost, h.ID, chi.URLParam(r, "key_id"))
			if err == nil {
				server.WriteJSON(w, http.StatusOK, hostkeysapi.KeyJSON(k))
			}
			return err
		})
	}
}

// maxShared is the most machines a key_shared answer names.
const maxShared = 20

// writeKeysErr answers what keeps an admin's keys from being pinned: other
// machines have one, or they aren't those the admin saw.
func writeKeysErr(w http.ResponseWriter, err error) bool {
	if errors.Is(err, hostkeys.ErrKeysChanged) {
		server.WriteError(w, http.StatusConflict, "keys_changed", "The keys this would accept aren't those the request names: the host reported or presented others since. Read them again, then decide.")
		return true
	}
	se, ok := errors.AsType[*hostkeys.SharedError](err)
	if !ok {
		return false
	}
	names, n := se.Names()
	msg := "The other machines that had these SSH host keys changed since. Read the keys again, then decide."
	if n > 0 {
		msg = "Other machines have or had one of these SSH host keys: " + strings.Join(names, ", ")
		if n > len(names) {
			msg += fmt.Sprintf(" and %d more", n-len(names))
		}
		msg += ". They are copies of one another, or one passes itself off as another. If you go on, whoever is root on one of the hosts " +
			"can reach the others with the logins Tidepool grants on the first. Send the sharing code if that is what you want."
	}
	server.WriteJSON(w, http.StatusConflict, gen.Error{Error: gen.ErrorBody{Code: "key_shared", Message: msg, Details: &map[string]any{
		"sharing": se.Sharing, "known": hostkeysapi.KnownJSON(se.Known[:min(len(se.Known), maxShared)]), "machines": n}}})
	return true
}
