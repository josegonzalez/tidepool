package hostsapi

import (
	"context"
	"errors"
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

// writeHostKeys answers with the host's keys.
func (a *api) writeHostKeys(w http.ResponseWriter, r *http.Request, id string) error {
	ks, err := a.keys.List(r.Context(), pki.KindHost, id)
	if err != nil {
		return err
	}
	out := gen.HostKeyList{Items: make([]gen.HostKey, len(ks))}
	for i, k := range ks {
		out.Items[i] = hostkeysapi.KeyJSON(k)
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
		return a.writeHostKeys(w, r, h.ID)
	})
}

func (a *api) pinHostKey(w http.ResponseWriter, r *http.Request) {
	var body gen.HostKeyPin
	if !server.DecodeJSON(w, r, MaxBody, &body) {
		return
	}
	a.withCaller(w, r, func(c hosts.Caller) error {
		id := chi.URLParam(r, "id")
		if _, err := a.svc.PinKey(r.Context(), c, id, body.HostKey, body.Replace != nil && *body.Replace); err != nil {
			return err
		}
		return a.writeHostKeys(w, r, id)
	})
}

func (a *api) acceptHostKey(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Query().Get("shared") {
	case "", "false":
		a.decideHostKey(a.keys.Accept)(w, r)
	case "true":
		a.decideHostKey(a.keys.AcceptShared)(w, r)
	default:
		server.WriteError(w, http.StatusBadRequest, "bad_request", "The shared parameter must be true or false.")
	}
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

// writeSharedErr answers a key another host has pinned too.
func writeSharedErr(w http.ResponseWriter, err error) bool {
	se, ok := errors.AsType[*hostkeys.SharedError](err)
	if ok {
		server.WriteError(w, http.StatusConflict, "key_shared", "This SSH host key is pinned for "+strings.Join(se.Names(), ", ")+
			" too. The machines are copies of one another, or one passes itself off as the other. If you accept it for both, whoever is root on one "+
			"can reach the other with the logins Tidepool grants on the first. Accept it with shared=true if that is what you want.")
	}
	return ok
}
