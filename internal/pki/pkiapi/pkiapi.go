// Package pkiapi serves the admin API of key rotation (PRD §8.7.4,
// §13.8): GET /api/admin/keys lists the rotatable keys' generations;
// POST /api/admin/keys/{name}/rotate, activate and retire take the
// rotation's three steps; and DELETE /api/admin/keys/{name}/next
// cancels a next key before it signs. The routes are admin-only in
// internal/auth's route policy, and the writes are audited through the
// request's entry.
package pkiapi

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/pki"
	"github.com/josegonzalez/tidepool/internal/server"
)

// MaxBody bounds a rotate request's body.
const MaxBody = 1 << 10

// Names maps the API's key names to the keys' file names.
var Names = map[gen.PKIKeyName]string{
	gen.PKIKeySSHCA: pki.SSHCAKey,
	gen.PKIKeyTLSCA: pki.TLSCAKey,
	gen.PKIKeyOIDC:  pki.OIDCKey,
}

// apiName is a key's name in the API.
func apiName(name string) gen.PKIKeyName {
	for n, file := range Names {
		if file == name {
			return n
		}
	}
	return gen.PKIKeyName(name)
}

// Keys is what the routes need of pki.PKI.
type Keys interface {
	Keys(ctx context.Context) ([]pki.Key, error)
	Rotate(ctx context.Context, name string, immediate bool) (pki.Key, error)
	Activate(ctx context.Context, name string) (pki.Key, error)
	Retire(ctx context.Context, name string) (pki.Key, error)
	Cancel(ctx context.Context, name string) (pki.Key, error)
}

// Options configures Mount.
type Options struct {
	// PKI holds the keys. Required.
	PKI    Keys
	Logger *slog.Logger
}

type api struct {
	pki Keys
	log *slog.Logger
}

// Mount returns the function that adds the routes, for
// server.Options.Mount.
func Mount(o Options) func(chi.Router) {
	a := &api{pki: o.PKI, log: o.Logger}
	if a.log == nil {
		a.log = slog.Default()
	}
	return func(r chi.Router) {
		r.Get("/api/admin/keys", a.list)
		r.Post("/api/admin/keys/{name}/rotate", a.rotate)
		r.Post("/api/admin/keys/{name}/activate", a.step(Keys.Activate, signing))
		r.Post("/api/admin/keys/{name}/retire", a.step(Keys.Retire, KeyJSON))
		r.Delete("/api/admin/keys/{name}/next", a.cancel)
	}
}

// KeyJSON is a key's generation as the API shows it.
func KeyJSON(k pki.Key) gen.PKIKey {
	out := gen.PKIKey{Name: apiName(k.Name), Generation: k.Generation, File: k.File,
		Fingerprint: k.Fingerprint, State: gen.PKIKeyState(k.State), CreatedAt: k.CreatedAt,
		ActivateAt: optional(k.ActivateAt), ActivatedAt: optional(k.ActivatedAt),
		RetireAt: optional(k.RetireAt), RetiredAt: optional(k.RetiredAt)}
	if k.PublicKey != "" {
		out.PublicKey = &k.PublicKey
	}
	return out
}

// signing is KeyJSON for the answer to a step that moved the key's
// signing to a new generation: for the SSH CA it warns about agentless
// hosts (§8.7.4).
func signing(k pki.Key) gen.PKIKey {
	out := KeyJSON(k)
	if k.Name == pki.SSHCAKey {
		w := pki.AgentlessHostsWarning
		out.Warning = &w
	}
	return out
}

func optional(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	return &t
}

func (a *api) list(w http.ResponseWriter, r *http.Request) {
	ks, err := a.pki.Keys(r.Context())
	if err != nil {
		a.internal(w, err)
		return
	}
	out := gen.PKIKeyList{Keys: make([]gen.PKIKey, len(ks))}
	for i, k := range ks {
		out.Keys[i] = KeyJSON(k)
	}
	server.WriteJSON(w, http.StatusOK, out)
}

// name reads the {name} parameter, answering 404 for one that isn't a
// rotatable key.
func name(w http.ResponseWriter, r *http.Request) (string, bool) {
	n, ok := Names[gen.PKIKeyName(chi.URLParam(r, "name"))]
	if !ok {
		server.WriteError(w, http.StatusNotFound, "not_found", "No rotatable key has that name; it is one of ssh-ca, tls-ca and oidc.")
	}
	return n, ok
}

func (a *api) rotate(w http.ResponseWriter, r *http.Request) {
	n, ok := name(w, r)
	if !ok {
		return
	}
	var body gen.PKIKeyRotate
	// The body is optional: an empty one only publishes a next key.
	if r.ContentLength != 0 && !server.DecodeJSON(w, r, MaxBody, &body) {
		return
	}
	immediate := body.Immediate != nil && *body.Immediate
	k, err := a.pki.Rotate(r.Context(), n, immediate)
	switch {
	case errors.Is(err, pki.ErrRotationInProgress):
		server.WriteError(w, http.StatusConflict, "rotation_in_progress",
			"The key is being rotated; a new rotation can start once its old key is retired, or after cancelling its next key.")
	case errors.Is(err, pki.ErrNoImmediate):
		server.WriteError(w, http.StatusBadRequest, "immediate_not_allowed",
			"The TLS CA can't be rotated immediately: every agent holding a certificate of the old CA would be cut off.")
	case err != nil:
		a.internal(w, err)
	case immediate:
		server.WriteJSON(w, http.StatusCreated, signing(k))
	default:
		server.WriteJSON(w, http.StatusCreated, KeyJSON(k))
	}
}

// step serves activate and retire, answering with answer.
func (a *api) step(do func(Keys, context.Context, string) (pki.Key, error), answer func(pki.Key) gen.PKIKey) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		n, ok := name(w, r)
		if !ok {
			return
		}
		k, err := do(a.pki, r.Context(), n)
		if te, ok := errors.AsType[*pki.TooEarlyError](err); ok {
			at := te.At.UTC().Format(time.RFC3339)
			server.WriteJSON(w, http.StatusConflict, gen.Error{Error: gen.ErrorBody{Code: "too_early",
				Message: "The key can't " + te.Step + " until " + at + ".", Details: &map[string]any{"allowed_at": at}}})
			return
		}
		switch {
		case errors.Is(err, pki.ErrNoNextKey):
			server.WriteError(w, http.StatusConflict, "no_next_key", "The key has no next key to activate; rotate it first.")
		case errors.Is(err, pki.ErrNoRetiringKey):
			server.WriteError(w, http.StatusConflict, "no_retiring_key", "The key has no retiring key; activate its next key first.")
		case err != nil:
			a.internal(w, err)
		default:
			server.WriteJSON(w, http.StatusOK, answer(k))
		}
	}
}

func (a *api) cancel(w http.ResponseWriter, r *http.Request) {
	n, ok := name(w, r)
	if !ok {
		return
	}
	k, err := a.pki.Cancel(r.Context(), n)
	switch {
	case errors.Is(err, pki.ErrNoNextKey):
		server.WriteError(w, http.StatusNotFound, "no_next_key", "The key has no next key to cancel.")
	case err != nil:
		a.internal(w, err)
	default:
		server.WriteJSON(w, http.StatusOK, KeyJSON(k))
	}
}

// internal answers a failure the request can't fix, and logs it.
func (a *api) internal(w http.ResponseWriter, err error) {
	a.log.Error("pki: a key request failed", slog.String("error", err.Error()))
	server.WriteError(w, http.StatusInternalServerError, "internal_error", "The server failed; the request ID names it in the server log.")
}
