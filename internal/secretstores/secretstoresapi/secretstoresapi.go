// Package secretstoresapi serves secret stores and secret refs (PRD
// §7.19.2, §13.8): the stores to admins under /api/admin/secret-stores,
// the stores users may use at /api/secret-stores, and a user's own refs
// under /api/me/secret-refs, whose writes take a browser session. No
// route shows or takes a secret's value: Tidepool has none. Request
// bodies are JSON (415 otherwise) and capped in size; every write is
// recorded in the audit log by the service.
package secretstoresapi

import (
	"errors"
	"log/slog"
	"net/http"
	"strconv"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/secrets"
	"github.com/josegonzalez/tidepool/internal/secretstores"
	"github.com/josegonzalez/tidepool/internal/server"
)

// MaxBody caps the request bodies.
const MaxBody = 16 << 10

// MaxStoreBody caps a store's create and change, whose credential can
// hold a 16 KiB GCP key that JSON escaping can make several times
// larger.
const MaxStoreBody = 128 << 10

// Options configures the routes.
type Options struct {
	// Service keeps the stores and refs. Required.
	Service *secretstores.Service
	Logger  *slog.Logger
}

type api struct {
	svc *secretstores.Service
	log *slog.Logger
}

// Mount returns the function that adds the routes to a router, for
// server.Options.Mount. The routes rely on auth.Service.Middleware for
// sign-in.
func Mount(o Options) func(chi.Router) {
	a := &api{svc: o.Service, log: o.Logger}
	if a.log == nil {
		a.log = slog.Default()
	}
	return func(r chi.Router) {
		r.Group(func(r chi.Router) {
			r.Use(auth.RequireAdmin)
			r.Get("/api/admin/secret-stores", a.list)
			r.Post("/api/admin/secret-stores", a.create)
			r.Get("/api/admin/secret-stores/{id}", a.get)
			r.Patch("/api/admin/secret-stores/{id}", a.update)
			r.Delete("/api/admin/secret-stores/{id}", a.delete)
		})
		r.Get("/api/secret-stores", a.userStores)
		r.Get("/api/me/secret-refs", a.listRefs)
		r.Group(func(r chi.Router) {
			r.Use(auth.RequireSession)
			r.Post("/api/me/secret-refs", a.createRef)
			r.Put("/api/me/secret-refs/{id}", a.replaceRef)
			r.Delete("/api/me/secret-refs/{id}", a.deleteRef)
		})
	}
}

func userID(r *http.Request) string { return auth.FromContext(r.Context()).User.ID }

// writeErr answers err with its status and code.
func (a *api) writeErr(w http.ResponseWriter, r *http.Request, err error) {
	if ie, ok := errors.AsType[*secretstores.InputError](err); ok {
		server.WriteJSON(w, http.StatusBadRequest, gen.Error{Error: gen.ErrorBody{Code: "bad_request",
			Message: "The " + ie.Field + " " + ie.Msg + ".", Details: &map[string]any{"field": ie.Field}}})
		return
	}
	if ue, ok := errors.AsType[*secretstores.InUseError](err); ok {
		if len(ue.Files) > 0 {
			server.WriteJSON(w, http.StatusConflict, gen.Error{Error: gen.ErrorBody{Code: "ref_in_use",
				Message: "Home files of yours hold this secret; change or remove them first.",
				Details: &map[string]any{"files": ue.Files}}})
			return
		}
		server.WriteJSON(w, http.StatusConflict, gen.Error{Error: gen.ErrorBody{Code: "store_in_use",
			Message: "Secret refs name this store; change them to use another first.",
			Details: &map[string]any{"templates": append([]string{}, ue.Templates...), "users": ue.Users}}})
		return
	}
	switch {
	case errors.Is(err, secretstores.ErrNotFound):
		server.WriteError(w, http.StatusNotFound, "not_found", "No such object.")
	case errors.Is(err, secretstores.ErrNameTaken):
		server.WriteError(w, http.StatusConflict, "name_taken", "That name is taken.")
	case errors.Is(err, secretstores.ErrConfigManaged):
		server.WriteError(w, http.StatusConflict, "config_managed", "This secret store is managed in the configuration file; change it there.")
	case errors.Is(err, secretstores.ErrAudienceRequired):
		server.WriteError(w, http.StatusConflict, "audience_required",
			"This store has no audience, so it couldn't log in without its stored credential; set an audience first, or replace the credential instead.")
	case errors.Is(err, secretstores.ErrCredentialRequired):
		server.WriteError(w, http.StatusConflict, "credential_required",
			"This store has a stored credential, which goes to its address, namespace and mount; set a new credential in the same change to change them.")
	case errors.Is(err, secretstores.ErrTooMany):
		server.WriteError(w, http.StatusConflict, "too_many_refs",
			"You may have at most "+strconv.Itoa(secrets.MaxRefs)+" secret refs.")
	default:
		a.log.Error("secretstores: a request failed", slog.String("path", r.URL.Path), slog.String("error", err.Error()))
		server.WriteError(w, http.StatusInternalServerError, "internal_error", "The server failed; the request ID names it in the server log.")
	}
}

func optionalTime(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	return &t
}

func optionalString(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// credentialInput is a request's stored credential, nil when it has
// none.
func credentialInput(c *gen.SecretStoreCredential) *secrets.Credential {
	if c == nil {
		return nil
	}
	return &secrets.Credential{RoleID: deref(c.RoleId), SecretID: deref(c.SecretId), AccessKeyID: deref(c.AccessKeyId),
		SecretAccessKey: deref(c.SecretAccessKey), Key: deref(c.Key), ClientSecret: deref(c.ClientSecret)}
}

func deref[T any](v *T) T {
	var zero T
	if v == nil {
		return zero
	}
	return *v
}

// StoreJSON is a secret store as the API shows it.
func StoreJSON(in secretstores.Info) gen.SecretStore {
	return gen.SecretStore{Id: in.ID, Name: in.Name, Type: gen.SecretStoreType(in.Type), Source: gen.SecretStoreSource(in.Source),
		HiddenByConfig: in.HiddenByConfig, Audience: in.Audience, Address: in.Address, Role: in.Role, Region: in.Region,
		Mount: in.Mount, Namespace: in.Namespace, Tenant: in.Tenant, UserRefs: in.UserRefs,
		CredentialSet: in.StoredCredential, CredentialSetAt: optionalTime(in.CredentialSetAt), CredentialSetBy: optionalString(in.CredentialSetBy),
		CreatedAt: optionalTime(in.CreatedAt), UpdatedAt: optionalTime(in.UpdatedAt)}
}

func (a *api) list(w http.ResponseWriter, r *http.Request) {
	list, err := a.svc.List(r.Context())
	if err != nil {
		a.writeErr(w, r, err)
		return
	}
	out := gen.SecretStoreList{Items: make([]gen.SecretStore, len(list))}
	for i, in := range list {
		out.Items[i] = StoreJSON(in)
	}
	server.WriteJSON(w, http.StatusOK, out)
}

func (a *api) get(w http.ResponseWriter, r *http.Request) {
	in, err := a.svc.Get(r.Context(), chi.URLParam(r, "id"))
	if err != nil {
		a.writeErr(w, r, err)
		return
	}
	server.WriteJSON(w, http.StatusOK, StoreJSON(in))
}

func (a *api) create(w http.ResponseWriter, r *http.Request) {
	var b gen.SecretStoreCreate
	if !server.DecodeJSON(w, r, MaxStoreBody, &b) {
		return
	}
	in, err := a.svc.CreateStore(r.Context(), secrets.Store{Name: b.Name, Type: string(b.Type), Audience: deref(b.Audience),
		Address: deref(b.Address), Role: deref(b.Role), Region: deref(b.Region), Mount: deref(b.Mount),
		Namespace: deref(b.Namespace), Tenant: deref(b.Tenant), UserRefs: deref(b.UserRefs)}, credentialInput(b.Credential))
	if err != nil {
		a.writeErr(w, r, err)
		return
	}
	server.WriteJSON(w, http.StatusCreated, StoreJSON(in))
}

func (a *api) update(w http.ResponseWriter, r *http.Request) {
	var b gen.SecretStoreUpdate
	if !server.DecodeJSON(w, r, MaxStoreBody, &b) {
		return
	}
	in, err := a.svc.UpdateStore(r.Context(), chi.URLParam(r, "id"), secretstores.Change{Audience: b.Audience, Address: b.Address,
		Role: b.Role, Region: b.Region, Mount: b.Mount, Namespace: b.Namespace, Tenant: b.Tenant, UserRefs: b.UserRefs,
		Credential: credentialInput(b.Credential), RemoveCredential: deref(b.RemoveCredential)})
	if err != nil {
		a.writeErr(w, r, err)
		return
	}
	server.WriteJSON(w, http.StatusOK, StoreJSON(in))
}

func (a *api) delete(w http.ResponseWriter, r *http.Request) {
	if err := a.svc.DeleteStore(r.Context(), chi.URLParam(r, "id")); err != nil {
		a.writeErr(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *api) userStores(w http.ResponseWriter, r *http.Request) {
	list, err := a.svc.UserStores(r.Context())
	if err != nil {
		a.writeErr(w, r, err)
		return
	}
	out := gen.UserSecretStoreList{}
	out.Items = make([]struct {
		Name string              `json:"name"`
		Type gen.SecretStoreType `json:"type"`
	}, len(list))
	for i, st := range list {
		out.Items[i].Name, out.Items[i].Type = st.Name, gen.SecretStoreType(st.Type)
	}
	server.WriteJSON(w, http.StatusOK, out)
}

// RefJSON is one of a user's secret refs as the API shows it.
func RefJSON(r secretstores.Ref) gen.SecretRef {
	return gen.SecretRef{Id: r.ID, Name: r.Name, Store: r.Store, Path: r.Path, Key: r.Key, Env: r.Env, File: r.File, Mode: r.Mode,
		CreatedAt: r.CreatedAt, UpdatedAt: r.UpdatedAt}
}

func (a *api) listRefs(w http.ResponseWriter, r *http.Request) {
	refs, err := a.svc.Refs(r.Context(), userID(r))
	if err != nil {
		a.writeErr(w, r, err)
		return
	}
	out := gen.SecretRefList{Items: make([]gen.SecretRef, len(refs))}
	for i, ref := range refs {
		out.Items[i] = RefJSON(ref)
	}
	server.WriteJSON(w, http.StatusOK, out)
}

func refInput(b gen.SecretRefInput) secrets.Ref {
	return secrets.Ref{Name: deref(b.Name), Store: b.Store, Path: b.Path, Key: deref(b.Key), Env: deref(b.Env),
		File: deref(b.File), Mode: deref(b.Mode)}
}

func (a *api) createRef(w http.ResponseWriter, r *http.Request) {
	var b gen.SecretRefInput
	if !server.DecodeJSON(w, r, MaxBody, &b) {
		return
	}
	ref, err := a.svc.CreateRef(r.Context(), userID(r), refInput(b))
	if err != nil {
		a.writeErr(w, r, err)
		return
	}
	server.WriteJSON(w, http.StatusCreated, RefJSON(ref))
}

func (a *api) replaceRef(w http.ResponseWriter, r *http.Request) {
	var b gen.SecretRefInput
	if !server.DecodeJSON(w, r, MaxBody, &b) {
		return
	}
	ref, err := a.svc.UpdateRef(r.Context(), userID(r), chi.URLParam(r, "id"), refInput(b))
	if err != nil {
		a.writeErr(w, r, err)
		return
	}
	server.WriteJSON(w, http.StatusOK, RefJSON(ref))
}

func (a *api) deleteRef(w http.ResponseWriter, r *http.Request) {
	if err := a.svc.DeleteRef(r.Context(), userID(r), chi.URLParam(r, "id")); err != nil {
		a.writeErr(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
