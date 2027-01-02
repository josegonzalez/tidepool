// Package providersapi serves providers to admins (PRD §7.3, §13.8)
// under /api/admin/providers: every provider with its health (§7.3.4),
// the scripts and OpenTofu modules a database provider can use, and
// creating, changing and
// deleting database providers. A provider's environment values, where
// its credentials are, are never shown. Request bodies are JSON (415
// otherwise) and capped in size; every write is recorded in the audit
// log by the service.
package providersapi

import (
	"errors"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/providers"
	"github.com/josegonzalez/tidepool/internal/server"
)

// MaxBody caps the request bodies.
const MaxBody = 64 << 10

// Options configures the routes.
type Options struct {
	// Service is providers. Required.
	Service *providers.Service
}

type api struct{ svc *providers.Service }

// Mount returns the function that adds the routes to a router, for
// server.Options.Mount. The routes rely on auth.Service.Middleware for
// sign-in.
func Mount(o Options) func(chi.Router) {
	a := &api{svc: o.Service}
	return func(r chi.Router) {
		r.Group(func(r chi.Router) {
			r.Use(auth.RequireAdmin)
			r.Get("/api/admin/providers", a.list)
			r.Post("/api/admin/providers", a.create)
			r.Get("/api/admin/providers/scripts", a.scripts)
			r.Get("/api/admin/providers/modules", a.modules)
			r.Get("/api/admin/providers/{id}", a.get)
			r.Patch("/api/admin/providers/{id}", a.update)
			r.Delete("/api/admin/providers/{id}", a.delete)
		})
	}
}

// writeErr answers err with its status and code.
func writeErr(w http.ResponseWriter, err error) {
	if ie, ok := errors.AsType[*providers.InputError](err); ok {
		server.WriteJSON(w, http.StatusBadRequest, gen.Error{Error: gen.ErrorBody{Code: "bad_request",
			Message: "The " + ie.Field + " " + ie.Msg + ".", Details: &map[string]any{"field": ie.Field}}})
		return
	}
	if he, ok := errors.AsType[*providers.HiddenError](err); ok {
		server.WriteError(w, http.StatusConflict, "config_managed",
			"The configuration file declares a provider named "+he.Name+", which is used instead of this one; this one can only be deleted.")
		return
	}
	if ue, ok := errors.AsType[*providers.InUseError](err); ok {
		server.WriteJSON(w, http.StatusConflict, gen.Error{Error: gen.ErrorBody{Code: "provider_in_use",
			Message: ue.Message(), Details: &map[string]any{"templates": append([]string{}, ue.Templates...),
				"servers": append([]string{}, ue.Servers...), "volumes": append([]string{}, ue.Volumes...),
				"snapshots": append([]string{}, ue.Snapshots...), "instances": append([]string{}, ue.Instances...),
				"left": append([]string{}, ue.Left...)}}})
		return
	}
	for _, e := range []struct {
		err     error
		status  int
		code    string
		message string
	}{
		{providers.ErrNotFound, http.StatusNotFound, "not_found", "No such object."},
		{providers.ErrNameTaken, http.StatusConflict, "name_taken", "Another provider has that name."},
		{providers.ErrConfigManaged, http.StatusConflict, "config_managed", "This provider is managed in the configuration file; change it there."},
	} {
		if errors.Is(err, e.err) {
			server.WriteError(w, e.status, e.code, e.message)
			return
		}
	}
	server.WriteError(w, http.StatusInternalServerError, "internal_error", "The server failed; the request ID names it in the server log.")
}

func (a *api) list(w http.ResponseWriter, r *http.Request) {
	list, err := a.svc.List(r.Context())
	if err != nil {
		writeErr(w, err)
		return
	}
	out := gen.ProviderList{Items: make([]gen.Provider, len(list))}
	for i, in := range list {
		out.Items[i] = ToAPI(in)
	}
	server.WriteJSON(w, http.StatusOK, out)
}

func (a *api) get(w http.ResponseWriter, r *http.Request) {
	in, err := a.svc.Get(r.Context(), chi.URLParam(r, "id"))
	if err != nil {
		writeErr(w, err)
		return
	}
	server.WriteJSON(w, http.StatusOK, ToAPI(in))
}

func (a *api) scripts(w http.ResponseWriter, _ *http.Request) {
	names, err := a.svc.Scripts()
	if err != nil {
		writeErr(w, err)
		return
	}
	server.WriteJSON(w, http.StatusOK, gen.ProviderScriptList{Folder: a.svc.ScriptDir(), Items: names, AllowedEnv: a.svc.AllowedEnv()})
}

func (a *api) modules(w http.ResponseWriter, _ *http.Request) {
	names, err := a.svc.Modules()
	if err != nil {
		writeErr(w, err)
		return
	}
	server.WriteJSON(w, http.StatusOK, gen.ProviderModuleList{Folder: a.svc.ScriptDir(), Items: names, AllowedEnv: a.svc.AllowedEnv()})
}

// timeout reads a timeout input of the field into in.
func timeout(field string, s *string, in *providers.Input) error {
	if s == nil {
		return nil
	}
	d, err := config.ParseDuration(*s)
	if err != nil {
		return &providers.InputError{Field: field, Msg: "must be a duration such as 10m, or off: " + err.Error()}
	}
	in.Timeout = &d
	return nil
}

// paths reads the script and module inputs into in.
func paths(s *gen.ProviderScriptInput, m *gen.ProviderModuleInput, in *providers.Input) error {
	if s != nil {
		in.Script = s.Path
		if err := timeout("script.timeout", s.Timeout, in); err != nil {
			return err
		}
	}
	if m != nil {
		in.Module = m.Path
		return timeout("module.timeout", m.Timeout, in)
	}
	return nil
}

func (a *api) create(w http.ResponseWriter, r *http.Request) {
	var body gen.ProviderCreate
	if !server.DecodeJSON(w, r, MaxBody, &body) {
		return
	}
	in := providers.Input{Name: &body.Name}
	if body.Type != nil {
		t := string(*body.Type)
		in.Type = &t
	}
	if err := paths(body.Script, body.Module, &in); err != nil {
		writeErr(w, err)
		return
	}
	if body.Env != nil {
		in.Env = map[string]*string{}
		for k, v := range *body.Env {
			in.Env[k] = &v
		}
	}
	out, err := a.svc.Create(r.Context(), in)
	if err != nil {
		writeErr(w, err)
		return
	}
	server.WriteJSON(w, http.StatusCreated, ToAPI(out))
}

func (a *api) update(w http.ResponseWriter, r *http.Request) {
	var body gen.ProviderUpdate
	if !server.DecodeJSON(w, r, MaxBody, &body) {
		return
	}
	var in providers.Input
	if err := paths(body.Script, body.Module, &in); err != nil {
		writeErr(w, err)
		return
	}
	if body.Env != nil {
		in.Env = *body.Env
	}
	out, err := a.svc.Update(r.Context(), chi.URLParam(r, "id"), in)
	if err != nil {
		writeErr(w, err)
		return
	}
	server.WriteJSON(w, http.StatusOK, ToAPI(out))
}

func (a *api) delete(w http.ResponseWriter, r *http.Request) {
	if err := a.svc.Delete(r.Context(), chi.URLParam(r, "id")); err != nil {
		writeErr(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func optionalTime(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	return &t
}

// ToAPI is a provider as the API shows it.
func ToAPI(in providers.Info) gen.Provider {
	out := gen.Provider{
		Id:               in.ID,
		Name:             in.Name,
		Type:             gen.ProviderType(in.Type),
		Source:           gen.ProviderSource(in.Source),
		HiddenByConfig:   in.HiddenByConfig,
		Health:           gen.ProviderHealth(in.Health),
		Env:              make([]gen.ProviderEnvVar, len(in.Env)),
		PassEnv:          append([]string{}, in.PassEnv...),
		UnsupportedModes: make([]string, len(in.Unsupported)),
		HealthSince:      optionalTime(in.HealthSince),
		CreatedAt:        optionalTime(in.CreatedAt),
		UpdatedAt:        optionalTime(in.UpdatedAt),
	}
	if in.Type == config.ProviderTypeOpenTofu {
		out.Module = &gen.ProviderModule{Path: in.Module.Path, Source: in.Module.ShownSource(),
			Timeout: config.FormatDuration(in.Module.Timeout.Std())}
	} else {
		out.Script = &gen.ProviderScript{Path: in.Script.Path, Timeout: config.FormatDuration(in.Script.Timeout.Std())}
	}
	for i, e := range in.Env {
		out.Env[i] = gen.ProviderEnvVar{Name: e.Name, Set: e.Set}
	}
	if in.LastError != "" {
		msg := in.LastError
		out.LastError = &msg
	}
	for i, m := range in.Unsupported {
		out.UnsupportedModes[i] = string(m)
	}
	return out
}
