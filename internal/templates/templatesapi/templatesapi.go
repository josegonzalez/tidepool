// Package templatesapi serves templates (PRD §7.2, §7.28, §13.8): the
// admins' endpoints under /api/admin/templates, which manage templates
// and publish versions, and /api/templates, which shows a summary of the
// templates the caller's permission sets allow (§7.26.4), without their
// setup scripts, publishers or problems. Request bodies are JSON (415
// otherwise) and capped in size; every write is recorded in the audit log
// by the service.
package templatesapi

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strconv"

	"github.com/go-chi/chi/v5"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/permissions"
	"github.com/josegonzalez/tidepool/internal/server"
	"github.com/josegonzalez/tidepool/internal/templates"
)

// MaxBody caps the request bodies; a spec holds a setup script of up to
// 64 KiB and home files of up to 256 KiB, which JSON escaping can grow.
const MaxBody = 1 << 20

// Options configures the routes.
type Options struct {
	// Service is templates. Required.
	Service *templates.Service
	// Permissions returns a user's effective permissions, for the
	// templates a developer may use. Required.
	Permissions func(ctx context.Context, userID string) (permissions.Permissions, error)
	// Logger gets the errors behind 500 answers; slog.Default() when nil.
	Logger *slog.Logger
}

type api struct {
	svc   *templates.Service
	perms func(ctx context.Context, userID string) (permissions.Permissions, error)
	log   *slog.Logger
}

// Mount returns the function that adds the routes to a router, for
// server.Options.Mount. The routes rely on auth.Service.Middleware for
// sign-in.
func Mount(o Options) func(chi.Router) {
	a := &api{svc: o.Service, perms: o.Permissions, log: cmp.Or(o.Logger, slog.Default())}
	return func(r chi.Router) {
		r.Get("/api/templates", a.listUsable)
		r.Get("/api/templates/{id}", a.getUsable)
		r.Group(func(r chi.Router) {
			r.Use(auth.RequireAdmin)
			r.Get("/api/admin/templates", a.list)
			r.Post("/api/admin/templates", a.create)
			r.Get("/api/admin/templates/{id}", a.get)
			r.Patch("/api/admin/templates/{id}", a.rename)
			r.Delete("/api/admin/templates/{id}", a.delete)
			r.Get("/api/admin/templates/{id}/versions", a.versions)
			r.Post("/api/admin/templates/{id}/versions", a.publish)
			r.Get("/api/admin/templates/{id}/versions/{version}", a.version)
			r.Get("/api/admin/templates/{id}/home-files", a.homeFiles)
			r.Put("/api/admin/templates/{id}/home-files", a.putHomeFiles)
		})
	}
}

// specError is a spec that isn't a JSON object.
type specError struct{ err error }

func (e *specError) Error() string { return e.err.Error() }

// writeErr answers err with its status and code, logging one that isn't
// the caller's.
func (a *api) writeErr(w http.ResponseWriter, r *http.Request, err error) {
	if ie, ok := errors.AsType[*templates.InvalidError](err); ok {
		msg := "The template is not valid."
		if len(ie.Problems) > 0 {
			msg = "The template is not valid: " + ie.Problems[0] + "."
		}
		server.WriteJSON(w, http.StatusBadRequest, gen.Error{Error: gen.ErrorBody{Code: "bad_request",
			Message: msg, Details: &map[string]any{"field": ie.Field(), "problems": list(ie.Problems)}}})
		return
	}
	if se, ok := errors.AsType[*specError](err); ok {
		server.WriteJSON(w, http.StatusBadRequest, gen.Error{Error: gen.ErrorBody{Code: "bad_request",
			Message: "The spec " + se.Error() + ".", Details: &map[string]any{"field": "spec"}}})
		return
	}
	for _, e := range []struct {
		err     error
		status  int
		code    string
		message string
	}{
		{templates.ErrNotFound, http.StatusNotFound, "not_found", "No such object."},
		{templates.ErrNameTaken, http.StatusConflict, "name_taken", "Another template has that name."},
		{templates.ErrConfigManaged, http.StatusConflict, "config_managed", "This template is managed in the configuration file; change it there."},
		{templates.ErrInUse, http.StatusConflict, "template_in_use", "A server uses this template; terminate its servers first."},
		{templates.ErrVersionConflict, http.StatusConflict, "version_conflict", "Someone published a new version since this one was read; reload it and apply the changes again."},
	} {
		if errors.Is(err, e.err) {
			server.WriteError(w, e.status, e.code, e.message)
			return
		}
	}
	a.log.Error("templates: a request failed", slog.String("path", r.URL.Path), slog.String("error", err.Error()),
		slog.String("request_id", server.RequestID(r.Context())))
	server.WriteError(w, http.StatusInternalServerError, "internal_error", "The server failed; the request ID names it in the server log.")
}

func optional(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

func list(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// convert copies src into the generated model dst through JSON. Both
// come from validated settings, which always encode.
func convert(src, dst any) {
	b, _ := json.Marshal(src)
	_ = json.Unmarshal(b, dst)
}

func specJSON(s config.TemplateSpec) gen.TemplateSpec {
	var out gen.TemplateSpec
	convert(s.Map(), &out)
	return out
}

func settingsJSON(s config.TemplateSettings) gen.TemplateSettings {
	var out gen.TemplateSettings
	convert(s.Values(), &out)
	return out
}

// TemplateJSON is a template as the API shows it.
func TemplateJSON(t templates.Template) gen.Template {
	out := gen.Template{Id: t.ID, Name: t.Name, Source: gen.TemplateSource(t.Source), ReadOnly: t.ReadOnly(), Usable: t.Usable(),
		Version: t.Version, Spec: specJSON(t.Spec), Settings: settingsJSON(t.Settings), Overridden: list(t.Spec.Keys()),
		Problems: list(t.Problems), PublishedBy: t.PublishedBy, PublishedByName: optional(t.PublishedByName),
		PublishedAt: t.PublishedAt, CreatedAt: t.CreatedAt, UpdatedAt: t.UpdatedAt}
	if t.HiddenByConfig {
		out.HiddenByConfig = &t.HiddenByConfig
	}
	return out
}

// SummaryJSON is what a developer sees of a template: no setup script,
// publisher or problems.
func SummaryJSON(t templates.Template) gen.TemplateSummary {
	m := t.Settings.Values()
	m["id"], m["name"], m["version"] = t.ID, t.Name, t.Version
	var out gen.TemplateSummary
	// The model has only the summary's fields; the rest are dropped.
	convert(m, &out)
	return out
}

func versionJSON(v templates.Version) gen.TemplateVersion {
	return gen.TemplateVersion{TemplateId: v.TemplateID, Version: v.Version, Spec: specJSON(v.Spec), Settings: settingsJSON(v.Settings),
		Problems: list(v.Problems), PublishedBy: v.PublishedBy, PublishedByName: optional(v.PublishedByName),
		PublishedAt: v.PublishedAt, ApplyPolicyToRunning: v.ApplyPolicy}
}

func listJSON(ts []templates.Template) gen.TemplateList {
	out := gen.TemplateList{Items: make([]gen.Template, len(ts))}
	for i, t := range ts {
		out.Items[i] = TemplateJSON(t)
	}
	return out
}

// callerPerms is what the caller may use: everything for an admin.
func (a *api) callerPerms(r *http.Request) (permissions.Permissions, error) {
	p := auth.FromContext(r.Context())
	if p.IsAdmin() {
		return permissions.Permissions{Templates: []string{permissions.Any}}, nil
	}
	return a.perms(r.Context(), p.User.ID)
}

func (a *api) listUsable(w http.ResponseWriter, r *http.Request) {
	perms, err := a.callerPerms(r)
	if err != nil {
		a.writeErr(w, r, err)
		return
	}
	ts, err := a.svc.Usable(r.Context(), perms)
	if err != nil {
		a.writeErr(w, r, err)
		return
	}
	out := gen.TemplateSummaryList{Items: make([]gen.TemplateSummary, len(ts))}
	for i, t := range ts {
		out.Items[i] = SummaryJSON(t)
	}
	server.WriteJSON(w, http.StatusOK, out)
}

func (a *api) getUsable(w http.ResponseWriter, r *http.Request) {
	perms, err := a.callerPerms(r)
	if err != nil {
		a.writeErr(w, r, err)
		return
	}
	id := chi.URLParam(r, "id")
	t, err := a.svc.CheckUsable(r.Context(), perms, id)
	if _, invalid := errors.AsType[*templates.InvalidError](err); invalid || (err == nil && t.ID != id) {
		// Only by id; a template the caller can't use isn't told apart
		// from one that doesn't exist.
		err = templates.ErrNotFound
	}
	if err != nil {
		a.writeErr(w, r, err)
		return
	}
	server.WriteJSON(w, http.StatusOK, SummaryJSON(t))
}

func (a *api) list(w http.ResponseWriter, r *http.Request) {
	ts, err := a.svc.List(r.Context())
	if err != nil {
		a.writeErr(w, r, err)
		return
	}
	server.WriteJSON(w, http.StatusOK, listJSON(ts))
}

func (a *api) get(w http.ResponseWriter, r *http.Request) {
	t, err := a.svc.Get(r.Context(), chi.URLParam(r, "id"))
	if err != nil {
		a.writeErr(w, r, err)
		return
	}
	server.WriteJSON(w, http.StatusOK, TemplateJSON(t))
}

func parseSpec(raw json.RawMessage) (config.TemplateSpec, error) {
	spec, err := config.ParseTemplateSpec(raw)
	if err != nil {
		return "", &specError{err}
	}
	return spec, nil
}

func (a *api) create(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name string          `json:"name"`
		Spec json.RawMessage `json:"spec"`
	}
	if !server.DecodeJSON(w, r, MaxBody, &body) {
		return
	}
	spec, err := parseSpec(body.Spec)
	if err != nil {
		a.writeErr(w, r, err)
		return
	}
	t, err := a.svc.Create(r.Context(), auth.FromContext(r.Context()).User.ID, body.Name, spec)
	if err != nil {
		a.writeErr(w, r, err)
		return
	}
	server.WriteJSON(w, http.StatusCreated, TemplateJSON(t))
}

func (a *api) rename(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name string `json:"name"`
	}
	if !server.DecodeJSON(w, r, MaxBody, &body) {
		return
	}
	out, err := a.svc.Update(r.Context(), auth.FromContext(r.Context()).User.ID, chi.URLParam(r, "id"), templates.Change{Name: &body.Name})
	if err != nil {
		a.writeErr(w, r, err)
		return
	}
	server.WriteJSON(w, http.StatusOK, TemplateJSON(out.Template))
}

func (a *api) delete(w http.ResponseWriter, r *http.Request) {
	if err := a.svc.Delete(r.Context(), chi.URLParam(r, "id")); err != nil {
		a.writeErr(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *api) versions(w http.ResponseWriter, r *http.Request) {
	vs, err := a.svc.Versions(r.Context(), chi.URLParam(r, "id"))
	if err != nil {
		a.writeErr(w, r, err)
		return
	}
	out := gen.TemplateVersionList{Items: make([]gen.TemplateVersion, len(vs))}
	for i, v := range vs {
		out.Items[i] = versionJSON(v)
	}
	server.WriteJSON(w, http.StatusOK, out)
}

func (a *api) publish(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Spec        json.RawMessage `json:"spec"`
		ApplyPolicy bool            `json:"apply_policy_to_running"`
		BaseVersion *int            `json:"base_version"`
	}
	if !server.DecodeJSON(w, r, MaxBody, &body) {
		return
	}
	spec, err := parseSpec(body.Spec)
	if err != nil {
		a.writeErr(w, r, err)
		return
	}
	out, err := a.svc.Update(r.Context(), auth.FromContext(r.Context()).User.ID, chi.URLParam(r, "id"),
		templates.Change{Spec: &spec, ApplyPolicy: body.ApplyPolicy, BaseVersion: body.BaseVersion})
	if err != nil {
		a.writeErr(w, r, err)
		return
	}
	status := http.StatusOK
	if out.NewVersion {
		status = http.StatusCreated
	}
	server.WriteJSON(w, status, gen.TemplatePublished{Template: TemplateJSON(out.Template),
		Changed: list(out.Changed), PolicyChanged: list(out.PolicyChanged)})
}

func (a *api) version(w http.ResponseWriter, r *http.Request) {
	n, err := strconv.Atoi(chi.URLParam(r, "version"))
	if err != nil || n < 1 {
		a.writeErr(w, r, templates.ErrNotFound)
		return
	}
	v, err := a.svc.Version(r.Context(), chi.URLParam(r, "id"), n)
	if err != nil {
		a.writeErr(w, r, err)
		return
	}
	server.WriteJSON(w, http.StatusOK, versionJSON(v))
}
