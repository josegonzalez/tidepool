// Package hostsapi serves registered hosts (PRD §7.35, §13.13): the
// admins' host profile endpoints under /api/admin/host-profiles, and
// the hosts, their labels and host join tokens.
// Request bodies are JSON (415 otherwise) and capped in size; every
// write is recorded in the audit log by the service.
package hostsapi

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net/http"
	"strconv"
	"strings"

	"github.com/go-chi/chi/v5"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/hostkeys"
	"github.com/josegonzalez/tidepool/internal/hosts"
	"github.com/josegonzalez/tidepool/internal/permissions"
	"github.com/josegonzalez/tidepool/internal/server"
)

// MaxBody caps the request bodies.
const MaxBody = 64 << 10

// Options configures the routes.
type Options struct {
	// Service is hosts. Required.
	Service *hosts.Service
	// Keys is the hosts' SSH host keys. Required.
	Keys *hostkeys.Service
	// Logger gets the errors behind 500 answers; slog.Default() when nil.
	Logger *slog.Logger
	// Permissions returns a user's effective permissions, with host
	// profile ids, for what a non-admin sees and may do. Without it
	// non-admins have none.
	Permissions func(ctx context.Context, userID string) (permissions.Permissions, error)
	// AgentURL is the URL hosts' agents enroll at, and CAPEM the TLS
	// CA's certificates they trust, which a new join token comes with.
	// Required.
	AgentURL func() string
	CAPEM    func() []byte
}

type api struct {
	svc      *hosts.Service
	keys     *hostkeys.Service
	log      *slog.Logger
	perms    func(ctx context.Context, userID string) (permissions.Permissions, error)
	agentURL func() string
	caPEM    func() []byte
}

// Mount returns the function that adds the routes to a router, for
// server.Options.Mount. The routes rely on auth.Service.Middleware for
// sign-in.
func Mount(o Options) func(chi.Router) {
	a := &api{svc: o.Service, keys: o.Keys, log: cmp.Or(o.Logger, slog.Default()), perms: o.Permissions, agentURL: o.AgentURL, caPEM: o.CAPEM}
	if a.perms == nil {
		a.perms = noPerms
	}
	return func(r chi.Router) {
		a.mountHosts(r)
		r.Group(func(r chi.Router) {
			r.Use(auth.RequireAdmin)
			r.Get("/api/admin/host-profiles", a.listProfiles)
			r.Post("/api/admin/host-profiles", a.createProfile)
			r.Get("/api/admin/host-profiles/{id}", a.getProfile)
			r.Patch("/api/admin/host-profiles/{id}", a.renameProfile)
			r.Delete("/api/admin/host-profiles/{id}", a.deleteProfile)
			r.Get("/api/admin/host-profiles/{id}/versions", a.versions)
			r.Post("/api/admin/host-profiles/{id}/versions", a.publish)
			r.Get("/api/admin/host-profiles/{id}/versions/{version}", a.version)
		})
	}
}

// specError is a spec that isn't a JSON object.
type specError struct{ err error }

func (e *specError) Error() string { return e.err.Error() }

// writeErr answers err with its status and code, logging one that isn't
// the caller's.
func (a *api) writeErr(w http.ResponseWriter, r *http.Request, err error) {
	if ie, ok := errors.AsType[*hosts.InvalidError](err); ok {
		server.WriteJSON(w, http.StatusBadRequest, gen.Error{Error: gen.ErrorBody{Code: "bad_request",
			Message: "The request is not valid: " + ie.Problems[0] + ".",
			Details: &map[string]any{"field": ie.Field(), "problems": ie.Problems}}})
		return
	}
	if errors.Is(err, hosts.ErrRequestLapsed) {
		_, why, _ := strings.Cut(err.Error(), "any more: ")
		server.WriteError(w, http.StatusConflict, "request_lapsed", "The login can't be had on any of the request's hosts any more: "+why+".")
		return
	}
	if often, ok := errors.AsType[*hosts.TooOftenError](err); ok {
		w.Header().Set("Retry-After", strconv.Itoa(int(math.Ceil(often.Wait.Seconds()))))
		server.WriteError(w, http.StatusTooManyRequests, "rate_limited", fmt.Sprintf(
			"You %s %d times in the last hour, the most allowed; try again later.", often.What, often.Most))
		return
	}
	if writeKeysErr(w, err) || writeDirectErr(w, err) || writeHostErr(w, err) {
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
		{hosts.ErrNotFound, http.StatusNotFound, "not_found", "No such object."},
		{hosts.ErrNameTaken, http.StatusConflict, "name_taken", "Another one has that name."},
		{hosts.ErrProfileInUse, http.StatusConflict, "profile_in_use", "A host, a join token or a permission set uses this profile; move its hosts to another profile, and take it out of the permission sets, first."},
		{hosts.ErrVersionConflict, http.StatusConflict, "version_conflict", "Someone published a new version since this one was read; reload it and apply the changes again."},
	} {
		if errors.Is(err, e.err) {
			server.WriteError(w, e.status, e.code, e.message)
			return
		}
	}
	a.log.Error("hosts: a request failed", slog.String("path", r.URL.Path), slog.String("error", err.Error()),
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

func specJSON(s config.HostProfileSpec) gen.HostProfileSpec {
	var out gen.HostProfileSpec
	convert(s.Map(), &out)
	return out
}

func settingsJSON(s config.HostProfileSettings) gen.HostProfileSettings {
	var out gen.HostProfileSettings
	convert(s.Values(), &out)
	return out
}

// ProfileJSON is a host profile as the API shows it.
func ProfileJSON(p hosts.Profile) gen.HostProfile {
	return gen.HostProfile{Id: p.ID, Name: p.Name, Version: p.Version, Spec: specJSON(p.Spec), Settings: settingsJSON(p.Settings),
		Overridden: list(p.Spec.Keys()), Problems: list(p.Problems), Hosts: p.Hosts, PublishedBy: p.PublishedBy,
		PublishedByName: optional(p.PublishedByName), PublishedAt: p.PublishedAt, CreatedAt: p.CreatedAt, UpdatedAt: p.UpdatedAt}
}

func versionJSON(v hosts.Version) gen.HostProfileVersion {
	return gen.HostProfileVersion{ProfileId: v.ProfileID, Version: v.Version, Spec: specJSON(v.Spec), Settings: settingsJSON(v.Settings),
		Problems: list(v.Problems), PublishedBy: v.PublishedBy, PublishedByName: optional(v.PublishedByName), PublishedAt: v.PublishedAt}
}

func (a *api) listProfiles(w http.ResponseWriter, r *http.Request) {
	ps, err := a.svc.Profiles(r.Context())
	if err != nil {
		a.writeErr(w, r, err)
		return
	}
	out := gen.HostProfileList{Items: make([]gen.HostProfile, len(ps))}
	for i, p := range ps {
		out.Items[i] = ProfileJSON(p)
	}
	server.WriteJSON(w, http.StatusOK, out)
}

// profile finds the profile the path names, by id or name.
func (a *api) profile(r *http.Request) (hosts.Profile, error) {
	return a.svc.FindProfile(r.Context(), chi.URLParam(r, "id"))
}

func (a *api) getProfile(w http.ResponseWriter, r *http.Request) {
	p, err := a.profile(r)
	if err != nil {
		a.writeErr(w, r, err)
		return
	}
	server.WriteJSON(w, http.StatusOK, ProfileJSON(p))
}

func parseSpec(raw json.RawMessage) (config.HostProfileSpec, error) {
	spec, err := config.ParseHostProfileSpec(raw)
	if err != nil {
		return "", &specError{err}
	}
	return spec, nil
}

func (a *api) createProfile(w http.ResponseWriter, r *http.Request) {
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
	p, err := a.svc.CreateProfile(r.Context(), auth.FromContext(r.Context()).User.ID, body.Name, spec)
	if err != nil {
		a.writeErr(w, r, err)
		return
	}
	server.WriteJSON(w, http.StatusCreated, ProfileJSON(p))
}

func (a *api) renameProfile(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name string `json:"name"`
	}
	if !server.DecodeJSON(w, r, MaxBody, &body) {
		return
	}
	p, err := a.profile(r)
	if err != nil {
		a.writeErr(w, r, err)
		return
	}
	out, err := a.svc.UpdateProfile(r.Context(), auth.FromContext(r.Context()).User.ID, p.ID, hosts.ProfileChange{Name: &body.Name})
	if err != nil {
		a.writeErr(w, r, err)
		return
	}
	server.WriteJSON(w, http.StatusOK, ProfileJSON(out.Profile))
}

func (a *api) deleteProfile(w http.ResponseWriter, r *http.Request) {
	p, err := a.profile(r)
	if err == nil {
		err = a.svc.DeleteProfile(r.Context(), p.ID)
	}
	if err != nil {
		a.writeErr(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *api) versions(w http.ResponseWriter, r *http.Request) {
	p, err := a.profile(r)
	if err != nil {
		a.writeErr(w, r, err)
		return
	}
	vs, err := a.svc.Versions(r.Context(), p.ID)
	if err != nil {
		a.writeErr(w, r, err)
		return
	}
	out := gen.HostProfileVersionList{Items: make([]gen.HostProfileVersion, len(vs))}
	for i, v := range vs {
		out.Items[i] = versionJSON(v)
	}
	server.WriteJSON(w, http.StatusOK, out)
}

func (a *api) publish(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Spec        json.RawMessage `json:"spec"`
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
	p, err := a.profile(r)
	if err != nil {
		a.writeErr(w, r, err)
		return
	}
	out, err := a.svc.UpdateProfile(r.Context(), auth.FromContext(r.Context()).User.ID, p.ID,
		hosts.ProfileChange{Spec: &spec, BaseVersion: body.BaseVersion})
	if err != nil {
		a.writeErr(w, r, err)
		return
	}
	status := http.StatusOK
	if out.NewVersion {
		status = http.StatusCreated
	}
	server.WriteJSON(w, status, gen.HostProfilePublished{Profile: ProfileJSON(out.Profile), Changed: list(out.Changed)})
}

func (a *api) version(w http.ResponseWriter, r *http.Request) {
	n, err := strconv.Atoi(chi.URLParam(r, "version"))
	if err != nil || n < 1 {
		a.writeErr(w, r, hosts.ErrNotFound)
		return
	}
	p, err := a.profile(r)
	if err != nil {
		a.writeErr(w, r, err)
		return
	}
	v, err := a.svc.Version(r.Context(), p.ID, n)
	if err != nil {
		a.writeErr(w, r, err)
		return
	}
	server.WriteJSON(w, http.StatusOK, versionJSON(v))
}
