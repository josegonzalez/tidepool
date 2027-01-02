// Package vmsapi serves servers (PRD §7.1, §13.2) under /api/vms:
// listing, reading, creating, starting, stopping and terminating them,
// and their progress log. Owners act on their own servers and admins on
// every server; developers don't see other users' servers until sharing
// (§7.17.1) comes, and an API token limited to servers sees and acts on
// only those, and can't create one. A server the caller can't see
// answers 404, as one that doesn't exist does.
package vmsapi

import (
	"context"
	"encoding/base64"
	"errors"
	"maps"
	"math"
	"net/http"
	"slices"
	"strconv"

	"github.com/go-chi/chi/v5"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/jobs"
	"github.com/josegonzalez/tidepool/internal/permissions"
	"github.com/josegonzalez/tidepool/internal/quotas"
	"github.com/josegonzalez/tidepool/internal/server"
	"github.com/josegonzalez/tidepool/internal/vms"
)

// MaxBody caps a create's body.
const MaxBody = 16 << 10

// Page sizes, PRD §13.1.
const (
	defaultLimit = 50
	maxLimit     = 200
)

// Options configures the routes.
type Options struct {
	// Service is servers. Required.
	Service *vms.Service
	// Permissions returns a user's effective permissions, for the
	// templates a developer may use. Required.
	Permissions PermsFunc
	// Previews, when set, lists a server's previews for its detail
	// (§13.2), as previewsapi.ListJSON does.
	Previews func(ctx context.Context, v vms.VM) ([]gen.Preview, error)
	// Sharing, when set, is who servers are shared with (§7.17.1):
	// auth.Service. Without it the grant routes answer 404.
	Sharing Sharing
}

type api struct {
	svc      *vms.Service
	perms    PermsFunc
	previews func(ctx context.Context, v vms.VM) ([]gen.Preview, error)
	sharing  Sharing
}

// Mount returns the function that adds the routes to a router, for
// server.Options.Mount. The routes rely on auth.Service.Middleware for
// sign-in and the route policy for the token scopes.
func Mount(o Options) func(chi.Router) {
	a := &api{svc: o.Service, perms: o.Permissions, previews: o.Previews, sharing: o.Sharing}
	return func(r chi.Router) {
		r.Get("/api/vms/{id}/grants", a.listGrants)
		r.Put("/api/vms/{id}/grants/{kind}/{subject}", a.share)
		r.Delete("/api/vms/{id}/grants/{kind}/{subject}", a.unshare)
		r.Get("/api/vms", a.list)
		r.Post("/api/vms", a.create)
		r.Get("/api/vms/{id}", a.get)
		r.Delete("/api/vms/{id}", a.terminate)
		r.Post("/api/vms/{id}/start", a.action(permissions.ServerStop, a.svc.Start))
		r.Post("/api/vms/{id}/stop", a.action(permissions.ServerStop, a.svc.Stop))
		r.Put("/api/vms/{id}/pause", a.pause)
		r.Delete("/api/vms/{id}/pause", a.unpause)
		r.Post("/api/vms/{id}/extend", a.extend)
		r.Post("/api/vms/{id}/home/apply", a.applyHome)
		r.Post("/api/vms/{id}/dotfiles/run", a.runDotfiles)
		r.Post("/api/vms/{id}/secrets/refresh", a.refreshSecrets)
		r.Get("/api/vms/{id}/events", a.events)
	}
}

// writeErr answers err with its status and code.
func writeErr(w http.ResponseWriter, err error) {
	if ie, ok := errors.AsType[*vms.InvalidError](err); ok {
		server.WriteJSON(w, http.StatusBadRequest, gen.Error{Error: gen.ErrorBody{Code: "bad_request",
			Message: "The " + ie.Field + " is not valid: " + ie.Problem + ".", Details: &map[string]any{"field": ie.Field}}})
		return
	}
	if se, ok := errors.AsType[*vms.SyncUnpushedError](err); ok {
		server.WriteError(w, http.StatusConflict, "sync_unpushed", "Unpushed sync home: "+se.Message()+".")
		return
	}
	if ue, ok := errors.AsType[*vms.VolumeInUseError](err); ok {
		server.WriteJSON(w, http.StatusConflict, gen.Error{Error: gen.ErrorBody{Code: "volume_in_use",
			Message: "Volume in use: " + ue.Message() + ".", Details: &map[string]any{"kind": ue.Kind, "vm_id": ue.VMID, "vm_name": ue.VMName}}})
		return
	}
	if se, ok := errors.AsType[*vms.VolumeStateError](err); ok {
		server.WriteError(w, http.StatusConflict, "conflict", "That isn't possible now: "+se.Problem+".")
		return
	}
	switch {
	case writeQuota(w, err):
	case errors.Is(err, vms.ErrNotFound):
		server.WriteError(w, http.StatusNotFound, "not_found", "No such object.")
	case errors.Is(err, vms.ErrRepoNeedsSession):
		server.WriteError(w, http.StatusForbidden, "session_required", "This template builds a repository's devcontainer, whose "+
			"configuration runs code as you. Create a server with a repository on it from a browser session, not with an API token.")
	case errors.Is(err, ErrNotAllowed):
		server.WriteError(w, http.StatusForbidden, "forbidden", "The server is shared with you without the permission this needs.")
	case errors.Is(err, vms.ErrNameTaken):
		server.WriteError(w, http.StatusConflict, "name_taken", "You already have a server with that name.")
	case errors.Is(err, vms.ErrProviderDegraded):
		server.WriteError(w, http.StatusConflict, "provider_degraded",
			"The template's provider is degraded; ask to queue the server to have it made once the provider recovers.")
	case errors.Is(err, vms.ErrOwnerDisabled):
		server.WriteError(w, http.StatusConflict, "user_disabled", "The server's owner is disabled; enable them to start it.")
	case errors.Is(err, vms.ErrState):
		server.WriteError(w, http.StatusConflict, "conflict", "The server's state doesn't allow this.")
	case errors.Is(err, vms.ErrPauseOff):
		server.WriteError(w, http.StatusConflict, "pause_not_allowed", "The server's template doesn't allow pausing.")
	case errors.Is(err, vms.ErrExtendOff):
		server.WriteError(w, http.StatusConflict, "extend_not_allowed", "The server's template doesn't allow extending its lifetime.")
	case errors.Is(err, vms.ErrNotPaused):
		server.WriteError(w, http.StatusConflict, "not_paused", "The server isn't paused.")
	case errors.Is(err, vms.ErrNoLifetime):
		server.WriteError(w, http.StatusConflict, "no_lifetime", "The server's lifetime hasn't begun: it begins when the server next runs.")
	case errors.Is(err, vms.ErrNoTemplate):
		server.WriteJSON(w, http.StatusBadRequest, gen.Error{Error: gen.ErrorBody{Code: "bad_request",
			Message: "Name a template: you may use none, or more than one.", Details: &map[string]any{"field": "template"}}})
	default:
		server.WriteError(w, http.StatusInternalServerError, "internal_error", "The server failed; the request ID names it in the server log.")
	}
}

// WriteErr answers an error of a server's create or action with its
// status and code, for the packages whose requests make servers, such as
// jobs.
func WriteErr(w http.ResponseWriter, err error) { writeErr(w, err) }

// writeQuota answers a create or start a quota refuses with 409
// quota_exceeded, naming the quota, and reports whether err was one.
func writeQuota(w http.ResponseWriter, err error) bool {
	qe, ok := errors.AsType[*quotas.ExceededError](err)
	if !ok {
		return false
	}
	server.WriteJSON(w, http.StatusConflict, gen.Error{Error: gen.ErrorBody{Code: "quota_exceeded",
		Message: "Over quota: " + qe.Message() + ".", Details: &map[string]any{"quota": string(qe.Quota.Name),
			"limit": qe.Quota.LimitText(), "used": math.Round(qe.Used*100) / 100, "action": qe.Quota.Action}}})
	return true
}

// actionJSON is a create's or action's answer.
func actionJSON(v vms.VM, job jobs.Job) gen.VMAction {
	out := gen.VMAction{Vm: VMJSON(v), JobId: job.ID}
	if len(v.Warnings) > 0 {
		out.Warnings = &v.Warnings
	}
	return out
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

// SecretsHealthJSON is how the refreshes of a server's secrets go, as the API
// shows it.
func SecretsHealthJSON(h vms.SecretsHealth) gen.SecretsRefreshHealth {
	out := gen.SecretsRefreshHealth{Failures: h.Failures, Error: optional(h.Error)}
	if !h.At.IsZero() {
		out.LastSuccessAt = &h.At
	}
	if !h.Since.IsZero() {
		out.FailingSince = &h.Since
	}
	return out
}

// VMJSON is a server as the API shows it.
func VMJSON(v vms.VM) gen.VM {
	out := gen.VM{Id: v.ID, Name: v.Name, OwnerId: v.OwnerID, Owner: v.OwnerName, TemplateId: v.TemplateID,
		Template: v.TemplateName, TemplateVersion: v.TemplateVersion, ProviderId: v.ProviderID, Region: v.Region,
		Arch: gen.VMArch(v.Arch), State: gen.VMState(v.State), InstanceId: optional(v.InstanceID),
		Addresses: gen.VMAddresses{Public: list(v.Addresses.Public), Private: list(v.Addresses.Private)},
		Error:     optional(v.Error), CreatedAt: v.CreatedAt, UpdatedAt: v.UpdatedAt, AgentMissing: v.AgentMissing,
		WaitingForProvider: v.WaitingForProvider}
	if !v.RunningSince.IsZero() {
		out.RunningSince = &v.RunningSince
	}
	if !v.TerminatedAt.IsZero() {
		out.TerminatedAt = &v.TerminatedAt
	}
	if !v.AgentLastSeenAt.IsZero() {
		out.AgentLastSeenAt = &v.AgentLastSeenAt
	}
	if !v.LastActivityAt.IsZero() {
		out.LastActivityAt = &v.LastActivityAt
	}
	out.AgentVersion = optional(v.AgentVersion)
	out.Repo, out.Branch = optional(v.Repo), optional(v.Branch)
	if v.Cost.Known {
		out.CostHourlyCents = &v.Cost.HourlyCents
	}
	if v.Pool != "" {
		ps := gen.VMPoolState(v.Pool)
		out.PoolState = &ps
	}
	return out
}

// visible returns the server named by the route, when the caller sees
// it as its owner does.
func (a *api) visible(r *http.Request) (vms.VM, error) {
	return Visible(r.Context(), a.svc, auth.FromContext(r.Context()), chi.URLParam(r, "id"))
}

// allowed returns the server named by the route when the caller may
// take the server action on it (Allowed), or sees it at all with an
// empty action.
func (a *api) allowed(r *http.Request, action string) (vms.VM, Reach, error) {
	return Allowed(r.Context(), a.svc, auth.FromContext(r.Context()), chi.URLParam(r, "id"), action)
}

func (a *api) list(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	p := auth.FromContext(r.Context())
	f := vms.Filter{Owner: q.Get("owner"), TemplateID: q.Get("template"), State: vms.State(q.Get("state")),
		Name: q.Get("name"), Limit: defaultLimit}
	if f.State != "" && !f.State.Valid() {
		writeErr(w, &vms.InvalidError{Field: "state", Problem: "must be a server state"})
		return
	}
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > maxLimit {
			writeErr(w, &vms.InvalidError{Field: "limit", Problem: "must be a number from 1 to 200"})
			return
		}
		f.Limit = n
	}
	if c := q.Get("cursor"); c != "" {
		b, err := base64.RawURLEncoding.DecodeString(c)
		n, cerr := strconv.ParseInt(string(b), 10, 64)
		if err != nil || cerr != nil || n < 1 {
			writeErr(w, &vms.InvalidError{Field: "cursor", Problem: "is not a cursor this endpoint gave"})
			return
		}
		f.Before = n
	}
	shared, err := NarrowShared(r.Context(), p, &f)
	if err != nil {
		writeErr(w, err)
		return
	}
	if v := q.Get("shared"); v != "" {
		only, err := strconv.ParseBool(v)
		switch {
		case err != nil:
			writeErr(w, &vms.InvalidError{Field: "shared", Problem: "must be true or false"})
			return
		case !only:
			f.SharedIDs = nil
		case f.IDs == nil:
			// Only the shared ones: none of an admin's, who sees every
			// server as its owner does.
			f.OwnerID, f.IDs, f.SharedIDs = "", append([]string{}, slices.Sorted(maps.Keys(shared))...), nil
		default:
			f.OwnerID, f.SharedIDs = "", nil
			f.IDs = slices.DeleteFunc(slices.Clone(f.IDs), func(id string) bool { _, ok := shared[id]; return !ok })
		}
	}
	limit := f.Limit
	f.Limit++
	list, err := a.svc.List(r.Context(), f)
	if err != nil {
		writeErr(w, err)
		return
	}
	page := gen.VMPage{Items: []gen.VM{}}
	if len(list) > limit {
		next := base64.RawURLEncoding.EncodeToString([]byte(strconv.FormatInt(list[limit-1].Seq, 10)))
		page.NextCursor = &next
		list = list[:limit]
	}
	items, err := withTimers(r.Context(), a.svc, list)
	if err != nil {
		writeErr(w, err)
		return
	}
	for i := range items {
		if a, ok := shared[items[i].Id]; ok && items[i].OwnerId != p.User.ID {
			items[i].Access, items[i].AccessPortForwarding = accessJSON(a.Actions()), &a.Permissions.PortForwarding
		}
	}
	page.Items = append(page.Items, items...)
	server.WriteJSON(w, http.StatusOK, page)
}

func (a *api) get(w http.ResponseWriter, r *http.Request) {
	v, reach, err := a.allowed(r, "")
	if err != nil {
		writeErr(w, err)
		return
	}
	out, err := DetailJSON(r.Context(), a.svc, v)
	if reach.Access.Shared {
		out.Access, out.AccessPortForwarding = accessJSON(reach.Access.Actions()), &reach.Access.Permissions.PortForwarding
	}
	if reach.Owner && (!v.Secrets.At.IsZero() || v.Secrets.Failures > 0) {
		health := SecretsHealthJSON(v.Secrets)
		out.SecretsRefresh = &health
	}
	if err == nil && a.sharing != nil && reach.Can(permissions.ServerShare) {
		var grants []auth.Grant
		if grants, err = a.sharing.ListGrants(r.Context(), v.ID); err == nil {
			list := grantsJSON(grants)
			out.Grants = &list
		}
	}
	if err == nil && a.previews != nil {
		var list []gen.Preview
		list, err = a.previews(r.Context(), v)
		out.Previews = &list
	}
	if err != nil {
		writeErr(w, err)
		return
	}
	server.WriteJSON(w, http.StatusOK, out)
}

func (a *api) events(w http.ResponseWriter, r *http.Request) {
	v, reach, err := a.allowed(r, "")
	if err != nil {
		writeErr(w, err)
		return
	}
	evs, err := a.svc.Events(r.Context(), v.ID)
	if err != nil {
		writeErr(w, err)
		return
	}
	out := gen.VMEventList{Items: make([]gen.VMEvent, len(evs))}
	for i, e := range evs {
		out.Items[i] = EventJSON(e.For(reach.Owner))
	}
	server.WriteJSON(w, http.StatusOK, out)
}

// unsupported are the create fields whose features haven't arrived.
func unsupported(b gen.VMCreate) string {
	for _, f := range []struct {
		name string
		v    *string
	}{{"preset", b.Preset}} {
		if f.v != nil {
			return f.name
		}
	}
	return ""
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

func (a *api) create(w http.ResponseWriter, r *http.Request) {
	p := auth.FromContext(r.Context())
	if !CanCreate(p) {
		server.WriteError(w, http.StatusForbidden, "forbidden", "A token limited to servers can't create one.")
		return
	}
	var body gen.VMCreate
	// The body is optional: a create with no options.
	if r.ContentLength != 0 || r.Header.Get("Content-Type") != "" {
		if !server.DecodeJSON(w, r, MaxBody, &body) {
			return
		}
	}
	if f := unsupported(body); f != "" {
		writeErr(w, &vms.InvalidError{Field: f, Problem: "isn't supported yet"})
		return
	}
	pause, err := parseDuration("pause", body.Pause)
	if err != nil {
		writeErr(w, err)
		return
	}
	var dataSize int64
	if body.DataSize != nil {
		if dataSize, err = config.ParseSize(*body.DataSize); err != nil || dataSize <= 0 {
			writeErr(w, &vms.InvalidError{Field: "data_size", Problem: "must be a size, such as 100G"})
			return
		}
	}
	c, err := CreatorFor(r.Context(), p, a.perms)
	if err != nil {
		writeErr(w, err)
		return
	}
	v, job, err := a.svc.Create(r.Context(), c, vms.CreateRequest{Name: deref(body.Name), Template: deref(body.Template),
		Region: deref(body.Region), Pause: pause, Admin: p.ActsAsAdmin(), Queue: body.Queue != nil && *body.Queue,
		DataSize: dataSize, DataSnapshot: deref(body.DataSnapshot), Repo: deref(body.Repo), Branch: deref(body.Branch),
		Session: p.Method != auth.MethodToken})
	if err != nil {
		writeErr(w, err)
		return
	}
	a.actionJSON(w, r, v, job)
}

// action returns the handler of a server action, which a user the
// server is shared with needs the permission for.
func (a *api) action(permission string, do func(ctx context.Context, id string) (vms.VM, jobs.Job, error)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		v, _, err := a.allowed(r, permission)
		if err != nil {
			writeErr(w, err)
			return
		}
		v, job, err := do(r.Context(), v.ID)
		if err != nil {
			writeErr(w, err)
			return
		}
		a.actionJSON(w, r, v, job)
	}
}

// terminate terminates a server; force=true, for admins, skips its sync
// home's final push (§7.9.5).
func (a *api) terminate(w http.ResponseWriter, r *http.Request) {
	do := a.svc.Terminate
	if f := r.URL.Query().Get("force"); f != "" {
		force, err := strconv.ParseBool(f)
		if err != nil {
			server.WriteJSON(w, http.StatusBadRequest, gen.Error{Error: gen.ErrorBody{Code: "bad_request",
				Message: "The force is not valid: must be true or false.", Details: &map[string]any{"field": "force"}}})
			return
		}
		if force {
			if p := auth.FromContext(r.Context()); p == nil || !p.ActsAsAdmin() {
				server.WriteError(w, http.StatusForbidden, "forbidden", "Only admins can force a terminate.")
				return
			}
			do = a.svc.ForceTerminate
		}
	}
	a.action(permissions.ServerTerminate, do)(w, r)
}

// actionJSON answers an action with the server, with its timers, and
// the job that carries the action out.
func (a *api) actionJSON(w http.ResponseWriter, r *http.Request, v vms.VM, job jobs.Job) {
	out, err := DetailJSON(r.Context(), a.svc, v)
	if err != nil {
		writeErr(w, err)
		return
	}
	res := actionJSON(v, job)
	res.Vm = out
	server.WriteJSON(w, http.StatusAccepted, res)
}
