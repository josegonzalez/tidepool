// Package previewsapi serves the previews API (PRD §13.5) and the UI
// origin's side of opening a private preview: GET /previews/authorize
// checks the browser's sign-in and sends it to the preview's host with a
// single-use ticket (internal/previews). It also adapts auth.Service to
// what the preview proxy asks of sign-in.
package previewsapi

import (
	"context"
	"errors"
	"net/http"

	"github.com/go-chi/chi/v5"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/permissions"
	"github.com/josegonzalez/tidepool/internal/previews"
	"github.com/josegonzalez/tidepool/internal/server"
	"github.com/josegonzalez/tidepool/internal/vms"
	"github.com/josegonzalez/tidepool/internal/vms/vmsapi"
)

// MaxBody caps a request's body.
const MaxBody = 4 << 10

// Options configures the routes.
type Options struct {
	// Service is previews, and Servers servers. Required.
	Service *previews.Service
	Servers *vms.Service
}

type api struct {
	svc *previews.Service
	vms *vms.Service
}

// Mount returns the function that adds the routes to a router, for
// server.Options.Mount. The routes rely on auth.Service.Middleware for
// sign-in and the route policy for the token scopes.
func Mount(o Options) func(chi.Router) {
	a := &api{svc: o.Service, vms: o.Servers}
	return func(r chi.Router) {
		r.Get("/api/vms/{id}/previews", a.list)
		r.Post("/api/vms/{id}/previews", a.add)
		r.Patch("/api/previews/{id}", a.update)
		r.Delete("/api/previews/{id}", a.remove)
		r.Get(previews.AuthorizePath, a.authorize)
	}
}

// JSON is the preview as the API gives it.
func JSON(p previews.Preview) gen.Preview {
	return gen.Preview{Id: p.ID, VmId: p.VMID, Port: p.Port, Protocol: gen.PreviewProtocol(p.Protocol), Subdomain: p.Subdomain,
		Custom: p.Custom, Access: gen.PreviewAccess(p.Access), EffectiveAccess: gen.PreviewAccess(p.Effective), Url: p.URL,
		CreatedAt: p.CreatedAt}
}

// ListJSON returns the server's previews as the API gives them, for the
// server's detail (vmsapi.Options.Previews).
func ListJSON(svc *previews.Service) func(ctx context.Context, v vms.VM) ([]gen.Preview, error) {
	return func(ctx context.Context, v vms.VM) ([]gen.Preview, error) {
		list, err := svc.List(ctx, v)
		out := make([]gen.Preview, len(list))
		for i, p := range list {
			out[i] = JSON(p)
		}
		return out, err
	}
}

// WriteErr answers err with its status and code.
func WriteErr(w http.ResponseWriter, err error) {
	if ie, ok := errors.AsType[*previews.InvalidError](err); ok {
		server.WriteJSON(w, http.StatusBadRequest, gen.Error{Error: gen.ErrorBody{Code: "bad_request",
			Message: "The " + ie.Field + " is not valid: " + ie.Problem + ".", Details: &map[string]any{"field": ie.Field}}})
		return
	}
	code, msg := Refusal(err)
	switch {
	case code != "":
		server.WriteError(w, http.StatusConflict, code, msg)
	case errors.Is(err, previews.ErrNotFound), errors.Is(err, vms.ErrNotFound):
		server.WriteError(w, http.StatusNotFound, "not_found", "No such object.")
	case errors.Is(err, vmsapi.ErrNotAllowed):
		server.WriteError(w, http.StatusForbidden, "forbidden", "The server is shared with you without the permission this needs.")
	default:
		server.WriteError(w, http.StatusInternalServerError, "internal_error", "The server failed; the request ID names it in the server log.")
	}
}

// Refusal returns the error code and message of a change the previews'
// rules refuse, or "" for another error.
func Refusal(err error) (code, message string) {
	switch {
	case errors.Is(err, previews.ErrDisabled):
		return "previews_disabled", "This installation has no preview domain (users.preview.domain)."
	case errors.Is(err, previews.ErrSubdomainTaken):
		return "subdomain_taken", "Another preview has that subdomain; choose another."
	case errors.Is(err, previews.ErrPortTaken):
		return "port_taken", "The server already has a preview of that port."
	case errors.Is(err, previews.ErrTooMany):
		return "preview_limit", "The server has as many previews as it can; remove one first."
	case errors.Is(err, previews.ErrAccessForced):
		return "access_forced", "The server's template decides the access of its previews."
	case errors.Is(err, previews.ErrState):
		return "conflict", "The server's state doesn't allow this."
	}
	return "", ""
}

// allowed returns the route's server when the caller may take the
// server action on it, or sees it at all with none (vmsapi.Allowed).
func (a *api) allowed(r *http.Request, action string) (vms.VM, error) {
	v, _, err := vmsapi.Allowed(r.Context(), a.vms, auth.FromContext(r.Context()), chi.URLParam(r, "id"), action)
	return v, err
}

// Visible returns the preview with the id and its server when the
// principal may manage the server's previews: its owner, an admin, or a
// user it is shared with whose grants hold previews (§7.17.1). It
// answers previews.ErrNotFound for a server the principal doesn't see,
// and vmsapi.ErrNotAllowed for one shared with them without previews.
func Visible(ctx context.Context, svc *previews.Service, p *auth.Principal, id string) (previews.Preview, vms.VM, error) {
	pv, v, err := svc.Get(ctx, id)
	if err != nil {
		return previews.Preview{}, vms.VM{}, err
	}
	reach, err := vmsapi.ReachOf(ctx, p, v)
	switch {
	case err != nil:
		return previews.Preview{}, vms.VM{}, err
	case !reach.Sees():
		return previews.Preview{}, vms.VM{}, previews.ErrNotFound
	case !reach.Can(permissions.ServerPreviews):
		return previews.Preview{}, vms.VM{}, vmsapi.ErrNotAllowed
	}
	return pv, v, nil
}

func (a *api) list(w http.ResponseWriter, r *http.Request) {
	v, err := a.allowed(r, "")
	if err != nil {
		WriteErr(w, err)
		return
	}
	items, err := ListJSON(a.svc)(r.Context(), v)
	if err != nil {
		WriteErr(w, err)
		return
	}
	server.WriteJSON(w, http.StatusOK, gen.PreviewList{Items: items})
}

func value(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

func (a *api) add(w http.ResponseWriter, r *http.Request) {
	v, err := a.allowed(r, permissions.ServerPreviews)
	if err != nil {
		WriteErr(w, err)
		return
	}
	var body gen.PreviewCreate
	if !server.DecodeJSON(w, r, MaxBody, &body) {
		return
	}
	p, err := a.svc.Add(r.Context(), v, previews.AddRequest{Port: body.Port, Subdomain: value(body.Subdomain),
		Access: value(body.Access), By: auth.FromContext(r.Context()).User.ID})
	if err != nil {
		WriteErr(w, err)
		return
	}
	server.WriteJSON(w, http.StatusCreated, JSON(p))
}

func (a *api) update(w http.ResponseWriter, r *http.Request) {
	pv, _, err := Visible(r.Context(), a.svc, auth.FromContext(r.Context()), chi.URLParam(r, "id"))
	if err != nil {
		WriteErr(w, err)
		return
	}
	var body gen.PreviewUpdate
	if !server.DecodeJSON(w, r, MaxBody, &body) {
		return
	}
	p, err := a.svc.Update(r.Context(), pv.ID, previews.Change{Subdomain: body.Subdomain, Access: body.Access})
	if err != nil {
		WriteErr(w, err)
		return
	}
	server.WriteJSON(w, http.StatusOK, JSON(p))
}

func (a *api) remove(w http.ResponseWriter, r *http.Request) {
	pv, _, err := Visible(r.Context(), a.svc, auth.FromContext(r.Context()), chi.URLParam(r, "id"))
	if err == nil {
		err = a.svc.Remove(r.Context(), pv.ID)
	}
	if err != nil {
		WriteErr(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// authorize sends a signed-in browser to a private preview's host with
// a ticket for it. The host comes from the preview, never from the
// request, and next is kept only as a path on it, so the redirect leads
// nowhere but a preview the user may open.
func (a *api) authorize(w http.ResponseWriter, r *http.Request) {
	p := auth.FromContext(r.Context())
	pv, v, err := a.svc.Get(r.Context(), r.URL.Query().Get("preview"))
	if err == nil {
		var can bool
		if can, err = a.svc.CanView(r.Context(), p.User.ID, p.ActsAsAdmin(), v); err == nil && !can {
			err = previews.ErrNotFound
		}
	}
	grant, ok := auth.PreviewGrantFor(p)
	switch {
	case errors.Is(err, previews.ErrNotFound):
		http.Error(w, "There is no such preview, or you don't have access to it.", http.StatusNotFound)
		return
	case err != nil:
		WriteErr(w, err)
		return
	case !ok || pv.URL == "":
		http.Error(w, "This preview can't be opened from here.", http.StatusForbidden)
		return
	case r.Header.Get("Sec-Fetch-Dest") != "" && r.Header.Get("Sec-Fetch-Dest") != "document":
		// A preview's cookie is given to a page the viewer sees open,
		// never to a frame another page put it in.
		http.Error(w, "A preview can't be opened in a frame. Open it in a tab of its own.", http.StatusForbidden)
		return
	}
	if err := a.svc.Authorized(audit.WithActor(r.Context(), p.Actor()), pv, v); err != nil {
		WriteErr(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	//nolint:gosec // G710: the host is the stored preview's, and Ticket keeps next to a path on it
	http.Redirect(w, r, a.svc.Ticket(pv, previews.Grant(grant), r.URL.Query().Get("next")), http.StatusSeeOther)
}

// Sessions adapts auth.Service to previews.Sessions.
type Sessions struct{ Auth *auth.Service }

// PreviewViewer implements previews.Sessions.
func (s Sessions) PreviewViewer(ctx context.Context, g previews.Grant) (previews.Viewer, bool, error) {
	u, live, err := s.Auth.PreviewGrantLive(ctx, auth.PreviewGrant(g))
	return previews.Viewer{UserID: u.ID, Admin: u.Role == auth.RoleAdmin}, live, err
}

// TrackPreview implements previews.Sessions.
func (s Sessions) TrackPreview(ctx context.Context, g previews.Grant) (context.Context, func()) {
	return s.Auth.TrackPreviewGrant(ctx, auth.PreviewGrant(g))
}
