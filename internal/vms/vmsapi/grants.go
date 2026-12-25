package vmsapi

import (
	"context"
	"errors"
	"net/http"

	"github.com/go-chi/chi/v5"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/permissions"
	"github.com/josegonzalez/tidepool/internal/server"
	"github.com/josegonzalez/tidepool/internal/vms"
)

// Sharing is who servers are shared with (PRD §7.17.1): auth.Service.
type Sharing interface {
	ListGrants(ctx context.Context, vmID string) ([]auth.Grant, error)
	SetGrant(ctx context.Context, r auth.GrantRequest) (auth.Grant, error)
	RemoveGrant(ctx context.Context, server audit.Target, kind, subject string) error
	AllowGrantChange(userID string) error
	GrantSubject(ctx context.Context, kind, ref string) (string, error)
}

// ErrSharingOff means the server's template turns sharing off.
var ErrSharingOff = errors.New("vmsapi: the server's template doesn't allow sharing")

// accessJSON is the server actions of a user a server is shared with.
func accessJSON(actions []string) *[]gen.ServerAction {
	out := make([]gen.ServerAction, len(actions))
	for i, a := range actions {
		out[i] = gen.ServerAction(a)
	}
	return &out
}

// GrantJSON is a grant as the API shows it.
func GrantJSON(g auth.Grant) gen.VMGrant {
	return gen.VMGrant{Kind: gen.VMGrantKind(g.Kind), SubjectId: g.SubjectID, Subject: g.Subject, PermissionSetId: g.SetID,
		PermissionSet: g.SetName, Actions: *accessJSON(g.Server), GrantedById: g.GrantedBy, GrantedBy: g.GrantedName,
		CreatedAt: g.CreatedAt}
}

func grantsJSON(list []auth.Grant) []gen.VMGrant {
	out := make([]gen.VMGrant, len(list))
	for i, g := range list {
		out[i] = GrantJSON(g)
	}
	return out
}

// GrantRefusal returns the status, code and message of a sharing error,
// or a zero status when err isn't one.
func GrantRefusal(err error) (status int, code, msg string) {
	switch {
	case errors.Is(err, auth.ErrNotFound):
		return http.StatusNotFound, "not_found", "No such user, group, permission set or grant."
	case errors.Is(err, auth.ErrNotGrantable):
		return http.StatusForbidden, "not_grantable",
			"Your permission sets don't let you grant that set; an admin lists the sets you may grant as grantable."
	case errors.Is(err, auth.ErrGrantOwner):
		return http.StatusConflict, "owner", "The server's owner needs no grant."
	case errors.Is(err, auth.ErrGrantDisabled):
		return http.StatusConflict, "user_disabled", "The user is disabled."
	case errors.Is(err, auth.ErrConfigManaged):
		return http.StatusConflict, "config_managed",
			"A set the configuration file declares hides that one; grant the declared set instead."
	case errors.Is(err, auth.ErrGrantLimit):
		return http.StatusConflict, "grant_limit", "The server is shared with the most users and groups it can be: 50."
	case errors.Is(err, auth.ErrGrantRate):
		return http.StatusTooManyRequests, "rate_limited", "Too many sharing changes: at most 30 a minute; try again later."
	case errors.Is(err, ErrSharingOff):
		return http.StatusConflict, "sharing_disabled", "The server's template doesn't allow sharing."
	}
	return 0, "", ""
}

// WriteGrantErr answers a sharing error with its status and code, and
// reports whether err was one.
func WriteGrantErr(w http.ResponseWriter, err error) bool {
	status, code, msg := GrantRefusal(err)
	if status != 0 {
		server.WriteError(w, status, code, msg)
	}
	return status != 0
}

func (a *api) writeGrantErr(w http.ResponseWriter, err error) {
	if !WriteGrantErr(w, err) {
		writeErr(w, err)
	}
}

func validKind(kind string) bool { return kind == auth.SubjectUser || kind == auth.SubjectGroup }

func (a *api) listGrants(w http.ResponseWriter, r *http.Request) {
	v, _, err := a.allowed(r, permissions.ServerShare)
	if err == nil && a.sharing == nil {
		err = vms.ErrNotFound
	}
	if err != nil {
		writeErr(w, err)
		return
	}
	grants, err := a.sharing.ListGrants(r.Context(), v.ID)
	if err != nil {
		writeErr(w, err)
		return
	}
	server.WriteJSON(w, http.StatusOK, gen.VMGrantList{Items: grantsJSON(grants)})
}

// Share shares the server with a user or a group for the principal,
// who must be allowed to (Allowed with share): the rules of
// PUT /api/vms/{id}/grants/{kind}/{subject}, which the server's page
// follows too.
func Share(ctx context.Context, svc *vms.Service, sharing Sharing, p *auth.Principal, v vms.VM, kind, subject, set string) (auth.Grant, error) {
	switch {
	case !validKind(kind):
		return auth.Grant{}, auth.ErrNotFound
	case v.State == vms.StateTerminating || v.State == vms.StateTerminated:
		return auth.Grant{}, vms.ErrState
	}
	if ok, err := svc.SharingAllowed(ctx, v); err != nil {
		return auth.Grant{}, err
	} else if !ok {
		return auth.Grant{}, ErrSharingOff
	}
	if err := sharing.AllowGrantChange(p.User.ID); err != nil {
		return auth.Grant{}, err
	}
	return sharing.SetGrant(ctx, auth.GrantRequest{Server: audit.Target{Type: "vm", ID: v.ID, Name: v.Name}, OwnerID: v.OwnerID,
		Kind: kind, Subject: subject, Set: set, GranterID: p.User.ID, Any: p.IsAdmin()})
}

func (a *api) share(w http.ResponseWriter, r *http.Request) {
	v, _, err := a.allowed(r, permissions.ServerShare)
	if err == nil && a.sharing == nil {
		err = vms.ErrNotFound
	}
	if err != nil {
		writeErr(w, err)
		return
	}
	var body gen.VMGrantInput
	if !server.DecodeJSON(w, r, MaxBody, &body) {
		return
	}
	if body.PermissionSet == "" || len(body.PermissionSet) > 128 {
		writeErr(w, &vms.InvalidError{Field: "permission_set", Problem: "must name a permission set"})
		return
	}
	g, err := Share(r.Context(), a.svc, a.sharing, auth.FromContext(r.Context()), v, chi.URLParam(r, "kind"),
		chi.URLParam(r, "subject"), body.PermissionSet)
	if err != nil {
		a.writeGrantErr(w, err)
		return
	}
	server.WriteJSON(w, http.StatusOK, GrantJSON(g))
}

// Unshare removes a grant on the server for the principal: the owner,
// an admin and a user granted share remove any, and a user the one made
// to themselves.
func Unshare(ctx context.Context, sharing Sharing, p *auth.Principal, v vms.VM, reach Reach, kind, subject string) error {
	if !validKind(kind) {
		return auth.ErrNotFound
	}
	// The subject is read as the removal reads it, and it is the grant
	// of that user, not of the name asked for, that is the caller's own
	// to remove. A user or group that is gone is named by its id.
	switch id, err := sharing.GrantSubject(ctx, kind, subject); {
	case err == nil:
		subject = id
	case !errors.Is(err, auth.ErrNotFound):
		return err
	}
	own := kind == auth.SubjectUser && subject == p.User.ID
	if !own && !reach.Can(permissions.ServerShare) {
		return ErrNotAllowed
	}
	if err := sharing.AllowGrantChange(p.User.ID); err != nil {
		return err
	}
	return sharing.RemoveGrant(ctx, audit.Target{Type: "vm", ID: v.ID, Name: v.Name}, kind, subject)
}

func (a *api) unshare(w http.ResponseWriter, r *http.Request) {
	v, reach, err := a.allowed(r, "")
	if err == nil && a.sharing == nil {
		err = vms.ErrNotFound
	}
	if err != nil {
		writeErr(w, err)
		return
	}
	if err := Unshare(r.Context(), a.sharing, auth.FromContext(r.Context()), v, reach, chi.URLParam(r, "kind"),
		chi.URLParam(r, "subject")); err != nil {
		a.writeGrantErr(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
