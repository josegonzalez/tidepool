// Package authapi serves sign-in, the signed-in user's account, SSH keys,
// API tokens and access, the admins' user, invite and token endpoints
// (PRD §13.7), and groups and permission sets (§13.8) over internal/auth. Request bodies are JSON (415 otherwise), capped in size
// and given a read deadline; every write is recorded in the audit log by
// the service.
package authapi

import (
	"encoding/base64"
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/server"
)

// MaxBody caps every request body these endpoints read.
const MaxBody = 16 << 10

// Options configures the routes.
type Options struct {
	// Service is sign-in. Required.
	Service *auth.Service
	// Config returns the configuration in effect, for invite links on
	// server.public_url. Required.
	Config func() *config.Config
}

type api struct {
	svc *auth.Service
	cfg func() *config.Config
}

// Mount returns the function that adds the routes to a router, for
// server.Options.Mount. The routes rely on auth.Service.Middleware for
// sign-in: only sign-in, sign-out, accepting an invite and `tidepool login`'s
// requests are public.
func Mount(o Options) func(chi.Router) {
	a := &api{svc: o.Service, cfg: o.Config}
	return func(r chi.Router) {
		r.Post("/api/session", a.signIn)
		r.Delete("/api/session", a.signOut)
		r.Post("/api/invites/accept", a.acceptInvite)
		r.Post("/api/cli-login", a.startCLILogin)
		r.Post("/api/cli-login/{id}/token", a.collectCLILogin)
		r.Post("/api/cli-login/{id}/cancel", a.cancelCLILogin)

		r.Get("/api/me", a.me)
		r.Get("/api/me/keys", a.listKeys)
		r.Group(func(r chi.Router) {
			r.Use(auth.RequireSession)
			r.Patch("/api/me", a.updateMe)
			r.Post("/api/me/password", a.changePassword)
			r.Post("/api/me/keys", a.addKey)
			r.Delete("/api/me/keys/{id}", a.deleteKey)
		})

		r.Group(func(r chi.Router) {
			r.Use(auth.RequireAdmin)
			r.Get("/api/users", a.listUsers)
			r.Get("/api/users/{id}", a.getUser)
			r.Get("/api/users/{id}/keys", a.listUserKeys)
			r.Get("/api/invites", a.listInvites)
			r.Put("/api/users/{id}/offboarding", a.setOffboardDate)
			r.Put("/api/users/{id}/offboarding/hold", a.holdOffboarding)
			r.Delete("/api/users/{id}/offboarding/hold", a.releaseOffboarding)
			r.Group(func(r chi.Router) {
				r.Use(auth.RequireSession)
				r.Post("/api/users", a.createUser)
				r.Patch("/api/users/{id}", a.updateUser)
				r.Post("/api/users/{id}/disable", a.disableUser)
				r.Post("/api/users/{id}/enable", a.enableUser)
				r.Delete("/api/users/{id}/proxy-link", a.unlinkProxy)
				r.Delete("/api/users/{id}/keys/{key_id}", a.deleteUserKey)
				r.Post("/api/invites", a.createInvite)
				r.Delete("/api/invites/{id}", a.revokeInvite)
			})
		})
		a.mountAccess(r)
	}
}

// writeErr answers err with its status and code.
func writeErr(w http.ResponseWriter, err error) {
	if ie, ok := errors.AsType[*auth.InputError](err); ok {
		server.WriteJSON(w, http.StatusBadRequest, gen.Error{Error: gen.ErrorBody{Code: "bad_request",
			Message: "The " + ie.Field + " " + ie.Msg + ".", Details: &map[string]any{"field": ie.Field}}})
		return
	}
	if rl, ok := errors.AsType[*auth.RateLimitedError](err); ok {
		w.Header().Set("Retry-After", strconv.Itoa(rl.Seconds()))
		msg := "Too many failed attempts; try again in " + strconv.Itoa(rl.Minutes()) + " minute(s)."
		if rl.Busy {
			msg = "The server is busy; try again in a moment."
		}
		server.WriteError(w, http.StatusTooManyRequests, "rate_limited", msg)
		return
	}
	for _, e := range []struct {
		err     error
		status  int
		code    string
		message string
	}{
		{auth.ErrBadCredentials, http.StatusUnauthorized, "bad_credentials", "That username and password don't match."},
		{auth.ErrWrongCurrentPassword, http.StatusBadRequest, "wrong_current_password", "The current password is not right."},
		{auth.ErrNoPassword, http.StatusForbidden, "session_required", "Change a password from a password session; proxy users have none."},
		{auth.ErrNotFound, http.StatusNotFound, "not_found", "No such object."},
		{auth.ErrInviteInvalid, http.StatusNotFound, "invite_invalid", "The invite link is not valid: it is unknown, used, revoked or expired."},
		{auth.ErrCLILoginInvalid, http.StatusNotFound, "cli_login_invalid", "The sign-in request is not valid: it is unknown, used or expired. Start it again from the CLI."},
		{auth.ErrCLILoginDenied, http.StatusForbidden, "access_denied", "The sign-in was denied in the browser."},
		{auth.ErrUsernameTaken, http.StatusConflict, "username_taken", "That username is taken."},
		{auth.ErrKeyExists, http.StatusConflict, "key_exists", "That key is already registered."},
		{auth.ErrTooManyKeys, http.StatusConflict, "too_many_keys", "Remove a key first; a user keeps at most 100."},
		{auth.ErrSelf, http.StatusConflict, "conflict", "You can't change your own role or disable yourself."},
		{auth.ErrLastAdmin, http.StatusConflict, "conflict", "The last enabled admin can't be demoted or disabled."},
		{auth.ErrTooManyTokens, http.StatusConflict, "too_many_tokens", "Revoke a token first; a user keeps at most 100."},
		{auth.ErrAdminScope, http.StatusBadRequest, "bad_request", "The admin scope is only for admins."},
		{auth.ErrAdminScopeForOthers, http.StatusBadRequest, "bad_request", "Tokens for other users can have the read or vm_control scope, not admin."},
		{auth.ErrMustChangePassword, http.StatusConflict, "must_change_password", "The user must change their temporary password first."},
		{auth.ErrForbidden, http.StatusForbidden, "forbidden", "Only admins with the stored admin role can do this."},
		{auth.ErrNameTaken, http.StatusConflict, "name_taken", "That name is taken."},
		{auth.ErrProxyGroupTaken, http.StatusConflict, "proxy_group_taken", "Another group is linked to that proxy group."},
		{auth.ErrConfigManaged, http.StatusConflict, "config_managed", "This permission set is managed in the configuration file; change it there."},
		{auth.ErrProxyRequired, http.StatusForbidden, "proxy_required", "Open this invite link signed in through the auth proxy: it links your account to your proxy identity."},
		{auth.ErrProxyBuiltin, http.StatusForbidden, "forbidden", "This proxy name belongs to an account that signs in with a password."},
		{auth.ErrProxyNameTaken, http.StatusConflict, "proxy_name_taken", "The proxy name already signs into a Tidepool account: it is linked to one, a proxy account's, or another account's username."},
		{auth.ErrAlreadyLinked, http.StatusConflict, "proxy_linked", "The account is already linked to a proxy identity; unlink it first."},
		{auth.ErrNotLinked, http.StatusConflict, "not_linked", "The account isn't linked to a proxy identity."},
		{auth.ErrProxyNameMismatch, http.StatusForbidden, "proxy_name_mismatch", "This invite is for another proxy user name than the one you are signed in to the proxy with."},
		{auth.ErrWrongPassword, http.StatusBadRequest, "wrong_password", "The account's password is not right."},
		{auth.ErrNotDisabled, http.StatusConflict, "not_disabled", "The user isn't disabled; disable them first."},
		{auth.ErrOffboarded, http.StatusConflict, "offboarded", "The user's data was already deleted."},
		{auth.ErrNotHeld, http.StatusConflict, "not_held", "The user has no offboarding hold."},
	} {
		if errors.Is(err, e.err) {
			server.WriteError(w, e.status, e.code, e.message)
			return
		}
	}
	server.WriteError(w, http.StatusInternalServerError, "internal_error", "The server failed; the request ID names it in the server log.")
}

func optional(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

func optionalTime(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	return &t
}

// userJSON is a user as the API shows it.
func userJSON(u auth.User) gen.User {
	out := gen.User{
		Id: u.ID, Username: u.Username, Role: gen.Role(u.Role), Source: gen.UserSource(u.Source),
		DisplayName: optional(u.DisplayName), Email: optional(u.Email), Uid: u.UID, Gid: u.GID,
		Disabled: u.Disabled(), DisabledAt: optionalTime(u.DisabledAt), VolumesDeleteAfter: optionalTime(u.VolumesDeleteAfter),
		MustChangePassword: u.MustChangePassword, LastSeenAt: optionalTime(u.LastSeenAt), CreatedAt: u.CreatedAt,
		ProxyName: optional(u.ProxyName), ProxyLinkedAt: optionalTime(u.ProxyLinkedAt), ProxyLinkedBy: optional(u.ProxyLinkedBy),
		HomeExcludes: list(u.HomeExcludes), LoginShell: u.LoginShell, OffboardedAt: optionalTime(u.OffboardedAt),
		OffboardHold: holdJSON(u),
	}
	if len(u.OffboardKept) > 0 {
		out.OffboardKept = &u.OffboardKept
	}
	return out
}

// holdJSON is the user's offboarding hold, nil for none.
func holdJSON(u auth.User) *gen.OffboardHold {
	if !u.Held() {
		return nil
	}
	return &gen.OffboardHold{Reason: u.HoldReason, By: optional(u.HoldBy), At: u.HoldAt}
}

func (a *api) setOffboardDate(w http.ResponseWriter, r *http.Request) {
	var body gen.OffboardDate
	if !server.DecodeJSON(w, r, MaxBody, &body) {
		return
	}
	u, err := a.svc.SetDeleteAfter(r.Context(), chi.URLParam(r, "id"), body.DeleteAfter)
	if err != nil {
		writeErr(w, err)
		return
	}
	server.WriteJSON(w, http.StatusOK, userJSON(u))
}

func (a *api) holdOffboarding(w http.ResponseWriter, r *http.Request) {
	var body gen.OffboardHoldRequest
	if !server.DecodeJSON(w, r, MaxBody, &body) {
		return
	}
	u, err := a.svc.SetHold(r.Context(), auth.FromContext(r.Context()), chi.URLParam(r, "id"), body.Reason)
	if err != nil {
		writeErr(w, err)
		return
	}
	server.WriteJSON(w, http.StatusOK, userJSON(u))
}

func (a *api) releaseOffboarding(w http.ResponseWriter, r *http.Request) {
	u, err := a.svc.ReleaseHold(r.Context(), chi.URLParam(r, "id"))
	if err != nil {
		writeErr(w, err)
		return
	}
	server.WriteJSON(w, http.StatusOK, userJSON(u))
}

// list is s, or an empty list for none.
func list(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func (a *api) signIn(w http.ResponseWriter, r *http.Request) {
	var body gen.SignInRequest
	if !server.DecodeJSON(w, r, MaxBody, &body) {
		return
	}
	u, err := a.svc.SignIn(w, r, body.Username, body.Password)
	if err != nil {
		writeErr(w, err)
		return
	}
	server.WriteJSON(w, http.StatusOK, userJSON(u))
}

func (a *api) signOut(w http.ResponseWriter, r *http.Request) {
	if err := a.svc.SignOut(w, r); err != nil {
		writeErr(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *api) me(w http.ResponseWriter, r *http.Request) {
	p := auth.FromContext(r.Context())
	u := userJSON(p.User)
	if p.GroupAdmin {
		u.AdminViaGroup = &p.GroupAdmin
	}
	server.WriteJSON(w, http.StatusOK, u)
}

func (a *api) updateMe(w http.ResponseWriter, r *http.Request) {
	var body gen.ProfileUpdate
	if !server.DecodeJSON(w, r, MaxBody, &body) {
		return
	}
	p := auth.FromContext(r.Context())
	u, err := a.svc.UpdateProfile(r.Context(), p.User.ID, auth.Profile{DisplayName: body.DisplayName, Email: body.Email,
		HomeExcludes: body.HomeExcludes, LoginShell: body.LoginShell})
	if err != nil {
		writeErr(w, err)
		return
	}
	server.WriteJSON(w, http.StatusOK, userJSON(u))
}

func (a *api) changePassword(w http.ResponseWriter, r *http.Request) {
	var body gen.PasswordChange
	if !server.DecodeJSON(w, r, MaxBody, &body) {
		return
	}
	current := ""
	if body.CurrentPassword != nil {
		current = *body.CurrentPassword
	}
	if err := a.svc.ChangePassword(w, r, current, body.NewPassword); err != nil {
		writeErr(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func keyJSON(k auth.SSHKey) gen.SSHKey {
	return gen.SSHKey{Id: k.ID, Name: optional(k.Name), Type: k.Type, Fingerprint: k.Fingerprint,
		PublicKey: k.PublicKey, CreatedAt: k.CreatedAt}
}

func (a *api) listKeys(w http.ResponseWriter, r *http.Request) {
	a.writeKeys(w, r, auth.FromContext(r.Context()).User.ID)
}

func (a *api) listUserKeys(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if _, err := a.svc.GetUser(r.Context(), id); err != nil {
		writeErr(w, err)
		return
	}
	a.writeKeys(w, r, id)
}

func (a *api) listInvites(w http.ResponseWriter, r *http.Request) {
	invites, err := a.svc.ListInvites(r.Context())
	if err != nil {
		writeErr(w, err)
		return
	}
	out := gen.InviteList{Items: make([]gen.Invite, len(invites))}
	for i, inv := range invites {
		kind, role, userID, username := inviteKind(inv.Invite)
		var problem *gen.InviteProblem
		if inv.Problem != "" {
			p := gen.InviteProblem(inv.Problem)
			problem = &p
		}
		out.Items[i] = gen.Invite{Id: inv.ID, Kind: kind, Role: role, UserId: userID, Username: username,
			ProxyName: optional(inv.ProxyName), CreatedBy: inv.CreatedBy, CreatedByName: inv.CreatedByName, CreatedAt: inv.CreatedAt,
			ExpiresAt: inv.ExpiresAt, Usable: inv.Usable, Problem: problem}
	}
	server.WriteJSON(w, http.StatusOK, out)
}

// inviteKind is an invite's kind and its role, or its account for a
// link invite, as the API shows them.
func inviteKind(inv auth.Invite) (gen.InviteKind, *gen.Role, *string, *string) {
	if inv.Link() {
		return gen.InviteKindLink, nil, &inv.UserID, &inv.Username
	}
	role := gen.Role(inv.Role)
	return gen.InviteKindRole, &role, nil, nil
}

func (a *api) unlinkProxy(w http.ResponseWriter, r *http.Request) {
	u, err := a.svc.UnlinkProxy(r.Context(), chi.URLParam(r, "id"))
	if err != nil {
		writeErr(w, err)
		return
	}
	server.WriteJSON(w, http.StatusOK, userJSON(u))
}

func (a *api) writeKeys(w http.ResponseWriter, r *http.Request, userID string) {
	keys, err := a.svc.ListKeys(r.Context(), userID)
	if err != nil {
		writeErr(w, err)
		return
	}
	out := gen.SSHKeyList{Items: make([]gen.SSHKey, len(keys))}
	for i, k := range keys {
		out.Items[i] = keyJSON(k)
	}
	server.WriteJSON(w, http.StatusOK, out)
}

func (a *api) addKey(w http.ResponseWriter, r *http.Request) {
	var body gen.SSHKeyCreate
	if !server.DecodeJSON(w, r, MaxBody, &body) {
		return
	}
	name := ""
	if body.Name != nil {
		name = *body.Name
	}
	k, err := a.svc.AddKey(r.Context(), auth.FromContext(r.Context()).User.ID, body.PublicKey, name)
	if err != nil {
		writeErr(w, err)
		return
	}
	server.WriteJSON(w, http.StatusCreated, keyJSON(k))
}

func (a *api) deleteKey(w http.ResponseWriter, r *http.Request) {
	if err := a.svc.DeleteKey(r.Context(), auth.FromContext(r.Context()).User.ID, chi.URLParam(r, "id")); err != nil {
		writeErr(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *api) deleteUserKey(w http.ResponseWriter, r *http.Request) {
	if err := a.svc.DeleteKey(r.Context(), chi.URLParam(r, "id"), chi.URLParam(r, "key_id")); err != nil {
		writeErr(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *api) revokeInvite(w http.ResponseWriter, r *http.Request) {
	if err := a.svc.RevokeInvite(r.Context(), chi.URLParam(r, "id")); err != nil {
		writeErr(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// Page sizes, PRD §13.1.
const (
	defaultLimit = 50
	maxLimit     = 200
)

func (a *api) listUsers(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit := defaultLimit
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > maxLimit {
			writeErr(w, &auth.InputError{Field: "limit", Msg: "must be a number from 1 to 200"})
			return
		}
		limit = n
	}
	after := ""
	if c := q.Get("cursor"); c != "" {
		b, err := base64.RawURLEncoding.DecodeString(c)
		if err != nil {
			writeErr(w, &auth.InputError{Field: "cursor", Msg: "is not a cursor this endpoint gave"})
			return
		}
		after = string(b)
	}
	users, err := a.svc.ListUsers(r.Context(), after, limit+1)
	if err != nil {
		writeErr(w, err)
		return
	}
	page := gen.UserPage{Items: []gen.User{}}
	for i, u := range users {
		if i == limit {
			next := base64.RawURLEncoding.EncodeToString([]byte(users[i-1].Username))
			page.NextCursor = &next
			break
		}
		page.Items = append(page.Items, userJSON(u))
	}
	server.WriteJSON(w, http.StatusOK, page)
}

func (a *api) getUser(w http.ResponseWriter, r *http.Request) {
	u, err := a.svc.GetUser(r.Context(), chi.URLParam(r, "id"))
	if err != nil {
		writeErr(w, err)
		return
	}
	server.WriteJSON(w, http.StatusOK, userJSON(u))
}

func roleText(r *gen.Role) *string {
	if r == nil {
		return nil
	}
	s := string(*r)
	return &s
}

func (a *api) createUser(w http.ResponseWriter, r *http.Request) {
	var body gen.UserCreate
	if !server.DecodeJSON(w, r, MaxBody, &body) {
		return
	}
	u, err := a.svc.CreateUser(r.Context(), auth.NewUser{Username: body.Username, Role: string(body.Role), Password: body.Password,
		Profile: auth.Profile{DisplayName: body.DisplayName, Email: body.Email}})
	if err != nil {
		writeErr(w, err)
		return
	}
	server.WriteJSON(w, http.StatusCreated, userJSON(u))
}

func (a *api) updateUser(w http.ResponseWriter, r *http.Request) {
	var body gen.UserUpdate
	if !server.DecodeJSON(w, r, MaxBody, &body) {
		return
	}
	u, err := a.svc.UpdateUser(r.Context(), auth.FromContext(r.Context()), chi.URLParam(r, "id"), auth.UserChange{
		Role: roleText(body.Role), Profile: auth.Profile{DisplayName: body.DisplayName, Email: body.Email}})
	if err != nil {
		writeErr(w, err)
		return
	}
	server.WriteJSON(w, http.StatusOK, userJSON(u))
}

func (a *api) setDisabled(w http.ResponseWriter, r *http.Request, disabled bool) {
	u, err := a.svc.SetDisabled(r.Context(), auth.FromContext(r.Context()), chi.URLParam(r, "id"), disabled)
	if err != nil {
		writeErr(w, err)
		return
	}
	server.WriteJSON(w, http.StatusOK, userJSON(u))
}

func (a *api) disableUser(w http.ResponseWriter, r *http.Request) { a.setDisabled(w, r, true) }

func (a *api) enableUser(w http.ResponseWriter, r *http.Request) { a.setDisabled(w, r, false) }

// InvitePath is the UI page an invite link opens, with the token in the
// query, which the request log never records.
const InvitePath = auth.InvitePage

// inviteURL is the link for token on server.public_url, or on the
// request's own host when that is unset.
func (a *api) inviteURL(r *http.Request, token string) string {
	return auth.InviteURL(a.cfg(), r, token)
}

func (a *api) createInvite(w http.ResponseWriter, r *http.Request) {
	var body gen.InviteCreate
	if !server.DecodeJSON(w, r, MaxBody, &body) {
		return
	}
	var ttl time.Duration
	if body.ExpiresInHours != nil {
		ttl = time.Duration(*body.ExpiresInHours) * time.Hour
		if ttl == 0 {
			ttl = -1 // refused as out of range
		}
	}
	var (
		token string
		inv   auth.Invite
		err   error
	)
	switch {
	case body.UserId != nil && body.Role != nil:
		err = &auth.InputError{Field: "role", Msg: "must be left out of a link invite"}
	case body.ProxyName != nil && body.UserId == nil:
		err = &auth.InputError{Field: "proxy_name", Msg: "is only for a link invite, with user_id"}
	case body.UserId != nil:
		name := ""
		if body.ProxyName != nil {
			name = *body.ProxyName
		}
		token, inv, err = a.svc.CreateLinkInvite(r, *body.UserId, name, ttl)
	default:
		role := ""
		if body.Role != nil {
			role = string(*body.Role)
		}
		token, inv, err = a.svc.CreateInvite(r, role, ttl)
	}
	if err != nil {
		writeErr(w, err)
		return
	}
	kind, role, userID, username := inviteKind(inv)
	server.WriteJSON(w, http.StatusCreated, gen.InviteCreated{Id: inv.ID, Kind: kind, Role: role, UserId: userID, Username: username,
		ProxyName: optional(inv.ProxyName), Token: token, Url: a.inviteURL(r, token), ExpiresAt: inv.ExpiresAt, CreatedAt: inv.CreatedAt})
}

func (a *api) acceptInvite(w http.ResponseWriter, r *http.Request) {
	var body gen.InviteAccept
	if !server.DecodeJSON(w, r, MaxBody, &body) {
		return
	}
	username, password := "", ""
	if body.Username != nil {
		username = *body.Username
	}
	if body.Password != nil {
		password = *body.Password
	}
	u, err := a.svc.AcceptInvite(w, r, body.Token, username, password)
	if err != nil {
		writeErr(w, err)
		return
	}
	server.WriteJSON(w, http.StatusCreated, userJSON(u))
}
