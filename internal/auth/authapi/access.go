package authapi

import (
	"encoding/json"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/permissions"
	"github.com/josegonzalez/tidepool/internal/server"
)

// MaxPermissionSetBody caps a permission set's request body, whose
// document can hold long lists.
const MaxPermissionSetBody = 256 << 10

// mountAccess adds the token, group and permission set routes. The
// rules in auth.DefaultRules decide who may use them; the admin and
// session checks here are a second line.
func (a *api) mountAccess(r chi.Router) {
	r.Get("/api/me/access", a.myAccess)
	r.Get("/api/me/tokens", a.listMyTokens)
	r.With(auth.RequireSession).Post("/api/me/tokens", a.createMyToken)
	r.Delete("/api/me/tokens/{id}", a.revokeMyToken)

	r.Group(func(r chi.Router) {
		r.Use(auth.RequireAdmin)
		r.Get("/api/users/{id}/access", a.userAccess)
		r.Get("/api/users/{id}/tokens", a.listUserTokens)
		r.With(auth.RequireSession).Post("/api/users/{id}/tokens", a.createUserToken)
		r.Delete("/api/users/{id}/tokens/{token_id}", a.revokeUserToken)
		r.Put("/api/users/{id}/permission-sets/{set_id}", a.assign(auth.SubjectUser, true))
		r.Delete("/api/users/{id}/permission-sets/{set_id}", a.assign(auth.SubjectUser, false))

		r.Get("/api/admin/groups", a.listGroups)
		r.Post("/api/admin/groups", a.createGroup)
		r.Get("/api/admin/groups/{id}", a.getGroup)
		r.Patch("/api/admin/groups/{id}", a.updateGroup)
		r.Delete("/api/admin/groups/{id}", a.deleteGroup)
		r.Put("/api/admin/groups/{id}/members/{user_id}", a.member(true))
		r.Delete("/api/admin/groups/{id}/members/{user_id}", a.member(false))
		r.Put("/api/admin/groups/{id}/permission-sets/{set_id}", a.assign(auth.SubjectGroup, true))
		r.Delete("/api/admin/groups/{id}/permission-sets/{set_id}", a.assign(auth.SubjectGroup, false))

		r.Get("/api/admin/permission-sets", a.listPermissionSets)
		r.Post("/api/admin/permission-sets", a.createPermissionSet)
		r.Get("/api/admin/permission-sets/{id}", a.getPermissionSet)
		r.Patch("/api/admin/permission-sets/{id}", a.updatePermissionSet)
		r.Delete("/api/admin/permission-sets/{id}", a.deletePermissionSet)
	})
}

func noContent(w http.ResponseWriter, err error) {
	if err != nil {
		writeErr(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func tokenJSON(t auth.Token) gen.Token {
	servers := t.Servers
	if servers == nil {
		servers = []string{}
	}
	return gen.Token{Id: t.ID, UserId: t.UserID, Name: t.Name, Prefix: t.Prefix, Scope: gen.TokenScope(t.Scope),
		Servers: servers, CreatedBy: t.CreatedBy, CreatedVia: gen.TokenCreatedVia(t.CreatedVia), CreatedAt: t.CreatedAt,
		ExpiresAt:  t.ExpiresAt,
		LastUsedAt: optionalTime(t.LastUsedAt)}
}

func (a *api) writeTokens(w http.ResponseWriter, r *http.Request, userID string) {
	tokens, err := a.svc.ListTokens(r.Context(), userID)
	if err != nil {
		writeErr(w, err)
		return
	}
	out := gen.TokenList{Items: make([]gen.Token, len(tokens))}
	for i, t := range tokens {
		out.Items[i] = tokenJSON(t)
	}
	server.WriteJSON(w, http.StatusOK, out)
}

func (a *api) listMyTokens(w http.ResponseWriter, r *http.Request) {
	a.writeTokens(w, r, auth.FromContext(r.Context()).User.ID)
}

func (a *api) listUserTokens(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if _, err := a.svc.GetUser(r.Context(), id); err != nil {
		writeErr(w, err)
		return
	}
	a.writeTokens(w, r, id)
}

func (a *api) createToken(w http.ResponseWriter, r *http.Request, ownerID string) {
	var body gen.TokenCreate
	if !server.DecodeJSON(w, r, MaxBody, &body) {
		return
	}
	in := auth.NewToken{Name: body.Name, Scope: string(body.Scope)}
	if body.Servers != nil {
		in.Servers = *body.Servers
	}
	switch {
	case body.ExpiresAt != nil && body.ExpiresInDays != nil:
		writeErr(w, &auth.InputError{Field: "expires_at", Msg: "and expires_in_days can't both be sent"})
		return
	case body.ExpiresAt != nil:
		in.ExpiresAt = *body.ExpiresAt
	case body.ExpiresInDays != nil:
		if *body.ExpiresInDays < 1 || *body.ExpiresInDays > 365 {
			writeErr(w, &auth.InputError{Field: "expires_in_days", Msg: "must be from 1 to 365"})
			return
		}
		in.ExpiresAt = a.svc.Now().Add(time.Duration(*body.ExpiresInDays) * 24 * time.Hour)
	default:
		writeErr(w, &auth.InputError{Field: "expires_at", Msg: "or expires_in_days is required: tokens must expire"})
		return
	}
	value, t, err := a.svc.CreateToken(r.Context(), auth.FromContext(r.Context()), ownerID, in)
	if err != nil {
		writeErr(w, err)
		return
	}
	server.WriteJSON(w, http.StatusCreated, gen.TokenCreated{Token: tokenJSON(t), Value: value})
}

func (a *api) createMyToken(w http.ResponseWriter, r *http.Request) {
	a.createToken(w, r, auth.FromContext(r.Context()).User.ID)
}

func (a *api) createUserToken(w http.ResponseWriter, r *http.Request) {
	a.createToken(w, r, chi.URLParam(r, "id"))
}

func (a *api) revokeMyToken(w http.ResponseWriter, r *http.Request) {
	noContent(w, a.svc.RevokeToken(r.Context(), auth.FromContext(r.Context()).User.ID, chi.URLParam(r, "id")))
}

func (a *api) revokeUserToken(w http.ResponseWriter, r *http.Request) {
	noContent(w, a.svc.RevokeToken(r.Context(), chi.URLParam(r, "id"), chi.URLParam(r, "token_id")))
}

// permissionsJSON converts a document to the API's model, which has the
// same JSON form.
func permissionsJSON(p permissions.Permissions) gen.Permissions {
	var out gen.Permissions
	b, _ := json.Marshal(p.Normalize())
	_ = json.Unmarshal(b, &out)
	return out
}

func permSetJSON(ps auth.PermissionSet) gen.PermissionSet {
	out := gen.PermissionSet{Id: ps.ID, Name: ps.Name, Description: optional(ps.Description),
		Permissions: permissionsJSON(ps.Permissions), Source: gen.PermissionSetSource(ps.Source), ReadOnly: ps.ReadOnly(),
		CreatedAt: optionalTime(ps.CreatedAt), UpdatedAt: optionalTime(ps.UpdatedAt)}
	if ps.HiddenByConfig {
		out.HiddenByConfig = &ps.HiddenByConfig
	}
	out.Templates, out.HostProfiles = templateRefsJSON(ps.Templates), templateRefsJSON(ps.HostProfiles)
	return out
}

// templateRefsJSON is a set's templates, or nil for none.
func templateRefsJSON(refs []auth.TemplateRef) *[]gen.TemplateRef {
	if len(refs) == 0 {
		return nil
	}
	out := make([]gen.TemplateRef, len(refs))
	for i, r := range refs {
		out[i] = gen.TemplateRef{Id: optional(r.ID), Name: optional(r.Name)}
	}
	return &out
}

func accessJSON(acc auth.Access) gen.Access {
	out := gen.Access{Permissions: permissionsJSON(acc.Permissions), Templates: templateRefsJSON(acc.Templates),
		HostProfiles: templateRefsJSON(acc.HostProfiles)}
	out.Groups = make([]struct {
		Id     string           `json:"id"`
		Name   string           `json:"name"`
		Source gen.MemberSource `json:"source"`
	}, len(acc.Groups))
	for i, g := range acc.Groups {
		out.Groups[i].Id, out.Groups[i].Name, out.Groups[i].Source = g.GroupID, g.GroupName, gen.MemberSource(g.Source)
	}
	out.PermissionSets = make([]struct {
		GroupId       *string                     `json:"group_id,omitempty"`
		GroupName     *string                     `json:"group_name,omitempty"`
		PermissionSet gen.PermissionSet           `json:"permission_set"`
		Via           gen.AccessPermissionSetsVia `json:"via"`
	}, len(acc.Sets))
	for i, s := range acc.Sets {
		e := &out.PermissionSets[i]
		e.PermissionSet, e.Via = permSetJSON(s.Set), gen.AccessPermissionSetsVia(s.Via)
		e.GroupId, e.GroupName = optional(s.GroupID), optional(s.GroupName)
	}
	return out
}

func (a *api) writeAccess(w http.ResponseWriter, r *http.Request, userID string) {
	acc, err := a.svc.UserAccess(r.Context(), userID)
	if err != nil {
		writeErr(w, err)
		return
	}
	server.WriteJSON(w, http.StatusOK, accessJSON(acc))
}

func (a *api) myAccess(w http.ResponseWriter, r *http.Request) {
	a.writeAccess(w, r, auth.FromContext(r.Context()).User.ID)
}

func (a *api) userAccess(w http.ResponseWriter, r *http.Request) {
	a.writeAccess(w, r, chi.URLParam(r, "id"))
}

func (a *api) assign(kind string, assigned bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		noContent(w, a.svc.SetAssigned(r.Context(), kind, chi.URLParam(r, "id"), chi.URLParam(r, "set_id"), assigned))
	}
}

func groupJSON(g auth.Group) gen.Group {
	return gen.Group{Id: g.ID, Name: g.Name, Description: optional(g.Description), ProxyGroup: optional(g.ProxyGroup),
		MemberCount: g.MemberCount, CreatedAt: g.CreatedAt}
}

func (a *api) listGroups(w http.ResponseWriter, r *http.Request) {
	groups, err := a.svc.ListGroups(r.Context())
	if err != nil {
		writeErr(w, err)
		return
	}
	out := gen.GroupList{Items: make([]gen.Group, len(groups))}
	for i, g := range groups {
		out.Items[i] = groupJSON(g)
	}
	server.WriteJSON(w, http.StatusOK, out)
}

func (a *api) getGroup(w http.ResponseWriter, r *http.Request) {
	d, err := a.svc.GetGroup(r.Context(), chi.URLParam(r, "id"))
	if err != nil {
		writeErr(w, err)
		return
	}
	out := gen.GroupDetail{Group: groupJSON(d.Group), Members: make([]gen.GroupMember, len(d.Members)),
		PermissionSets: make([]gen.PermissionSet, len(d.Sets))}
	for i, m := range d.Members {
		out.Members[i] = gen.GroupMember{UserId: m.UserID, Username: m.Username, Source: gen.MemberSource(m.Source), AddedAt: m.AddedAt}
	}
	for i, s := range d.Sets {
		out.PermissionSets[i] = permSetJSON(s)
	}
	server.WriteJSON(w, http.StatusOK, out)
}

func (a *api) createGroup(w http.ResponseWriter, r *http.Request) {
	var body gen.GroupCreate
	if !server.DecodeJSON(w, r, MaxBody, &body) {
		return
	}
	g, err := a.svc.CreateGroup(r.Context(), auth.GroupInput{Name: &body.Name, Description: body.Description, ProxyGroup: body.ProxyGroup})
	if err != nil {
		writeErr(w, err)
		return
	}
	server.WriteJSON(w, http.StatusCreated, groupJSON(g))
}

func (a *api) updateGroup(w http.ResponseWriter, r *http.Request) {
	var body gen.GroupUpdate
	if !server.DecodeJSON(w, r, MaxBody, &body) {
		return
	}
	g, err := a.svc.UpdateGroup(r.Context(), chi.URLParam(r, "id"),
		auth.GroupInput{Name: body.Name, Description: body.Description, ProxyGroup: body.ProxyGroup})
	if err != nil {
		writeErr(w, err)
		return
	}
	server.WriteJSON(w, http.StatusOK, groupJSON(g))
}

func (a *api) deleteGroup(w http.ResponseWriter, r *http.Request) {
	noContent(w, a.svc.DeleteGroup(r.Context(), chi.URLParam(r, "id")))
}

func (a *api) member(add bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		noContent(w, a.svc.SetMember(r.Context(), chi.URLParam(r, "id"), chi.URLParam(r, "user_id"), add))
	}
}

func (a *api) listPermissionSets(w http.ResponseWriter, r *http.Request) {
	sets, err := a.svc.ListPermissionSets(r.Context())
	if err != nil {
		writeErr(w, err)
		return
	}
	out := gen.PermissionSetList{Items: make([]gen.PermissionSet, len(sets))}
	for i, s := range sets {
		out.Items[i] = permSetJSON(s)
	}
	server.WriteJSON(w, http.StatusOK, out)
}

func (a *api) getPermissionSet(w http.ResponseWriter, r *http.Request) {
	ps, err := a.svc.GetPermissionSet(r.Context(), chi.URLParam(r, "id"))
	if err != nil {
		writeErr(w, err)
		return
	}
	server.WriteJSON(w, http.StatusOK, permSetJSON(ps))
}

// permSetBody is a permission set request: the generated model's fields,
// with the document decoded as the permissions package's type.
type permSetBody struct {
	Name        *string                  `json:"name"`
	Description *string                  `json:"description"`
	Permissions *permissions.Permissions `json:"permissions"`
}

func (a *api) createPermissionSet(w http.ResponseWriter, r *http.Request) {
	var body permSetBody
	if !server.DecodeJSON(w, r, MaxPermissionSetBody, &body) {
		return
	}
	ps, err := a.svc.CreatePermissionSet(r.Context(), auth.PermissionSetInput(body))
	if err != nil {
		writeErr(w, err)
		return
	}
	server.WriteJSON(w, http.StatusCreated, permSetJSON(ps))
}

func (a *api) updatePermissionSet(w http.ResponseWriter, r *http.Request) {
	var body permSetBody
	if !server.DecodeJSON(w, r, MaxPermissionSetBody, &body) {
		return
	}
	ps, err := a.svc.UpdatePermissionSet(r.Context(), chi.URLParam(r, "id"), auth.PermissionSetInput(body))
	if err != nil {
		writeErr(w, err)
		return
	}
	server.WriteJSON(w, http.StatusOK, permSetJSON(ps))
}

func (a *api) deletePermissionSet(w http.ResponseWriter, r *http.Request) {
	noContent(w, a.svc.DeletePermissionSet(r.Context(), chi.URLParam(r, "id")))
}
