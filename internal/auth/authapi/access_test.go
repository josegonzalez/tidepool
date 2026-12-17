package authapi

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/permissions"
)

// developer creates a developer and returns a client signed in as them,
// password changed, and their id.
func (h *harness) developer(a *client, name string) (*client, string) {
	h.t.Helper()
	var u gen.User
	a.expect(http.MethodPost, "/api/users", `{"username":"`+name+`","role":"developer","password":"`+password+`"}`,
		http.StatusCreated).JSON(h.t, &u)
	d := h.client()
	d.expect(http.MethodPost, "/api/session", `{"username":"`+name+`","password":"`+password+`"}`, http.StatusOK)
	d.expect(http.MethodPost, "/api/me/password", `{"new_password":"`+name+`'s own password!"}`, http.StatusNoContent)
	return d, u.Id
}

// token creates a token through c and returns a client that sends it.
func (h *harness) token(c *client, path, body string) (*client, gen.TokenCreated) {
	h.t.Helper()
	var tc gen.TokenCreated
	c.expect(http.MethodPost, path, body, http.StatusCreated).JSON(h.t, &tc)
	t := h.client()
	t.bearer = tc.Value
	return t, tc
}

func TestTokens(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	a := h.admin()
	d, devID := h.developer(a, "vera")

	// Creating needs an expiry, a valid scope and a name.
	for _, body := range []string{
		`{"name":"cli","scope":"read"}`,
		`{"name":"cli","scope":"read","expires_in_days":0}`,
		`{"name":"cli","scope":"read","expires_in_days":30,"expires_at":"2027-01-01T00:00:00Z"}`,
		`{"name":"cli","scope":"read","expires_at":"2020-01-01T00:00:00Z"}`,
		`{"name":"cli","scope":"read","expires_at":"2028-01-01T00:00:00Z"}`,
		`{"name":"","scope":"read","expires_in_days":1}`,
		`{"name":"cli","scope":"root","expires_in_days":1}`,
		`{"name":"cli","scope":"read","expires_in_days":1,"servers":["bad id!"]}`,
		`{"name":"cli","scope":"admin","expires_in_days":1}`,
	} {
		d.expect(http.MethodPost, "/api/me/tokens", body, http.StatusBadRequest)
	}
	a.expect(http.MethodPost, "/api/me/tokens", `{"name":"x","scope":"admin","expires_in_days":1,"servers":["s1"]}`, http.StatusBadRequest)

	rt, created := h.token(d, "/api/me/tokens", `{"name":"laptop","scope":"read","expires_in_days":30,"servers":["s2","s1","s1"]}`)
	tok := created.Token
	if !strings.HasPrefix(created.Value, "tp_") || len(created.Value) != 51 || !strings.HasPrefix(created.Value, tok.Prefix) ||
		tok.Scope != gen.TokenScopeRead || tok.UserId != devID || tok.CreatedBy != devID ||
		!tok.ExpiresAt.Equal(start.Add(30*24*time.Hour)) || fmt.Sprint(tok.Servers) != "[s1 s2]" || tok.LastUsedAt != nil {
		t.Errorf("created = %+v", created)
	}

	// The token signs requests in as the user, within its scope.
	var me gen.User
	rt.expect(http.MethodGet, "/api/me", "", http.StatusOK).JSON(t, &me)
	if me.Username != "vera" {
		t.Errorf("me = %+v", me)
	}
	if code(t, rt.expect(http.MethodPost, "/api/me/keys", `{"public_key":"x"}`, http.StatusForbidden)) != "session_required" {
		t.Error("a token added a key")
	}
	if code(t, rt.expect(http.MethodPost, "/api/me/tokens", `{"name":"n","scope":"read","expires_in_days":1}`, http.StatusForbidden)) != "session_required" {
		t.Error("a token made a token")
	}
	var list gen.TokenList
	d.expect(http.MethodGet, "/api/me/tokens", "", http.StatusOK).JSON(t, &list)
	if len(list.Items) != 1 || list.Items[0].LastUsedAt == nil {
		t.Errorf("tokens = %+v", list)
	}
	// The value is never shown again.
	if strings.Contains(string(d.expect(http.MethodGet, "/api/me/tokens", "", http.StatusOK).Body), created.Value) {
		t.Error("the list shows the value")
	}

	// An unknown or revoked token is refused; another bearer value is
	// ignored.
	bad := h.client()
	bad.bearer = "tp_" + strings.Repeat("0", 48)
	if code(t, bad.expect(http.MethodGet, "/api/me", "", http.StatusUnauthorized)) != "unauthorized" {
		t.Error("unknown token")
	}
	bad.bearer = "eyJhbGciOi.jwt"
	bad.expect(http.MethodGet, "/api/me", "", http.StatusUnauthorized)

	// Admin scope: admins only, and needed for admin routes.
	art, _ := h.token(a, "/api/me/tokens", `{"name":"ops","scope":"admin","expires_in_days":7}`)
	art.expect(http.MethodGet, "/api/users", "", http.StatusOK)
	art.expect(http.MethodGet, "/api/admin/audit", "", http.StatusOK)
	if code(t, art.expect(http.MethodPost, "/api/users/"+devID+"/disable", "", http.StatusForbidden)) != "session_required" {
		t.Error("an admin token managed users")
	}
	vt, _ := h.token(a, "/api/me/tokens", `{"name":"vm","scope":"vm_control","expires_in_days":7}`)
	if code(t, vt.expect(http.MethodGet, "/api/users", "", http.StatusForbidden)) != "insufficient_scope" {
		t.Error("a vm_control token read users")
	}
	vt.expect(http.MethodGet, "/api/me", "", http.StatusOK)

	// Admins make tokens for others, capped by that user's role.
	a.expect(http.MethodPost, "/api/users/"+devID+"/tokens", `{"name":"x","scope":"admin","expires_in_days":1}`, http.StatusBadRequest)
	ot, made := h.token(a, "/api/users/"+devID+"/tokens", `{"name":"ci","scope":"vm_control","expires_at":"2027-01-01T00:00:00Z"}`)
	var me2 gen.User
	ot.expect(http.MethodGet, "/api/me", "", http.StatusOK).JSON(t, &me2)
	if me2.Id != devID || made.Token.UserId != devID || made.Token.CreatedBy == devID {
		t.Errorf("token for vera = %+v acts as %+v", made.Token, me2)
	}
	art.expect(http.MethodPost, "/api/users/"+devID+"/tokens", `{"name":"x","scope":"read","expires_in_days":1}`, http.StatusForbidden)
	a.expect(http.MethodPost, "/api/users/nope/tokens", `{"name":"x","scope":"read","expires_in_days":1}`, http.StatusNotFound)
	a.expect(http.MethodGet, "/api/users/"+devID+"/tokens", "", http.StatusOK).JSON(t, &list)
	if len(list.Items) != 2 {
		t.Errorf("vera's tokens = %+v", list)
	}
	a.expect(http.MethodGet, "/api/users/nope/tokens", "", http.StatusNotFound)
	d.expect(http.MethodGet, "/api/users/"+devID+"/tokens", "", http.StatusForbidden)

	// Revoking: a token may revoke the user's tokens, itself included;
	// admins revoke anyone's.
	art.expect(http.MethodDelete, "/api/users/"+devID+"/tokens/"+made.Token.Id, "", http.StatusNoContent)
	ot.expect(http.MethodGet, "/api/me", "", http.StatusUnauthorized)
	a.expect(http.MethodDelete, "/api/users/"+devID+"/tokens/"+made.Token.Id, "", http.StatusNotFound)
	rt.expect(http.MethodDelete, "/api/me/tokens/"+tok.Id, "", http.StatusNoContent)
	rt.expect(http.MethodGet, "/api/me", "", http.StatusUnauthorized)
	d.expect(http.MethodDelete, "/api/me/tokens/"+tok.Id, "", http.StatusNotFound)

	// Tokens expire.
	h.clock.Advance(8 * 24 * time.Hour)
	art.expect(http.MethodGet, "/api/me", "", http.StatusUnauthorized)
}

func TestTokensEndWithTheAccount(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	a := h.admin()
	ops, opsID := h.developer(a, "ops")
	a.expect(http.MethodPatch, "/api/users/"+opsID, `{"role":"admin"}`, http.StatusOK)
	adm, _ := h.token(ops, "/api/me/tokens", `{"name":"a","scope":"admin","expires_in_days":3}`)
	rd, _ := h.token(ops, "/api/me/tokens", `{"name":"r","scope":"read","expires_in_days":3}`)
	adm.expect(http.MethodGet, "/api/users", "", http.StatusOK)

	// Tokens an admin made for others: never admin, never for a user who
	// must still change their password, and gone with the admin's role.
	_, veraID := h.developer(a, "vera")
	var fresh gen.User
	a.expect(http.MethodPost, "/api/users", `{"username":"newbie","role":"developer","password":"`+password+`"}`, http.StatusCreated).JSON(t, &fresh)
	if code(t, ops.expect(http.MethodPost, "/api/users/"+fresh.Id+"/tokens", `{"name":"n","scope":"read","expires_in_days":3}`,
		http.StatusConflict)) != "must_change_password" {
		t.Error("a token for a user with a temporary password")
	}
	ops.expect(http.MethodPost, "/api/users/"+veraID+"/tokens", `{"name":"n","scope":"admin","expires_in_days":3}`, http.StatusBadRequest)
	forVera, _ := h.token(ops, "/api/users/"+veraID+"/tokens", `{"name":"ci","scope":"vm_control","expires_in_days":3}`)
	forVera2, _ := h.token(ops, "/api/users/"+veraID+"/tokens", `{"name":"ci2","scope":"read","expires_in_days":3}`)
	forOpsByAdmin, _ := h.token(a, "/api/users/"+opsID+"/tokens", `{"name":"by-ada","scope":"read","expires_in_days":3}`)
	forVera.expect(http.MethodGet, "/api/me", "", http.StatusOK)

	// Demotion revokes the admin's admin-scope tokens and the tokens they
	// made for others, but not tokens others made for them.
	a.expect(http.MethodPatch, "/api/users/"+opsID, `{"role":"developer"}`, http.StatusOK)
	adm.expect(http.MethodGet, "/api/me", "", http.StatusUnauthorized)
	forVera.expect(http.MethodGet, "/api/me", "", http.StatusUnauthorized)
	forVera2.expect(http.MethodGet, "/api/me", "", http.StatusUnauthorized)
	rd.expect(http.MethodGet, "/api/me", "", http.StatusOK)
	forOpsByAdmin.expect(http.MethodGet, "/api/me", "", http.StatusOK)

	// Disabling revokes every token of the user, and those an admin made
	// for others.
	a.expect(http.MethodPatch, "/api/users/"+opsID, `{"role":"admin"}`, http.StatusOK)
	ops.expect(http.MethodPost, "/api/session", `{"username":"ops","password":"ops's own password!"}`, http.StatusOK)
	again, _ := h.token(ops, "/api/users/"+veraID+"/tokens", `{"name":"ci3","scope":"read","expires_in_days":3}`)
	a.expect(http.MethodPost, "/api/users/"+opsID+"/disable", "", http.StatusOK)
	rd.expect(http.MethodGet, "/api/me", "", http.StatusUnauthorized)
	forOpsByAdmin.expect(http.MethodGet, "/api/me", "", http.StatusUnauthorized)
	again.expect(http.MethodGet, "/api/me", "", http.StatusUnauthorized)
	var list gen.TokenList
	a.expect(http.MethodGet, "/api/users/"+opsID+"/tokens", "", http.StatusOK).JSON(t, &list)
	if len(list.Items) != 0 {
		t.Errorf("tokens = %+v", list)
	}
	a.expect(http.MethodPost, "/api/users/"+opsID+"/tokens", `{"name":"r","scope":"read","expires_in_days":3}`, http.StatusNotFound)

	var entries struct {
		Items []struct {
			Details map[string]any `json:"details"`
		} `json:"items"`
	}
	a.expect(http.MethodGet, "/api/admin/audit?q=action:token.revoke&limit=200", "", http.StatusOK).JSON(t, &entries)
	reasons := map[string]int{}
	for _, e := range entries.Items {
		r, _ := e.Details["reason"].(string)
		reasons[r]++
	}
	if reasons["demoted"] != 1 || reasons["creator demoted"] != 2 || reasons["disabled"] != 2 || reasons["creator disabled"] != 1 {
		t.Errorf("revoke reasons = %v", reasons)
	}
}

func TestTooManyTokens(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	a := h.admin()
	for i := range 100 {
		a.expect(http.MethodPost, "/api/me/tokens", fmt.Sprintf(`{"name":"t%d","scope":"read","expires_in_days":1}`, i), http.StatusCreated)
	}
	if code(t, a.expect(http.MethodPost, "/api/me/tokens", `{"name":"one more","scope":"read","expires_in_days":1}`, http.StatusConflict)) != "too_many_tokens" {
		t.Error("code")
	}
}

func TestPermissionSetsAPI(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	a := h.admin()
	d, devID := h.developer(a, "vera")

	var list gen.PermissionSetList
	a.expect(http.MethodGet, "/api/admin/permission-sets", "", http.StatusOK).JSON(t, &list)
	if len(list.Items) != 3 || list.Items[0].Name != "co-owner" || list.Items[0].Source != gen.PermissionSetSourceDatabase ||
		list.Items[0].CreatedAt == nil {
		t.Fatalf("seeded sets = %+v", list)
	}
	d.expect(http.MethodGet, "/api/admin/permission-sets", "", http.StatusForbidden)

	var ps gen.PermissionSet
	a.expect(http.MethodPost, "/api/admin/permission-sets", `{"name":"Operators","description":"ops","permissions":{"templates":["go","*"],
		"server":["stop","connect"],"break_glass":true,"recordings":{"watch":"all"}}}`, http.StatusCreated).JSON(t, &ps)
	if ps.Name != "Operators" || ps.ReadOnly || ps.Permissions.Templates == nil || fmt.Sprint(*ps.Permissions.Templates) != "[*]" ||
		fmt.Sprint(*ps.Permissions.Server) != "[connect stop]" {
		t.Errorf("created = %+v", ps)
	}
	if code(t, a.expect(http.MethodPost, "/api/admin/permission-sets", `{"name":"operators"}`, http.StatusConflict)) != "name_taken" {
		t.Error("taken")
	}
	resp := a.expect(http.MethodPost, "/api/admin/permission-sets", `{"name":"x","permissions":{"server":["fly"]}}`, http.StatusBadRequest)
	if !strings.Contains(string(resp.Body), `permissions.server[0]`) {
		t.Errorf("body = %s", resp.Body)
	}
	a.expect(http.MethodPost, "/api/admin/permission-sets", `{"name":" bad"}`, http.StatusBadRequest)
	a.expect(http.MethodPost, "/api/admin/permission-sets", `{}`, http.StatusBadRequest)
	a.expect(http.MethodPost, "/api/admin/permission-sets", `{"name":"x","permissions":{"bogus":true}}`, http.StatusBadRequest)

	a.expect(http.MethodGet, "/api/admin/permission-sets/"+ps.Id, "", http.StatusOK)
	a.expect(http.MethodGet, "/api/admin/permission-sets/nope", "", http.StatusNotFound)
	var up gen.PermissionSet
	a.expect(http.MethodPatch, "/api/admin/permission-sets/"+ps.Id, `{"description":"","permissions":{"host_shell":true}}`, http.StatusOK).JSON(t, &up)
	if up.Description != nil || up.Permissions.HostShell == nil || up.Permissions.Templates != nil {
		t.Errorf("updated = %+v", up)
	}
	a.expect(http.MethodPatch, "/api/admin/permission-sets/"+ps.Id, `{"permissions":{"host_shell":true}}`, http.StatusOK)
	a.expect(http.MethodPatch, "/api/admin/permission-sets/"+ps.Id, `{"name":"viewer"}`, http.StatusConflict)
	a.expect(http.MethodPatch, "/api/admin/permission-sets/nope", `{"name":"y"}`, http.StatusNotFound)

	// Assignments, to a user and to a group.
	a.expect(http.MethodPut, "/api/users/"+devID+"/permission-sets/"+ps.Id, "", http.StatusNoContent)
	a.expect(http.MethodPut, "/api/users/"+devID+"/permission-sets/"+ps.Id, "", http.StatusNoContent)
	a.expect(http.MethodPut, "/api/users/"+devID+"/permission-sets/nope", "", http.StatusNotFound)
	a.expect(http.MethodPut, "/api/users/nope/permission-sets/"+ps.Id, "", http.StatusNotFound)
	var acc gen.Access
	d.expect(http.MethodGet, "/api/me/access", "", http.StatusOK).JSON(t, &acc)
	if len(acc.PermissionSets) != 1 || acc.PermissionSets[0].Via != gen.AccessViaUser || acc.Permissions.HostShell == nil {
		t.Errorf("access = %+v", acc)
	}

	// Configuration sets are read-only and win by name.
	h.cfg.PermissionSets = config.PermissionSets{{Name: "operators", Permissions: permissions.Permissions{PortForwarding: true}}}
	a.expect(http.MethodGet, "/api/admin/permission-sets", "", http.StatusOK).JSON(t, &list)
	if len(list.Items) != 5 || list.Items[0].Source != gen.PermissionSetSourceConfig || list.Items[0].Id != "config:operators" {
		t.Fatalf("with config = %+v", list)
	}
	var hidden gen.PermissionSet
	a.expect(http.MethodGet, "/api/admin/permission-sets/"+ps.Id, "", http.StatusOK).JSON(t, &hidden)
	if hidden.HiddenByConfig == nil || !hidden.ReadOnly {
		t.Errorf("hidden = %+v", hidden)
	}
	acc = gen.Access{}
	d.expect(http.MethodGet, "/api/me/access", "", http.StatusOK).JSON(t, &acc)
	if acc.Permissions.PortForwarding == nil || acc.Permissions.HostShell != nil {
		t.Errorf("config wins: %+v", acc.Permissions)
	}
	for _, id := range []string{ps.Id, "config:operators"} {
		if code(t, a.expect(http.MethodPatch, "/api/admin/permission-sets/"+id, `{"description":"z"}`, http.StatusConflict)) != "config_managed" {
			t.Errorf("patched %s", id)
		}
	}
	a.expect(http.MethodDelete, "/api/admin/permission-sets/config:operators", "", http.StatusConflict)
	a.expect(http.MethodPost, "/api/admin/permission-sets", `{"name":"OPERATORS"}`, http.StatusConflict)
	a.expect(http.MethodGet, "/api/admin/permission-sets/config:operators", "", http.StatusOK)
	a.expect(http.MethodGet, "/api/admin/permission-sets/config:nobody", "", http.StatusNotFound)
	a.expect(http.MethodPut, "/api/users/"+devID+"/permission-sets/config:operators", "", http.StatusNoContent)
	h.cfg.PermissionSets = nil
	// A set gone from the file can still be taken away.
	a.expect(http.MethodDelete, "/api/users/"+devID+"/permission-sets/config:operators", "", http.StatusNoContent)

	a.expect(http.MethodDelete, "/api/users/"+devID+"/permission-sets/"+ps.Id, "", http.StatusNoContent)
	a.expect(http.MethodDelete, "/api/users/"+devID+"/permission-sets/"+ps.Id, "", http.StatusNotFound)
	a.expect(http.MethodDelete, "/api/admin/permission-sets/"+ps.Id, "", http.StatusNoContent)
	a.expect(http.MethodDelete, "/api/admin/permission-sets/"+ps.Id, "", http.StatusNotFound)
}

func TestGroupsAPI(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	a := h.admin()
	d, devID := h.developer(a, "vera")

	var g gen.Group
	a.expect(http.MethodPost, "/api/admin/groups", `{"name":"Platform","description":"the platform team","proxy_group":"platform"}`,
		http.StatusCreated).JSON(t, &g)
	if g.Name != "Platform" || g.ProxyGroup == nil || *g.ProxyGroup != "platform" || g.MemberCount != 0 {
		t.Errorf("group = %+v", g)
	}
	if code(t, a.expect(http.MethodPost, "/api/admin/groups", `{"name":"platform"}`, http.StatusConflict)) != "name_taken" {
		t.Error("name taken")
	}
	if code(t, a.expect(http.MethodPost, "/api/admin/groups", `{"name":"other","proxy_group":"platform"}`, http.StatusConflict)) != "proxy_group_taken" {
		t.Error("proxy group taken")
	}
	a.expect(http.MethodPost, "/api/admin/groups", `{"name":"x","proxy_group":"a,b"}`, http.StatusBadRequest)
	a.expect(http.MethodPost, "/api/admin/groups", `{"name":""}`, http.StatusBadRequest)
	d.expect(http.MethodPost, "/api/admin/groups", `{"name":"mine"}`, http.StatusForbidden)

	a.expect(http.MethodPut, "/api/admin/groups/"+g.Id+"/members/"+devID, "", http.StatusNoContent)
	a.expect(http.MethodPut, "/api/admin/groups/"+g.Id+"/members/"+devID, "", http.StatusNoContent)
	a.expect(http.MethodPut, "/api/admin/groups/"+g.Id+"/members/nope", "", http.StatusNotFound)
	a.expect(http.MethodPut, "/api/admin/groups/nope/members/"+devID, "", http.StatusNotFound)
	a.expect(http.MethodPut, "/api/admin/groups/"+g.Id+"/permission-sets/ps-user", "", http.StatusNoContent)

	var detail gen.GroupDetail
	a.expect(http.MethodGet, "/api/admin/groups/"+g.Id, "", http.StatusOK).JSON(t, &detail)
	if len(detail.Members) != 1 || detail.Members[0].Source != gen.MemberSourceLocal || len(detail.PermissionSets) != 1 ||
		detail.Group.MemberCount != 1 {
		t.Errorf("detail = %+v", detail)
	}
	var acc gen.Access
	a.expect(http.MethodGet, "/api/users/"+devID+"/access", "", http.StatusOK).JSON(t, &acc)
	if len(acc.Groups) != 1 || len(acc.PermissionSets) != 1 || acc.PermissionSets[0].Via != gen.AccessViaGroup ||
		acc.PermissionSets[0].GroupName == nil || acc.Permissions.Server == nil {
		t.Errorf("access = %+v", acc)
	}
	a.expect(http.MethodGet, "/api/users/nope/access", "", http.StatusNotFound)

	var list gen.GroupList
	a.expect(http.MethodGet, "/api/admin/groups", "", http.StatusOK).JSON(t, &list)
	if len(list.Items) != 1 {
		t.Errorf("groups = %+v", list)
	}
	var up gen.Group
	a.expect(http.MethodPatch, "/api/admin/groups/"+g.Id, `{"proxy_group":"","description":""}`, http.StatusOK).JSON(t, &up)
	if up.ProxyGroup != nil || up.Description != nil || up.MemberCount != 1 {
		t.Errorf("updated = %+v", up)
	}
	a.expect(http.MethodPatch, "/api/admin/groups/"+g.Id, `{"proxy_group":""}`, http.StatusOK)
	a.expect(http.MethodPatch, "/api/admin/groups/nope", `{"name":"y"}`, http.StatusNotFound)
	a.expect(http.MethodPatch, "/api/admin/groups/"+g.Id, `{"name":"!"}`, http.StatusBadRequest)

	a.expect(http.MethodDelete, "/api/admin/groups/"+g.Id+"/permission-sets/ps-user", "", http.StatusNoContent)
	a.expect(http.MethodDelete, "/api/admin/groups/"+g.Id+"/members/"+devID, "", http.StatusNoContent)
	a.expect(http.MethodDelete, "/api/admin/groups/"+g.Id+"/members/"+devID, "", http.StatusNotFound)
	a.expect(http.MethodDelete, "/api/admin/groups/"+g.Id, "", http.StatusNoContent)
	a.expect(http.MethodGet, "/api/admin/groups/"+g.Id, "", http.StatusNotFound)
	a.expect(http.MethodDelete, "/api/admin/groups/"+g.Id, "", http.StatusNotFound)
}
