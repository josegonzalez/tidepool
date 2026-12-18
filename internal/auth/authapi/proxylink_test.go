package authapi

import (
	"crypto/ed25519"
	"crypto/rand"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/josegonzalez/tidepool/internal/api/apitest"
	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/config"
)

// proxied sends a request through the trusted proxy as user, in groups.
func (h *harness) proxied(user, groups, method, target, body string) apitest.Response {
	h.t.Helper()
	req := httptest.NewRequest(method, target, strings.NewReader(body))
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	req.RemoteAddr = "192.0.2.9:4000"
	req.Header.Set("X-User", user)
	if groups != "" {
		req.Header.Set("X-Groups", groups)
	}
	return h.v.Serve(h.t, h.h, req)
}

func TestProxyLinking(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.cfg.Auth.Proxy = config.AuthProxy{UserHeader: "X-User", GroupsHeader: "X-Groups", AdminGroup: "ops",
		TrustedProxies: []string{"192.0.2.0/24"}, TrustedProxiesExplicit: true}
	a := h.admin()
	jc, joseID := h.developer(a, "jose")
	const josePassword = "jose's own password!"

	// Making link invites: the account and the proxy name it is for.
	a.expect(http.MethodPost, "/api/invites", `{"user_id":"`+joseID+`"}`, http.StatusBadRequest)
	a.expect(http.MethodPost, "/api/invites", `{"proxy_name":"jdiaz"}`, http.StatusBadRequest)
	var first gen.InviteCreated
	a.expect(http.MethodPost, "/api/invites", `{"user_id":"`+joseID+`","proxy_name":"jdiaz","expires_in_hours":24}`,
		http.StatusCreated).JSON(t, &first)
	if first.Kind != gen.InviteKindLink || first.Role != nil || first.UserId == nil || *first.UserId != joseID ||
		*first.Username != "jose" || first.ProxyName == nil || *first.ProxyName != "jdiaz" {
		t.Errorf("link invite = %+v", first)
	}
	// A new one replaces it.
	var inv gen.InviteCreated
	a.expect(http.MethodPost, "/api/invites", `{"user_id":"`+joseID+`","proxy_name":"jd2"}`, http.StatusCreated).JSON(t, &inv)
	var roleInv gen.InviteCreated
	a.expect(http.MethodPost, "/api/invites", `{"role":"developer"}`, http.StatusCreated).JSON(t, &roleInv)
	if roleInv.Kind != gen.InviteKindRole || roleInv.Role == nil || *roleInv.Role != gen.RoleDeveloper || roleInv.UserId != nil {
		t.Errorf("role invite = %+v", roleInv)
	}
	a.expect(http.MethodPost, "/api/invites", `{"user_id":"`+joseID+`","proxy_name":"x","role":"developer"}`, http.StatusBadRequest)
	a.expect(http.MethodPost, "/api/invites", `{}`, http.StatusBadRequest)
	a.expect(http.MethodPost, "/api/invites", `{"user_id":"nobody","proxy_name":"x"}`, http.StatusBadRequest)
	if got := code(t, a.expect(http.MethodPost, "/api/invites", `{"user_id":"`+joseID+`","proxy_name":"Admin"}`,
		http.StatusConflict)); got != "proxy_name_taken" {
		t.Errorf("a taken proxy name = %s", got)
	}
	var temp gen.User
	a.expect(http.MethodPost, "/api/users", `{"username":"temp","role":"developer","password":"`+password+`"}`, http.StatusCreated).JSON(t, &temp)
	if got := code(t, a.expect(http.MethodPost, "/api/invites", `{"user_id":"`+temp.Id+`","proxy_name":"tp"}`,
		http.StatusConflict)); got != "must_change_password" {
		t.Errorf("a temporary password = %s", got)
	}
	// An admin through the proxy's admin group can't make one.
	if r := h.proxied("carol", "ops", http.MethodPost, "/api/invites", `{"user_id":"`+joseID+`","proxy_name":"jd3"}`); r.StatusCode != http.StatusForbidden {
		t.Errorf("group admin link invite = %d", r.StatusCode)
	}
	var list gen.InviteList
	a.expect(http.MethodGet, "/api/invites", "", http.StatusOK).JSON(t, &list)
	links := 0
	for _, it := range list.Items {
		if it.Kind == gen.InviteKindLink {
			links++
			if *it.UserId != joseID || *it.Username != "jose" || it.Role != nil || *it.ProxyName != "jd2" || !it.Usable || it.Problem != nil {
				t.Errorf("listed = %+v", it)
			}
		}
	}
	if links != 1 {
		t.Errorf("listed = %+v", list.Items)
	}

	// Accepting: only through the proxy, as the name, with the password.
	if r := h.proxied("jdiaz", "", http.MethodPost, "/api/invites/accept", `{"token":"`+first.Token+`"}`); r.StatusCode != http.StatusNotFound {
		t.Errorf("the replaced invite = %d", r.StatusCode)
	}
	accept := func(pw string) string { return `{"token":"` + inv.Token + `","password":"` + pw + `"}` }
	if got := code(t, h.client().expect(http.MethodPost, "/api/invites/accept", accept(josePassword), http.StatusForbidden)); got != "proxy_required" {
		t.Errorf("without the proxy = %s", got)
	}
	if r := h.proxied("someone", "", http.MethodPost, "/api/invites/accept", accept(josePassword)); r.StatusCode != http.StatusForbidden ||
		!strings.Contains(string(r.Body), "proxy_name_mismatch") {
		t.Errorf("another name = %d %s", r.StatusCode, r.Body)
	}
	if r := h.proxied("jd2", "", http.MethodPost, "/api/invites/accept", accept("wrong password!!")); r.StatusCode != http.StatusBadRequest ||
		!strings.Contains(string(r.Body), "wrong_password") {
		t.Errorf("wrong password = %d %s", r.StatusCode, r.Body)
	}
	r := h.proxied("JD2", "", http.MethodPost, "/api/invites/accept", accept(josePassword))
	var linked gen.User
	if r.StatusCode != http.StatusCreated {
		t.Fatalf("accept = %d %s", r.StatusCode, r.Body)
	}
	r.JSON(t, &linked)
	if linked.Id != joseID || linked.ProxyName == nil || *linked.ProxyName != "JD2" || linked.ProxyLinkedAt == nil ||
		linked.ProxyLinkedBy == nil || linked.Source != gen.UserSourceBuiltin {
		t.Errorf("linked = %+v", linked)
	}
	var me gen.User
	h.proxied("jd2", "", http.MethodGet, "/api/me", "").JSON(t, &me)
	if me.Username != "jose" {
		t.Errorf("proxy me = %+v", me)
	}
	if got := code(t, a.expect(http.MethodPost, "/api/invites", `{"user_id":"`+joseID+`","proxy_name":"jd3"}`, http.StatusConflict)); got != "proxy_linked" {
		t.Errorf("link invite for a linked account = %s", got)
	}
	// A role invite through the proxy for a built-in account's name.
	if r := h.proxied("admin", "", http.MethodPost, "/api/invites/accept", `{"token":"`+roleInv.Token+`"}`); r.StatusCode != http.StatusForbidden {
		t.Errorf("role invite as a built-in name = %d", r.StatusCode)
	}

	// A token made through the proxy says so, and goes with the unlink.
	var tc gen.TokenCreated
	h.proxied("jd2", "", http.MethodPost, "/api/me/tokens", `{"name":"proxy","scope":"read","expires_in_days":30}`).JSON(t, &tc)
	h.token(jc, "/api/me/tokens", `{"name":"session","scope":"read","expires_in_days":30}`)
	var tokens gen.TokenList
	a.expect(http.MethodGet, "/api/users/"+joseID+"/tokens", "", http.StatusOK).JSON(t, &tokens)
	vias := map[string]gen.TokenCreatedVia{}
	for _, tk := range tokens.Items {
		vias[tk.Name] = tk.CreatedVia
	}
	if vias["proxy"] != gen.TokenViaProxy || vias["session"] != gen.TokenViaSession {
		t.Errorf("tokens = %+v", tokens.Items)
	}
	// Keys added while linked, through the proxy and in a password
	// session.
	newKey := func() string {
		pub, _, _ := ed25519.GenerateKey(rand.Reader)
		k, _ := ssh.NewPublicKey(pub)
		return `{"public_key":"` + strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k))) + `"}`
	}
	var proxyKey, key gen.SSHKey
	h.proxied("jd2", "", http.MethodPost, "/api/me/keys", newKey()).JSON(t, &proxyKey)
	jc.expect(http.MethodPost, "/api/me/keys", newKey(), http.StatusCreated).JSON(t, &key)

	// Unlinking.
	var u gen.User
	a.expect(http.MethodGet, "/api/users/"+joseID, "", http.StatusOK).JSON(t, &u)
	if u.ProxyName == nil || *u.ProxyName != "JD2" {
		t.Errorf("user = %+v", u)
	}
	var unlinked gen.User
	a.expect(http.MethodDelete, "/api/users/"+joseID+"/proxy-link", "", http.StatusOK).JSON(t, &unlinked)
	if unlinked.ProxyName != nil || unlinked.ProxyLinkedAt != nil || unlinked.ProxyLinkedBy != nil || unlinked.Id != joseID {
		t.Errorf("unlinked = %+v", unlinked)
	}
	a.expect(http.MethodGet, "/api/users/"+joseID+"/tokens", "", http.StatusOK).JSON(t, &tokens)
	if len(tokens.Items) != 1 || tokens.Items[0].Name != "session" {
		t.Errorf("tokens after unlinking = %+v", tokens.Items)
	}
	if got := code(t, a.expect(http.MethodDelete, "/api/users/"+joseID+"/proxy-link", "", http.StatusConflict)); got != "not_linked" {
		t.Errorf("unlink again = %s", got)
	}
	a.expect(http.MethodDelete, "/api/users/nobody/proxy-link", "", http.StatusNotFound)
	// The key added through the proxy went with the unlink; an admin
	// removes the other.
	a.expect(http.MethodDelete, "/api/users/"+joseID+"/keys/"+proxyKey.Id, "", http.StatusNotFound)
	a.expect(http.MethodDelete, "/api/users/"+joseID+"/keys/"+key.Id, "", http.StatusNoContent)
	a.expect(http.MethodDelete, "/api/users/"+joseID+"/keys/"+key.Id, "", http.StatusNotFound)
	jc.expect(http.MethodDelete, "/api/users/"+joseID+"/keys/"+key.Id, "", http.StatusForbidden)

	// An invite whose proxy name got an account since says why it won't
	// work.
	a.expect(http.MethodPost, "/api/invites", `{"user_id":"`+joseID+`","proxy_name":"later"}`, http.StatusCreated)
	h.proxied("later", "", http.MethodGet, "/api/me", "")
	a.expect(http.MethodGet, "/api/invites", "", http.StatusOK).JSON(t, &list)
	for _, it := range list.Items {
		if it.Kind == gen.InviteKindLink && (it.Usable || it.Problem == nil || *it.Problem != gen.InviteProblemProxyNameTaken) {
			t.Errorf("listed = %+v", it)
		}
	}
}
