package ui

import (
	"context"
	"html"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/config"
)

// inviteToken returns the invite token of the link a page shows once.
func inviteToken(t *testing.T, body string) string {
	t.Helper()
	m := regexp.MustCompile(`/invite\?token=([^<"]+)`).FindStringSubmatch(body)
	if m == nil {
		t.Fatal("no invite link")
	}
	tok, err := url.QueryUnescape(html.UnescapeString(m[1]))
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

func proxyLinkSite(t *testing.T) *site {
	s := newSite(t)
	s.cfg.Auth.Proxy = config.AuthProxy{UserHeader: "X-User", GroupsHeader: "X-Groups", AdminGroup: "ops",
		TrustedProxies: []string{"192.0.2.0/24"}, TrustedProxiesExplicit: true}
	return s
}

func (s *site) proxyVisitor(name string) *visitor {
	v := s.visitor()
	v.header.Set("X-User", name)
	return v
}

// addLinkable creates a developer whose password, adminPassword, isn't
// temporary, so the account can be linked.
func (s *site) addLinkable(name string) auth.User {
	s.t.Helper()
	u := s.addDeveloper(name)
	if _, err := s.st.DB().Exec(`UPDATE users SET must_change_password = 0 WHERE id = ?`, u.ID); err != nil {
		s.t.Fatal(err)
	}
	return u
}

func TestUserPageProxyLink(t *testing.T) {
	t.Parallel()
	s := proxyLinkSite(t)
	admin := signedInAdmin(t, s)
	temp := s.addDeveloper("temp")
	expectPage(t, admin.send(http.MethodGet, "/admin/users/"+temp.ID, nil), http.StatusOK,
		"Its owner must change it before it can be linked.")
	jose := s.addLinkable("jose")
	page := "/admin/users/" + jose.ID
	w := admin.send(http.MethodGet, page, nil)
	expectPage(t, w, http.StatusOK, "Proxy sign-in", "Not linked.", "Create link invite", `name="proxy_name"`)
	id := formID(t, w)
	form := func(days, name string) url.Values {
		return url.Values{"form_id": {id}, "expires_in_days": {days}, "proxy_name": {name}}
	}

	expectPage(t, admin.send(http.MethodPost, page+"/link-invite", form("0", "jdiaz")), http.StatusBadRequest,
		"whole number of days from 1 to 30")
	expectPage(t, admin.send(http.MethodPost, page+"/link-invite", url.Values{"expires_in_days": {"7"}, "proxy_name": {"jdiaz"}}),
		http.StatusBadRequest)
	expectPage(t, admin.send(http.MethodPost, page+"/link-invite", form("7", "not a name")), http.StatusBadRequest,
		`value="not a name"`)
	expectPage(t, admin.send(http.MethodPost, page+"/link-invite", url.Values{"form_id": {"t"}, "expires_in_days": {"7"},
		"proxy_name": {"jdiaz"}}), http.StatusOK)
	expectPage(t, admin.send(http.MethodPost, "/admin/users/"+temp.ID+"/link-invite", url.Values{"form_id": {"t2"},
		"expires_in_days": {"7"}, "proxy_name": {"tp"}}), http.StatusConflict, "Its owner must change it before it can be linked.")
	expectPage(t, admin.send(http.MethodPost, page+"/link-invite", url.Values{"form_id": {"t3"}, "expires_in_days": {"7"},
		"proxy_name": {"admin"}}), http.StatusConflict, "That proxy name already signs into another account")
	w = admin.send(http.MethodPost, page+"/link-invite", form("7", "jdiaz"))
	expectPage(t, w, http.StatusOK, "Made a link invite. Send the link to jose: opened through the auth proxy as jdiaz",
		`id="new-link-invite"`)
	token := inviteToken(t, w.Body.String())
	expectPage(t, admin.send(http.MethodPost, page+"/link-invite", form("7", "jdiaz")), http.StatusConflict, "already sent")
	// The earlier invite from this page was replaced.
	w = admin.send(http.MethodGet, "/admin/invites", nil)
	if n := strings.Count(w.Body.String(), "Revoke the link invite for jose"); n != 1 {
		t.Errorf("pending link invites for jose = %d", n)
	}

	// The invite page, without the proxy, as another name, and as the
	// name.
	expectPage(t, s.visitor().send(http.MethodGet, "/invite?token="+url.QueryEscape(token), nil), http.StatusOK,
		"Link your account", "Open this link through the auth proxy to accept it.")
	expectPage(t, s.visitor().send(http.MethodPost, "/invite", url.Values{"token": {token}}), http.StatusForbidden,
		"signed in through your organization&#39;s auth proxy")
	expectPage(t, s.proxyVisitor("mallory").send(http.MethodGet, "/invite?token="+url.QueryEscape(token), nil), http.StatusOK,
		"This invite is for another proxy name", "Ask an admin.")
	expectPage(t, s.proxyVisitor("mallory").send(http.MethodPost, "/invite", url.Values{"token": {token}, "password": {adminPassword}}),
		http.StatusForbidden, "This invite is for another proxy name")
	jd := s.proxyVisitor("jdiaz")
	// The browser's request for /favicon.ico doesn't take the name.
	if w := jd.send(http.MethodGet, "/favicon.ico", nil); w.Code == http.StatusOK {
		t.Errorf("favicon = %d", w.Code)
	}
	expectPage(t, jd.send(http.MethodGet, "/invite?token="+url.QueryEscape(token), nil), http.StatusOK,
		"links the Tidepool account <strong class=\"mono\">jose</strong> to your proxy identity <strong class=\"mono\">jdiaz</strong>",
		"Password of jose", "Link account")
	expectPage(t, jd.send(http.MethodPost, "/invite", url.Values{"token": {token}, "password": {"not the password"}}),
		http.StatusBadRequest, "That password is not the account&#39;s password.", "Password of jose")
	expectRedirect(t, jd.send(http.MethodPost, "/invite", url.Values{"token": {token}, "password": {adminPassword}}), "/")
	expectPage(t, jd.send(http.MethodGet, "/", nil), http.StatusOK, `<span class="avatar" aria-hidden="true">J</span>jose`)
	if s.user("jose").ProxyName != "jdiaz" {
		t.Error("jose isn't linked")
	}
	// The owner sees the link on their account page.
	expectPage(t, jd.send(http.MethodGet, "/account", nil), http.StatusOK, "data-linked-proxy-name>jdiaz</dd>",
		"<dt>Invited by</dt><dd>admin</dd>")

	// A proxy name that already signs in can't accept another link
	// invite: the page says so up front.
	other := s.addLinkable("other")
	w = admin.send(http.MethodGet, "/admin/users/"+other.ID, nil)
	w = admin.send(http.MethodPost, "/admin/users/"+other.ID+"/link-invite", url.Values{"form_id": {formID(t, w)},
		"expires_in_days": {"7"}, "proxy_name": {"newcomer"}})
	otherToken := inviteToken(t, w.Body.String())
	newcomer := s.proxyVisitor("newcomer")
	expectPage(t, newcomer.send(http.MethodGet, "/", nil), http.StatusOK)
	expectPage(t, newcomer.send(http.MethodGet, "/invite?token="+url.QueryEscape(otherToken), nil), http.StatusOK,
		"already signs into another account", "data-link-blocked")
	expectPage(t, newcomer.send(http.MethodPost, "/invite", url.Values{"token": {otherToken}, "password": {adminPassword}}),
		http.StatusConflict, "already signs into a Tidepool account")
	expectPage(t, admin.send(http.MethodGet, "/admin/invites", nil), http.StatusOK, "not usable",
		"The proxy name this invite is for already signs into another account.")

	// The linked account's pages.
	expectPage(t, admin.send(http.MethodGet, page, nil), http.StatusOK, `<span class="chip">linked</span>`,
		`data-proxy-name>jdiaz</dd>`, "data-proxy-linked-by>admin</dd>", "Password, and the auth proxy as", ">Unlink</button>")
	expectPage(t, admin.send(http.MethodGet, "/admin/users", nil), http.StatusOK, "Password and proxy")
	expectPage(t, admin.send(http.MethodPost, page+"/link-invite", url.Values{"form_id": {"x"}, "expires_in_days": {"7"},
		"proxy_name": {"jd2"}}), http.StatusConflict, "already linked to a proxy identity")

	// Keys added while linked: through the proxy, and another way.
	line, fp := publicKey(t, "added@proxy")
	expectRedirect(t, jd.send(http.MethodPost, "/account/keys", url.Values{"public_key": {line}}), "/account/keys?added="+url.QueryEscape(fp))
	laptop, _ := publicKey(t, "added@laptop")
	if _, err := s.svc.AddKey(context.Background(), jose.ID, laptop, ""); err != nil {
		t.Fatal(err)
	}

	// Unlinking deletes the key added through the proxy; the page then
	// lists the other keys added while linked.
	expectRedirect(t, admin.send(http.MethodPost, page+"/proxy-link/remove", url.Values{}), page+"?saved=unlinked")
	w = admin.send(http.MethodGet, page+"?saved=unlinked", nil)
	expectPage(t, w, http.StatusOK, "The account is unlinked", "Not linked.", "Unlinked from the proxy name",
		"data-keys-since-link", "added while linked", "Remove the key added@laptop")
	if strings.Contains(w.Body.String(), "added@proxy") {
		t.Error("the key added through the proxy stayed")
	}
	expectPage(t, jd.send(http.MethodGet, "/account", nil), http.StatusOK)
	if strings.Contains(jd.send(http.MethodGet, "/account", nil).Body.String(), "data-linked-proxy-name") {
		t.Error("the proxy account shows a link")
	}
	expectPage(t, admin.send(http.MethodPost, page+"/proxy-link/remove", url.Values{}), http.StatusConflict, "isn&#39;t linked")
	keys, err := s.svc.ListKeys(context.Background(), jose.ID)
	if err != nil || len(keys) != 1 {
		t.Fatalf("keys = %+v, %v", keys, err)
	}
	expectRedirect(t, admin.send(http.MethodPost, page+"/keys/"+keys[0].ID+"/remove", url.Values{}), page+"?saved=key_removed")
	expectPage(t, admin.send(http.MethodGet, page+"?saved=key_removed", nil), http.StatusOK, "The SSH key is removed.")
	expectPage(t, admin.send(http.MethodPost, page+"/keys/"+keys[0].ID+"/remove", url.Values{}), http.StatusNotFound)

	// A proxy-created account has no link card; an admin through the
	// proxy's admin group can't make link invites.
	carol := s.proxyVisitor("carol")
	carol.header.Set("X-Groups", "ops")
	expectPage(t, carol.send(http.MethodGet, "/admin/invites", nil), http.StatusOK, "Only an admin by stored role can make link invites")
	w = carol.send(http.MethodGet, page, nil)
	expectPage(t, w, http.StatusOK, "Only an admin by stored role can make link invites")
	expectPage(t, carol.send(http.MethodPost, page+"/link-invite", url.Values{"form_id": {"y"}, "expires_in_days": {"7"},
		"proxy_name": {"jd"}}), http.StatusForbidden, "Only an admin by stored role can make link invites")
	if strings.Contains(admin.send(http.MethodGet, "/admin/users/"+s.user("carol").ID, nil).Body.String(), "Proxy sign-in") {
		t.Error("a proxy account has a link card")
	}
	// A disabled account can't be linked.
	expectRedirect(t, admin.send(http.MethodPost, page+"/disable", url.Values{}), page+"?saved=disabled")
	expectPage(t, admin.send(http.MethodGet, page, nil), http.StatusOK, "A disabled account can&#39;t be linked.")
}

func TestInvitePageRoleInviteThroughProxy(t *testing.T) {
	t.Parallel()
	s := proxyLinkSite(t)
	admin := signedInAdmin(t, s)
	s.addDeveloper("bob")
	w := admin.send(http.MethodGet, "/admin/invites", nil)
	w = admin.send(http.MethodPost, "/admin/invites", url.Values{"form_id": {formID(t, w)}, "role": {"developer"}, "expires_in_days": {"7"}})
	token := inviteToken(t, w.Body.String())
	expectPage(t, s.proxyVisitor("bob").send(http.MethodGet, "/invite?token="+url.QueryEscape(token), nil), http.StatusOK,
		"data-invite-blocked", "Ask an admin for a link invite.")
	expectPage(t, s.proxyVisitor("newbie").send(http.MethodGet, "/invite?token="+url.QueryEscape(token), nil), http.StatusOK,
		"You join as <strong class=\"mono\">newbie</strong>")
}

func TestInvitesPageLinkInvite(t *testing.T) {
	t.Parallel()
	s := proxyLinkSite(t)
	admin := signedInAdmin(t, s)
	s.addLinkable("jose")
	w := admin.send(http.MethodGet, "/admin/invites", nil)
	expectPage(t, w, http.StatusOK, "Link an account to the proxy", "Create link invite")
	id := formID(t, w)
	link := func(name, days string) url.Values {
		return url.Values{"form_id": {id}, "kind": {"link"}, "username": {name}, "proxy_name": {"jd"}, "expires_in_days": {days}}
	}
	expectPage(t, admin.send(http.MethodPost, "/admin/invites", link("jose", "31")), http.StatusBadRequest, "from 1 to 30")
	expectPage(t, admin.send(http.MethodPost, "/admin/invites", link("nobody", "7")), http.StatusNotFound, "No user has that username.")
	expectPage(t, admin.send(http.MethodPost, "/admin/invites", link("admin", "7")), http.StatusOK)
	w = admin.send(http.MethodPost, "/admin/invites", url.Values{"form_id": {"other"}, "kind": {"link"}, "username": {"jose"},
		"proxy_name": {"jd"}, "expires_in_days": {"7"}})
	expectPage(t, w, http.StatusOK, "Made a link invite for jose. Send the link to them: opened through the auth proxy as jd",
		"It links jose only when opened through the auth proxy as the proxy name it is for",
		`Link <a href="/admin/users/`+s.user("jose").ID+`">jose</a> to <span class="mono">jd</span>`, "Revoke the link invite for jose")
	inviteToken(t, w.Body.String())
}
