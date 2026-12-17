package authapi

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/config"
)

func TestProxyUserAndBrokenDatabase(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.cfg.Auth.Proxy = config.AuthProxy{UserHeader: "X-User", GroupsHeader: "X-Groups", AdminGroup: "ops",
		TrustedProxies: []string{"192.0.2.0/24"}, TrustedProxiesExplicit: true}
	send := func(method, target, body string) *http.Response {
		req := httptest.NewRequest(method, target, strings.NewReader(body))
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		req.Header.Set("X-User", "carol")
		req.Header.Set("X-Groups", "ops")
		req.Header.Set("X-Forwarded-Proto", "https")
		resp := h.v.Serve(t, h.h, req)
		if method == http.MethodGet && target == "/api/me" {
			var u gen.User
			resp.JSON(t, &u)
			if u.AdminViaGroup == nil || !*u.AdminViaGroup || u.Source != gen.UserSourceProxy {
				t.Errorf("proxy me = %+v", u)
			}
		}
		if method == http.MethodPost && target == "/api/invites" && resp.StatusCode == http.StatusCreated {
			var inv gen.InviteCreated
			resp.JSON(t, &inv)
			if !strings.HasPrefix(inv.Url, "https://") {
				t.Errorf("invite url over https = %s", inv.Url)
			}
		}
		return resp.Response
	}
	if r := send(http.MethodGet, "/api/me", ""); r.StatusCode != http.StatusOK {
		t.Fatalf("proxy me: %d", r.StatusCode)
	}
	if r := send(http.MethodPost, "/api/invites", `{"role":"developer"}`); r.StatusCode != http.StatusCreated {
		t.Errorf("proxy invite: %d", r.StatusCode)
	}
	if r := send(http.MethodPost, "/api/me/password", `{"new_password":"a brand new password"}`); r.StatusCode != http.StatusForbidden {
		t.Errorf("proxy password change: %d", r.StatusCode)
	}
	for _, target := range []string{"/api/users/x"} {
		if r := send(http.MethodPatch, target, `{`); r.StatusCode != http.StatusBadRequest && r.StatusCode != http.StatusMethodNotAllowed {
			t.Errorf("PATCH %s bad body: %d", target, r.StatusCode)
		}
	}
	if r := send(http.MethodPost, "/api/users", `{`); r.StatusCode != http.StatusBadRequest {
		t.Errorf("create bad body: %d", r.StatusCode)
	}
	if r := send(http.MethodPost, "/api/me/password", `{`); r.StatusCode != http.StatusBadRequest {
		t.Errorf("password bad body: %d", r.StatusCode)
	}
	if r := send(http.MethodPost, "/api/invites", `{`); r.StatusCode != http.StatusBadRequest {
		t.Errorf("invite bad body: %d", r.StatusCode)
	}
	if r := send(http.MethodPost, "/api/invites/accept", `{`); r.StatusCode != http.StatusBadRequest {
		t.Errorf("accept bad body: %d", r.StatusCode)
	}

	if _, err := h.st.DB().Exec(`ALTER TABLE ssh_keys RENAME TO broken`); err != nil {
		t.Fatal(err)
	}
	if r := send(http.MethodGet, "/api/me/keys", ""); r.StatusCode != http.StatusInternalServerError {
		t.Errorf("keys with a broken table: %d", r.StatusCode)
	}
	if _, err := h.st.DB().Exec(`ALTER TABLE users RENAME TO broken_users`); err != nil {
		t.Fatal(err)
	}
	if r := send(http.MethodGet, "/api/users", ""); r.StatusCode != http.StatusInternalServerError {
		t.Errorf("users with a broken table: %d", r.StatusCode)
	}
}

func TestSignOutFailure(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	a := h.admin()
	if _, err := h.st.DB().Exec(`CREATE TRIGGER no_delete BEFORE DELETE ON web_sessions BEGIN SELECT RAISE(ABORT, 'broken'); END`); err != nil {
		t.Fatal(err)
	}
	a.expect(http.MethodDelete, "/api/session", "", http.StatusInternalServerError)
}
