package ui

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/josegonzalez/tidepool/internal/auth"
)

const newAdminPassword = "the admin's own password"

// signedInAdmin returns a visitor signed in as the bootstrap admin, with
// its temporary password replaced.
func signedInAdmin(t *testing.T, s *site) *visitor {
	t.Helper()
	v := s.visitor()
	expectRedirect(t, v.send(http.MethodPost, "/login", url.Values{"username": {"admin"}, "password": {adminPassword}}), auth.PasswordPage)
	expectRedirect(t, v.send(http.MethodPost, auth.PasswordPage, url.Values{"new_password": {newAdminPassword},
		"confirm_password": {newAdminPassword}}), "/")
	return v
}

// signedInDeveloper returns a visitor signed in as vera, a developer who
// joined through an invite.
func signedInDeveloper(t *testing.T, s *site) *visitor {
	t.Helper()
	users, err := s.svc.ListUsers(context.Background(), "", 1)
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodPost, "/", nil)
	r = r.WithContext(auth.WithPrincipal(r.Context(), &auth.Principal{User: users[0], Role: auth.RoleAdmin}))
	token, _, err := s.svc.CreateInvite(r, auth.RoleDeveloper, 0)
	if err != nil {
		t.Fatal(err)
	}
	v := s.visitor()
	expectRedirect(t, v.send(http.MethodPost, "/invite", url.Values{"token": {token}, "username": {"vera"},
		"password": {adminPassword}, "confirm_password": {adminPassword}}), "/")
	return v
}

func publicKey(t *testing.T, comment string) (string, string) {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sp, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sp))) + " " + comment, ssh.FingerprintSHA256(sp)
}

func TestProfilePage(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	expectRedirect(t, s.visitor().send(http.MethodGet, "/account", nil), "/login?next=%2Faccount")
	v := signedInAdmin(t, s)
	w := v.send(http.MethodGet, "/account", nil)
	expectPage(t, w, http.StatusOK, "<title>Profile · Tidepool</title>", "<h1>Account</h1>",
		`<a href="/account" class="active" aria-current="page">Profile</a>`, `<a href="/account/keys">SSH keys</a>`,
		`<a href="/account/tokens">API tokens</a>`, `<a href="/account/password">Password</a>`,
		`<span class="mono">admin</span>`, "<span>Admin</span>", `aria-label="Main"`)

	expectPage(t, v.send(http.MethodPost, "/account", url.Values{"display_name": {"Ada"}, "email": {"not an email"}}),
		http.StatusBadRequest, "The email must be a plain email address", `value="Ada"`, `value="not an email"`)
	expectPage(t, v.send(http.MethodPost, "/account", url.Values{"display_name": {strings.Repeat("a", 129)}}),
		http.StatusBadRequest, "The display name must be at most 128 characters")
	// Saving shows the new name in the account menu at once.
	expectPage(t, v.send(http.MethodPost, "/account", url.Values{"display_name": {" Ada Admin "}, "email": {"ada@example.com"}}),
		http.StatusOK, "Your profile is saved.", `value="Ada Admin"`, `value="ada@example.com"`,
		`<span class="avatar" aria-hidden="true">A</span>Ada Admin`)
	expectPage(t, v.send(http.MethodGet, "/", nil), http.StatusOK, "Ada Admin")
	if w := v.send(http.MethodPost, "/account", nil); w.Code != http.StatusUnsupportedMediaType {
		t.Errorf("profile without a form: %d", w.Code)
	}
}

func TestKeysPage(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	v := signedInAdmin(t, s)
	expectPage(t, v.send(http.MethodGet, "/account/keys", nil), http.StatusOK, "<title>SSH keys · Tidepool</title>",
		`<a href="/account/keys" class="active" aria-current="page">SSH keys</a>`, `data-empty="keys"`, "0 of 100",
		`hx-post="/account/keys"`, `hx-select="#account-panel"`, "data-swap-errors", `maxlength="8192"`)

	expectPage(t, v.send(http.MethodPost, "/account/keys", url.Values{"public_key": {"not a key"}, "name": {"mine"}}),
		http.StatusBadRequest, "The key must be one SSH public key", ">not a key</textarea>", `value="mine"`,
		`role="alert" tabindex="-1"`)

	// Adding a key redirects, so a reload doesn't add it again, and the
	// page says which key it was.
	key, fp := publicKey(t, "ada@laptop")
	expectRedirect(t, v.send(http.MethodPost, "/account/keys", url.Values{"public_key": {key}}), "/account/keys?added="+url.QueryEscape(fp))
	w := v.send(http.MethodGet, "/account/keys?added="+url.QueryEscape(fp), nil)
	efp := strings.ReplaceAll(fp, "+", "&#43;")
	expectPage(t, w, http.StatusOK, "Added the key "+efp+".", `role="status" tabindex="-1"`, "ada@laptop", "Ed25519", efp,
		"Dec 16, 2026", "1 of 100", `aria-label="Delete the key ada@laptop"`, `<table class="rows-table" role="table">`, `<td role="cell" data-label="Fingerprint"`)
	if strings.Contains(v.send(http.MethodGet, "/account/keys?added=<b>", nil).Body.String(), "Added the key") {
		t.Error("the page repeats a query that isn't a fingerprint")
	}
	expectPage(t, v.send(http.MethodPost, "/account/keys", url.Values{"public_key": {key}}),
		http.StatusConflict, "That key is already registered")

	id := regexp.MustCompile(`action="/account/keys/([^/"]+)/delete"`).FindStringSubmatch(w.Body.String())
	if id == nil {
		t.Fatal("no delete form")
	}
	expectRedirect(t, v.send(http.MethodPost, "/account/keys/"+id[1]+"/delete", url.Values{}), "/account/keys?deleted=1")
	expectPage(t, v.send(http.MethodGet, "/account/keys?deleted=1", nil), http.StatusOK, "The key is deleted.", `data-empty="keys"`)
	expectPage(t, v.send(http.MethodPost, "/account/keys/"+id[1]+"/delete", url.Values{}), http.StatusNotFound,
		"That key was already deleted.")

	// A form that can't be read still gets the page, with a message.
	expectPage(t, v.send(http.MethodPost, "/account/keys", nil), http.StatusUnsupportedMediaType,
		"The form must be sent as application/x-www-form-urlencoded.", `id="account-panel"`)
	expectPage(t, v.send(http.MethodPost, "/account/keys", url.Values{"public_key": {strings.Repeat("a", accountFormBody)}}),
		http.StatusRequestEntityTooLarge, "The form is too large.", `id="account-panel"`)
	expectPage(t, v.send(http.MethodPost, "/account/keys", url.Values{"public_key": {"ssh-ed25519 " + strings.Repeat("A", 9000)}}),
		http.StatusBadRequest, "The key is too long.")
}

// formID returns the token form's one-time id on a page.
func formID(t *testing.T, w *httptest.ResponseRecorder) string {
	t.Helper()
	m := regexp.MustCompile(`name="form_id" value="([^"]+)"`).FindStringSubmatch(w.Body.String())
	if m == nil {
		t.Fatal("no form id")
	}
	return m[1]
}

func TestTokensPage(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	v := signedInAdmin(t, s)
	page := v.send(http.MethodGet, "/account/tokens", nil)
	expectPage(t, page, http.StatusOK, "<title>API tokens · Tidepool</title>",
		`data-empty="tokens"`, "0 of 100", `value="read" checked`, `value="admin"`, `name="expires_in_days" value=""`)
	id := formID(t, page)

	for _, days := range []string{"", "0", "366", "soon"} {
		expectPage(t, v.send(http.MethodPost, "/account/tokens", url.Values{"name": {"cli"}, "scope": {"vm_control"},
			"expires_in_days": {days}, "servers": {"a b"}, "form_id": {id}}), http.StatusBadRequest,
			"The expiry must be a whole number of days from 1 to 365.", `value="cli"`, `value="vm_control" checked`, `value="a b"`)
	}
	expectPage(t, v.send(http.MethodPost, "/account/tokens", url.Values{"name": {"cli"}, "scope": {"admin"},
		"expires_in_days": {"30"}, "servers": {"brave-otter"}, "form_id": {id}}), http.StatusBadRequest,
		"The servers can only limit read and vm_control tokens.", `value="admin" checked`)
	expectPage(t, v.send(http.MethodPost, "/account/tokens", url.Values{"name": {""}, "scope": {"read"},
		"expires_in_days": {"30"}, "form_id": {id}}), http.StatusBadRequest, "The name must be 1-128 characters")
	expectPage(t, v.send(http.MethodPost, "/account/tokens", url.Values{"name": {"cli"}, "scope": {"read"},
		"expires_in_days": {"30"}}), http.StatusBadRequest, "This form is out of date.")

	form := url.Values{"name": {"deploy"}, "scope": {"vm_control"}, "expires_in_days": {"5"},
		"servers": {"calm-heron, brave-otter"}, "form_id": {id}}
	w := v.send(http.MethodPost, "/account/tokens", form)
	expectPage(t, w, http.StatusOK, "Made the token deploy.", `id="new-token-value"`, "Your new token",
		"brave-otter, calm-heron", `class="chip chip-warn">Dec 21, 2026`, "never", "1 of 100")
	if !regexp.MustCompile(`>tp_[0-9a-f]{48}</code>`).MatchString(w.Body.String()) {
		t.Error("the new token's value isn't shown")
	}
	if formID(t, w) == id {
		t.Error("the form id is reused")
	}
	// Sending the same form again (a reload) makes no second token.
	expectPage(t, v.send(http.MethodPost, "/account/tokens", form), http.StatusConflict, "This form was already sent", "1 of 100")
	// The value is shown once.
	if regexp.MustCompile(`tp_[0-9a-f]{48}`).MatchString(v.send(http.MethodGet, "/account/tokens", nil).Body.String()) {
		t.Error("the token list shows a token's value")
	}

	tid := regexp.MustCompile(`action="/account/tokens/([^/"]+)/revoke"`).FindStringSubmatch(w.Body.String())
	if tid == nil {
		t.Fatal("no revoke form")
	}
	expectRedirect(t, v.send(http.MethodPost, "/account/tokens/"+tid[1]+"/revoke", url.Values{}), "/account/tokens?revoked=1")
	expectPage(t, v.send(http.MethodGet, "/account/tokens?revoked=1", nil), http.StatusOK, "The token is revoked.", `data-empty="tokens"`)
	expectPage(t, v.send(http.MethodPost, "/account/tokens/"+tid[1]+"/revoke", url.Values{}), http.StatusNotFound,
		"That token was already revoked")
	expectPage(t, v.send(http.MethodPost, "/account/tokens", nil), http.StatusUnsupportedMediaType, `id="account-panel"`)
}

func TestSentForms(t *testing.T) {
	t.Parallel()
	var sf sentForms
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	if !sf.claim("a", now) || sf.claim("a", now) {
		t.Fatal("claim")
	}
	sf.release("a")
	if !sf.claim("a", now) {
		t.Fatal("claim after release")
	}
	for i := range sentFormsPrune {
		sf.claim(strconv.Itoa(i), now)
	}
	// Old ids are dropped once there are many.
	if !sf.claim("b", now.Add(sentFormsKept+time.Minute)) || len(sf.m) != 1 {
		t.Errorf("%d ids kept after pruning", len(sf.m))
	}
}

// Without a session, a plain form post goes to the sign-in page and back
// to the form's page; an htmx one gets 401, which the page's script turns
// into the same.
func TestAccountFormsWithoutASession(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	v := s.visitor()
	v.header.Set("Referer", "http://example.com/account/keys")
	expectRedirect(t, v.send(http.MethodPost, "/account/keys", url.Values{"public_key": {"x"}}), "/login?next=%2Faccount%2Fkeys")
	v.header.Set("HX-Request", "true")
	if w := v.send(http.MethodPost, "/account/keys", url.Values{"public_key": {"x"}}); w.Code != http.StatusUnauthorized {
		t.Errorf("htmx post without a session = %d", w.Code)
	}
}

func TestTokensPageForDevelopers(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	v := signedInDeveloper(t, s)
	w := v.send(http.MethodGet, "/account/tokens", nil)
	expectPage(t, w, http.StatusOK, `value="vm_control"`)
	if strings.Contains(w.Body.String(), `value="admin"`) {
		t.Error("a developer is offered the admin scope")
	}
	// A page shown before a demotion may still send the admin scope.
	w = v.send(http.MethodPost, "/account/tokens", url.Values{"name": {"x"}, "scope": {"admin"},
		"expires_in_days": {"1"}, "form_id": {formID(t, w)}})
	expectPage(t, w, http.StatusForbidden, "Only admins can have admin tokens.", `value="read" checked`)
	if strings.Contains(w.Body.String(), `value="admin"`) {
		t.Error("the refusal offers the admin scope")
	}
	expectPage(t, v.send(http.MethodGet, "/account", nil), http.StatusOK, "<span>Developer</span>")

	// A token an admin made for the user says so; an expired one says
	// that.
	admins, _ := s.svc.ListUsers(context.Background(), "", 10)
	var admin, vera auth.User
	for _, u := range admins {
		switch u.Username {
		case "admin":
			admin = u
		case "vera":
			vera = u
		}
	}
	by := &auth.Principal{User: admin, Role: auth.RoleAdmin, Method: auth.MethodSession}
	if _, _, err := s.svc.CreateToken(context.Background(), by, vera.ID, auth.NewToken{Name: "from ops", Scope: auth.ScopeRead,
		ExpiresAt: s.svc.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	expectPage(t, v.send(http.MethodGet, "/account/tokens", nil), http.StatusOK, "from ops", "made by an admin", "1 of 100")
	s.clock.Advance(2 * time.Hour)
	expectPage(t, v.send(http.MethodGet, "/account/tokens", nil), http.StatusOK, `<span class="chip chip-danger">expired</span>`, "0 of 100")
}

func TestProxyUserAccount(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	s.cfg.Auth.Proxy.UserHeader = "X-User"
	s.cfg.Auth.Proxy.TrustedProxies = []string{"192.0.2.0/24"}
	s.cfg.Auth.Proxy.TrustedProxiesExplicit = true
	v := s.visitor()
	v.header.Set("X-User", "carol")
	w := v.send(http.MethodGet, "/account", nil)
	expectPage(t, w, http.StatusOK, "You sign in through your organization's proxy.")
	if strings.Contains(w.Body.String(), `href="/account/password"`) {
		t.Error("a proxy user gets a Password tab")
	}
}

func TestPasswordTab(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	v := signedInAdmin(t, s)
	expectPage(t, v.send(http.MethodGet, auth.PasswordPage, nil), http.StatusOK, "<h1>Account</h1>",
		`<a href="/account/password" class="active" aria-current="page">Password</a>`, `id="current_password"`)
	expectPage(t, v.send(http.MethodPost, auth.PasswordPage, url.Values{"current_password": {newAdminPassword},
		"new_password": {"x"}, "confirm_password": {"y"}}), http.StatusBadRequest, "The two new passwords don&#39;t match.", "<h1>Account</h1>")
	expectPage(t, v.send(http.MethodPost, auth.PasswordPage, url.Values{"current_password": {newAdminPassword},
		"new_password": {"another new password"}, "confirm_password": {"another new password"}}), http.StatusOK,
		"Your password is changed. Your other sessions have ended.")
}

// TestAccountFailures covers what the pages do when the store fails:
// the request's context is cancelled, so every query does.
func TestAccountFailures(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	u, err := New(Options{Logger: slog.New(slog.DiscardHandler), Auth: s.svc})
	if err != nil {
		t.Fatal(err)
	}
	users, _ := s.svc.ListUsers(context.Background(), "", 1)
	p := &auth.Principal{User: users[0], Role: auth.RoleAdmin, Method: auth.MethodSession}
	for _, tc := range []struct {
		method, target string
		h              http.HandlerFunc
		form           url.Values
	}{
		{http.MethodGet, "/account/keys", u.keysPage, nil},
		{http.MethodGet, "/account/tokens", u.tokensPage, nil},
		{http.MethodPost, "/account", u.saveProfile, url.Values{"display_name": {"x"}}},
		{http.MethodPost, "/account/password", u.changePassword, url.Values{"current_password": {"a"},
			"new_password": {"a new password"}, "confirm_password": {"a new password"}}},
	} {
		var req *http.Request
		if tc.form != nil {
			req = httptest.NewRequest(tc.method, tc.target, strings.NewReader(tc.form.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		} else {
			req = httptest.NewRequest(tc.method, tc.target, nil)
		}
		ctx, cancel := context.WithCancel(auth.WithPrincipal(req.Context(), p))
		cancel()
		w := httptest.NewRecorder()
		tc.h(w, req.WithContext(ctx))
		if w.Code != http.StatusInternalServerError || !strings.Contains(w.Body.String(), "Something went wrong") {
			t.Errorf("%s %s = %d %s", tc.method, tc.target, w.Code, w.Body)
		}
	}
}

func TestAccountErrors(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		err    error
		status int
		want   string
	}{
		{auth.ErrTooManyKeys, http.StatusConflict, "You have 100 keys"},
		{auth.ErrTooManyTokens, http.StatusConflict, "You have 100 tokens"},
		{&formProblem{http.StatusBadRequest, "The form could not be read."}, http.StatusBadRequest, "could not be read"},
		{&auth.RateLimitedError{Busy: true}, http.StatusTooManyRequests, "The server is busy. Try again in a moment."},
		{errKeyGone, http.StatusNotFound, "already deleted"},
		{auth.ErrBadCredentials, http.StatusUnauthorized, "don't match"},
		{errors.New("boom"), 0, ""},
	} {
		status, msg := accountError(tc.err)
		if status != tc.status || !strings.Contains(msg, tc.want) {
			t.Errorf("accountError(%v) = %d %q", tc.err, status, msg)
		}
	}
}

func TestAgo(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		t    time.Time
		want string
	}{
		{time.Time{}, "never"},
		{now.Add(-30 * time.Second), "just now"},
		{now.Add(-5 * time.Minute), "5m ago"},
		{now.Add(-3 * time.Hour), "3h ago"},
		{now.Add(-4 * 24 * time.Hour), "4d ago"},
		{now.Add(-60 * 24 * time.Hour), "Oct 18, 2026"},
	} {
		if got := ago(tc.t, now); got != tc.want {
			t.Errorf("ago(%v) = %q, want %q", tc.t, got, tc.want)
		}
	}
	r := httptest.NewRequest(http.MethodPost, "/account", strings.NewReader("a=%zz"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if fp := parseForm(httptest.NewRecorder(), r, accountFormBody); fp == nil || fp.Error() != "ui: The form could not be read." {
		t.Errorf("parseForm of a broken form = %v", fp)
	}
	if friendlyField("expires_at") != "expiry" {
		t.Error("friendlyField")
	}
	if keyTypeName("ssh-rsa") != "RSA" || keyTypeName("ssh-dss") != "ssh-dss" {
		t.Error("keyTypeName")
	}
	if got := splitServers(" a, b\tc\n,d "); strings.Join(got, "|") != "a|b|c|d" {
		t.Errorf("splitServers = %q", got)
	}
}
