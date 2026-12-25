package ui

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/josegonzalez/tidepool/internal/auth"
)

func startCLILogin(t *testing.T, s *site, in auth.NewCLILogin) (auth.CLILogin, string) {
	t.Helper()
	in.Challenge = strings.Repeat("c", 43)
	if !in.Device {
		in.Port, in.State = 40000, strings.Repeat("s", 43)
	}
	r := httptest.NewRequest(http.MethodPost, "/api/cli-login", nil)
	r.RemoteAddr = "198.51.100.4:99"
	c, code, err := s.svc.StartCLILogin(r, in)
	if err != nil {
		t.Fatal(err)
	}
	return c, code
}

func answer(kind string, more ...string) url.Values {
	f := url.Values{"answer": {kind}, "name": {"my cli"}, "scope": {"read"}, "expires_in_days": {"7"}}
	for i := 0; i < len(more); i += 2 {
		f.Set(more[i], more[i+1])
	}
	return f
}

func TestCLILoginLoopbackPage(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	c, _ := startCLILogin(t, s, auth.NewCLILogin{Client: "<laptop>\u202e", Scope: auth.ScopeVMControl})
	page := "/cli/" + c.ID
	expectRedirect(t, s.visitor().send(http.MethodGet, page, nil), "/login?next="+url.QueryEscape(page))
	v := signedInDeveloper(t, s)
	w := v.send(http.MethodGet, page, nil)
	expectPage(t, w, http.StatusOK, "tidepool login on &lt;laptop&gt;", "198.51.100.4", "data-other-address", `value="vm_control" required checked`,
		`<option value="30" selected>`, "on this computer",
		"If someone sent you this link, deny it", `check code <strong class="mono">`+c.CheckCode+`</strong>`)
	if strings.Contains(w.Body.String(), `value="admin"`) {
		t.Error("offers admin")
	}
	csp := w.Header().Get("Content-Security-Policy")
	if !strings.Contains(csp, "form-action 'self' http://127.0.0.1:40000;") || !strings.Contains(csp, "frame-ancestors 'none'") ||
		w.Header().Get("X-Frame-Options") != "DENY" {
		t.Errorf("headers = %v", w.Header())
	}
	// Mistakes show the request again, with what was chosen.
	expectPage(t, v.send(http.MethodPost, page, answer("approve", "expires_in_days", "x")), http.StatusBadRequest, "my cli", `role="alert"`)
	expectPage(t, v.send(http.MethodPost, page, answer("approve", "scope", "admin")), http.StatusForbidden, "Only admins")
	expectPage(t, v.send(http.MethodPost, page, answer("approve", "name", "")), http.StatusBadRequest, `role="alert"`)
	// Another site's form is refused.
	v.header.Set("Sec-Fetch-Site", "cross-site")
	if w := v.send(http.MethodPost, page, answer("approve")); w.Code != http.StatusForbidden {
		t.Errorf("cross-site = %d", w.Code)
	}
	v.header.Del("Sec-Fetch-Site")
	w = v.send(http.MethodPost, page, answer("approve"))
	if loc := w.Header().Get("Location"); w.Code != http.StatusSeeOther || !strings.HasPrefix(loc, "http://127.0.0.1:40000/callback?code=") {
		t.Fatalf("approve = %d %q", w.Code, loc)
	}
	// A double click goes back to the CLI too, whatever it chose.
	if again := v.send(http.MethodPost, page, answer("approve", "expires_in_days", "365")); again.Header().Get("Location") != w.Header().Get("Location") {
		t.Errorf("again = %d %q", again.Code, again.Header().Get("Location"))
	}
	w = v.send(http.MethodPost, page, answer("deny"))
	expectPage(t, w, http.StatusNotFound, "for a new link")
	if strings.Contains(w.Body.String(), `name="code"`) {
		t.Error("a dead link asks for a code")
	}
	expectPage(t, v.send(http.MethodGet, page, nil), http.StatusNotFound, "for a new link")

	c, _ = startCLILogin(t, s, auth.NewCLILogin{Scope: auth.ScopeRead})
	w = v.send(http.MethodPost, "/cli/"+c.ID, answer("deny"))
	if loc := w.Header().Get("Location"); w.Code != http.StatusSeeOther || !strings.Contains(loc, "error=access_denied") {
		t.Errorf("deny = %d %q", w.Code, loc)
	}
}

func TestCLILoginDevicePage(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	c, code := startCLILogin(t, s, auth.NewCLILogin{Device: true, Client: "box", Scope: auth.ScopeRead})
	v := signedInDeveloper(t, s)
	// No link leads to a device request or fills its code in.
	w := v.send(http.MethodGet, "/cli?code="+code, nil)
	expectPage(t, w, http.StatusOK, `name="code"`)
	if strings.Contains(w.Body.String(), code) {
		t.Error("the code came from the link")
	}
	expectPage(t, v.send(http.MethodGet, "/cli/"+c.ID, nil), http.StatusNotFound)
	expectPage(t, v.send(http.MethodPost, "/cli/"+c.ID, answer("approve")), http.StatusNotFound)

	expectPage(t, v.send(http.MethodPost, "/cli", url.Values{"code": {"BBBB-BBBB"}}), http.StatusNotFound, "Check the code", `name="code"`)
	expectPage(t, v.send(http.MethodPost, "/cli", url.Values{}), http.StatusNotFound)
	w = v.send(http.MethodPost, "/cli", url.Values{"code": {strings.ToLower(code)}})
	expectPage(t, w, http.StatusOK, "If someone sent you the code, deny it", `name="answer" value="approve"`)
	if strings.Contains(w.Header().Get("Content-Security-Policy"), "127.0.0.1") || strings.Contains(w.Body.String(), "vm_control") {
		t.Error("a device request allows more than it should")
	}
	expectPage(t, v.send(http.MethodPost, "/cli", answer("approve", "code", code)), http.StatusOK, "Approved.")
	_, code = startCLILogin(t, s, auth.NewCLILogin{Device: true, Scope: auth.ScopeRead})
	expectPage(t, v.send(http.MethodPost, "/cli", answer("deny", "code", code)), http.StatusOK, "Denied.")

	for range 5 {
		w = v.send(http.MethodPost, "/cli", url.Values{"code": {"BBBB-BBBB"}})
	}
	expectPage(t, w, http.StatusTooManyRequests, "Too many failed attempts")
	v.header.Set("Content-Type", "text/plain")
	expectPage(t, v.send(http.MethodPost, "/cli", url.Values{}), http.StatusUnsupportedMediaType)
}

// TestCLILoginAdminScope checks that the admin scope is never given
// without being picked.
func TestCLILoginAdminScope(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	c, _ := startCLILogin(t, s, auth.NewCLILogin{Scope: auth.ScopeAdmin})
	page := "/cli/" + c.ID
	admin := signedInAdmin(t, s)
	w := admin.send(http.MethodGet, page, nil)
	expectPage(t, w, http.StatusOK, `value="admin" required>`)
	if strings.Contains(w.Body.String(), " checked") {
		t.Error("a scope is preselected")
	}
	expectPage(t, admin.send(http.MethodPost, page, answer("approve", "scope", "")), http.StatusBadRequest)
	dev := signedInDeveloper(t, s)
	w = dev.send(http.MethodGet, page, nil)
	expectPage(t, w, http.StatusOK, "which only admins can give")
	if strings.Contains(w.Body.String(), `value="admin"`) {
		t.Error("a developer is offered admin")
	}
	if w := admin.send(http.MethodPost, page, answer("approve", "scope", "admin")); w.Code != http.StatusSeeOther {
		t.Errorf("an admin's choice = %d", w.Code)
	}
}

func TestCLILoginPageFailure(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	_, code := startCLILogin(t, s, auth.NewCLILogin{Device: true, Scope: auth.ScopeRead})
	signedInDeveloper(t, s)
	// The approval can't be audited, so it isn't given.
	u, err := s.svc.ListUsers(context.Background(), "", 10)
	if err != nil {
		t.Fatal(err)
	}
	p := &auth.Principal{User: u[0], Role: u[0].Role, Method: auth.MethodSession}
	if err := s.st.Close(); err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodPost, "/cli", strings.NewReader(answer("approve", "code", code).Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	s.u.cliLoginForm(w, r.WithContext(auth.WithPrincipal(r.Context(), p)))
	expectPage(t, w, http.StatusInternalServerError, "Something went wrong")
}

// TestCLILoginAddress checks that the page shows the address that
// connected, never what an untrusted X-Forwarded-For says, and warns when
// it isn't the browser's, which is 192.0.2.1 here.
func TestCLILoginAddress(t *testing.T) {
	t.Parallel()
	const maybe, warning = "which may be a proxy's", "data-other-address"
	for name, c := range map[string]struct {
		trust                 []string
		peer, cliFor, browser string
		want, not             []string
	}{
		"no proxy, forged header": {nil, "203.0.113.9", "192.0.2.1", "",
			[]string{`<span class="mono">203.0.113.9</span><span class="muted">, ` + maybe, warning, `browser, <span class="mono">192.0.2.1</span>. `}, nil},
		"no proxy, same computer": {nil, "192.0.2.1", "", "", []string{"192.0.2.1"}, []string{maybe, warning}},
		"shared untrusted proxy":  {nil, "192.0.2.1", "198.51.100.4", "198.51.100.5", []string{"192.0.2.1", maybe}, []string{warning, "198.51.100."}},
		"browser through an untrusted proxy": {nil, "203.0.113.9", "", "198.51.100.5",
			[]string{"203.0.113.9", warning, `<span class="mono">192.0.2.1</span>, ` + maybe}, []string{"198.51.100.5"}},
		"trusted proxy, same client": {[]string{"192.0.2.1"}, "192.0.2.1", "198.51.100.4", "198.51.100.4",
			[]string{"198.51.100.4"}, []string{maybe, warning, "192.0.2.1"}},
		"trusted proxy, other client": {[]string{"192.0.2.1"}, "192.0.2.1", "198.51.100.4", "198.51.100.5",
			[]string{"198.51.100.4", warning, "198.51.100.5"}, []string{maybe, "192.0.2.1"}},
		"past the trusted proxy, forged header": {[]string{"192.0.2.1"}, "203.0.113.9", "198.51.100.5", "198.51.100.5",
			[]string{"203.0.113.9", maybe, warning}, nil},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := newSite(t)
			v := signedInDeveloper(t, s)
			s.cfg.Auth.Proxy.TrustedProxiesExplicit, s.cfg.Auth.Proxy.TrustedProxies = c.trust != nil, c.trust
			r := httptest.NewRequest(http.MethodPost, "/api/cli-login", nil)
			r.RemoteAddr = c.peer + ":99"
			if c.cliFor != "" {
				r.Header.Set("X-Forwarded-For", c.cliFor)
			}
			if c.browser != "" {
				v.header.Set("X-Forwarded-For", c.browser)
			}
			got, _, err := s.svc.StartCLILogin(r, auth.NewCLILogin{Scope: auth.ScopeRead, Challenge: strings.Repeat("c", 43), Port: 40000, State: strings.Repeat("s", 43)})
			if err != nil {
				t.Fatal(err)
			}
			w := v.send(http.MethodGet, "/cli/"+got.ID, nil)
			expectPage(t, w, http.StatusOK, c.want...)
			for _, not := range c.not {
				if strings.Contains(w.Body.String(), not) {
					t.Errorf("the page has %q", not)
				}
			}
		})
	}
}

// TestCLILoginApprovalsPage checks that the page explains the limit of
// approved requests, and keeps the form.
func TestCLILoginApprovalsPage(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	v := signedInDeveloper(t, s)
	in := auth.NewCLILogin{Device: true, Scope: auth.ScopeRead}
	for range 9 {
		_, code := startCLILogin(t, s, in)
		expectPage(t, v.send(http.MethodPost, "/cli", answer("approve", "code", code)), http.StatusOK, "Approved.")
	}
	c, _ := startCLILogin(t, s, auth.NewCLILogin{Scope: auth.ScopeRead})
	if w := v.send(http.MethodPost, "/cli/"+c.ID, answer("approve")); w.Code != http.StatusSeeOther {
		t.Fatalf("the tenth = %d", w.Code)
	}
	r := httptest.NewRequest(http.MethodPost, "/api/cli-login", nil)
	in.Challenge = strings.Repeat("c", 43)
	_, code, err := s.svc.StartCLILogin(r, in)
	if err != nil {
		t.Fatal(err)
	}
	expectPage(t, v.send(http.MethodPost, "/cli", answer("approve", "code", code)), http.StatusConflict,
		"You have approved the most sign-ins", `name="answer" value="approve"`)
}

// TestCLILoginTemporaryPassword checks that a user who must choose a new
// password first still gets to the CLI's page.
func TestCLILoginTemporaryPassword(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	c, _ := startCLILogin(t, s, auth.NewCLILogin{Scope: auth.ScopeRead})
	page := "/cli/" + c.ID
	next := "?next=" + url.QueryEscape(page)
	v := s.visitor()
	expectRedirect(t, v.send(http.MethodPost, "/login", url.Values{"username": {"admin"}, "password": {adminPassword}, "next": {page}}), auth.PasswordPage+next)
	expectRedirect(t, v.send(http.MethodGet, page, nil), auth.PasswordPage+next)
	hidden := `name="next" value="` + page + `"`
	expectPage(t, v.send(http.MethodGet, auth.PasswordPage+next, nil), http.StatusOK, hidden)
	expectPage(t, v.send(http.MethodGet, auth.PasswordPage+"?next=//evil.example.com", nil), http.StatusOK, `name="next" value="/"`)
	form := url.Values{"new_password": {"one new password"}, "confirm_password": {"another"}, "next": {page}}
	expectPage(t, v.send(http.MethodPost, auth.PasswordPage, form), http.StatusBadRequest, hidden)
	form.Set("confirm_password", "one new password")
	expectRedirect(t, v.send(http.MethodPost, auth.PasswordPage, form), page)
	expectPage(t, v.send(http.MethodGet, page, nil), http.StatusOK, c.CheckCode)
}

func TestPasswordNextIsLocal(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	v := s.visitor()
	expectRedirect(t, v.send(http.MethodPost, "/login", url.Values{"username": {"admin"}, "password": {adminPassword}}), auth.PasswordPage)
	expectRedirect(t, v.send(http.MethodPost, auth.PasswordPage, url.Values{"new_password": {"one new password"},
		"confirm_password": {"one new password"}, "next": {"https://evil.example.com/"}}), "/")
}
