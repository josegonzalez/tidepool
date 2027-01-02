package ui

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/dotfiles"
	"github.com/josegonzalez/tidepool/internal/homecreds"
	"github.com/josegonzalez/tidepool/internal/homefiles"
	"github.com/josegonzalez/tidepool/internal/providers"
	"github.com/josegonzalez/tidepool/internal/secretstores"
	"github.com/josegonzalez/tidepool/internal/store"
	"github.com/josegonzalez/tidepool/internal/store/storetest"
	"github.com/josegonzalez/tidepool/internal/templates"
	"github.com/josegonzalez/tidepool/internal/vms"
)

const adminPassword = "correct horse battery"

type site struct {
	t      *testing.T
	cfg    *config.Config
	svc    *auth.Service
	clock  *clock.Fake
	h      http.Handler
	st     *store.Store
	rec    *audit.Recorder
	tpl    *templates.Service
	prov   *providers.Service
	creds  *homecreds.Service
	homes  *homefiles.Service
	stores *secretstores.Service
	dots   *dotfiles.Service
	u      *UI
}

func newSite(t *testing.T) *site {
	t.Helper()
	return newSiteWith(t, nil)
}

// newSiteWith is newSite with the keys page's Keys, when keys isn't
// nil; keys gets the site's store and clock.
func newSiteWith(t *testing.T, keys func(*store.Store, *clock.Fake) Keys) *site {
	t.Helper()
	return newSiteOn(t, storetest.New(t), clock.NewFake(time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)), keys, nil)
}

// newSiteOn is newSiteWith on the store st and clock fake, with mutate
// changing the UI's options when it isn't nil.
func newSiteOn(t *testing.T, st *store.Store, fake *clock.Fake, keys func(*store.Store, *clock.Fake) Keys, mutate func(*Options)) *site {
	t.Helper()
	s := &site{t: t, cfg: testConfig()}
	s.cfg.Storage.DataDir = t.TempDir()
	s.cfg.Auth.BootstrapAdmin = config.BootstrapAdmin{Name: "admin", Password: config.Secret(adminPassword)}
	logger := slog.New(slog.DiscardHandler)
	rec := audit.New(audit.Options{Store: st, Clock: fake, Logger: logger})
	tpl := templates.New(templates.Options{Store: st, Recorder: rec, Clock: fake, Logger: logger, Config: func() *config.Config { return s.cfg }})
	refs := func(ctx context.Context) ([]auth.TemplateRef, error) {
		list, err := tpl.Refs(ctx)
		out := make([]auth.TemplateRef, len(list))
		for i, r := range list {
			out[i] = auth.TemplateRef{ID: r.ID, Name: r.Name, Hidden: r.Hidden}
		}
		return out, err
	}
	svc, err := auth.New(context.Background(), auth.Options{Store: st, Recorder: rec, Clock: fake, Logger: logger,
		Config: func() *config.Config { return s.cfg }, HashParams: auth.HashParams{Memory: 64, Time: 1, Threads: 1}, Templates: refs})
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.Bootstrap(context.Background()); err != nil {
		t.Fatal(err)
	}
	prov := providers.New(providers.Options{Store: st, Recorder: rec, Clock: fake, Logger: logger,
		Config: func() *config.Config { return s.cfg }, InUse: tpl.UsingProvider, Needed: vms.NeedingProvider,
		New: func(config.Provider) (providers.Provider, error) { return nil, errors.New("not called") }})
	s.svc, s.clock, s.st, s.rec, s.tpl, s.prov = svc, fake, st, rec, tpl, prov
	s.creds = homecreds.New(homecreds.Options{Store: st, Recorder: rec, Key: make([]byte, providers.EnvKeySize), Clock: fake, Logger: logger})
	s.homes = homefiles.New(homefiles.Options{Store: st, Recorder: rec, Clock: fake})
	s.stores = secretstores.New(secretstores.Options{Store: st, Recorder: rec, Clock: fake, Key: make([]byte, providers.EnvKeySize),
		Config: func() *config.Config { return s.cfg }, Templates: tpl.SecretStoreUsers})
	s.dots = dotfiles.New(dotfiles.Options{Store: st, Recorder: rec, Clock: fake})
	o := Options{Logger: logger, Auth: svc, Audit: rec, Templates: tpl, Providers: prov, Clock: fake,
		Config: func() *config.Config { return s.cfg }, HomeCredentials: s.creds,
		Homes: s.homes, Secrets: s.stores, Dotfiles: s.dots}
	if keys != nil {
		o.Keys = keys(st, fake)
	}
	if mutate != nil {
		mutate(&o)
	}
	u, err := New(o)
	if err != nil {
		t.Fatal(err)
	}
	r := chi.NewRouter()
	r.Use(rec.Middleware(audit.MiddlewareOptions{ClientIP: func(*http.Request) string { return "192.0.2.1" }}), svc.Middleware)
	u.Mount(r)
	u.MountStreams(r)
	s.h, s.u = r, u
	return s
}

type visitor struct {
	s       *site
	cookies map[string]*http.Cookie
	header  http.Header
}

func (s *site) visitor() *visitor {
	return &visitor{s: s, cookies: map[string]*http.Cookie{}, header: http.Header{}}
}

func (v *visitor) send(method, target string, form url.Values) *httptest.ResponseRecorder {
	v.s.t.Helper()
	var req *http.Request
	if form != nil {
		req = httptest.NewRequest(method, target, strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	} else {
		req = httptest.NewRequest(method, target, nil)
	}
	for k, vals := range v.header {
		req.Header[k] = vals
	}
	for _, c := range v.cookies {
		req.AddCookie(c)
	}
	w := httptest.NewRecorder()
	v.s.h.ServeHTTP(w, req)
	for _, c := range w.Result().Cookies() {
		if c.MaxAge < 0 {
			delete(v.cookies, c.Name)
		} else {
			v.cookies[c.Name] = c
		}
	}
	return w
}

func expectRedirect(t *testing.T, w *httptest.ResponseRecorder, to string) {
	t.Helper()
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != to {
		t.Fatalf("got %d to %q, want 303 to %q: %s", w.Code, w.Header().Get("Location"), to, w.Body)
	}
}

func expectPage(t *testing.T, w *httptest.ResponseRecorder, status int, wants ...string) {
	t.Helper()
	if w.Code != status {
		t.Fatalf("status %d, want %d: %s", w.Code, status, w.Body)
	}
	checkPageFiles(t, w.Body.String())
	for _, want := range wants {
		if !strings.Contains(w.Body.String(), want) {
			t.Errorf("the page lacks %q", want)
		}
	}
}

func TestSignInAndOutPages(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	v := s.visitor()
	expectRedirect(t, v.send(http.MethodGet, "/", nil), "/login")
	w := v.send(http.MethodGet, "/login?next=/vms", nil)
	expectPage(t, w, http.StatusOK, "<title>Sign in · Tidepool</title>", `name="next" value="/vms"`, `action="/login"`)
	if strings.Contains(w.Body.String(), `aria-label="Main"`) || strings.Contains(w.Body.String(), `id="account-menu"`) {
		t.Error("the sign-in page shows the navigation")
	}
	expectPage(t, v.send(http.MethodPost, "/login", url.Values{"username": {"admin"}, "password": {"wrong password"}, "next": {"/vms"}}),
		http.StatusUnauthorized, "That username and password don&#39;t match.", `value="admin"`)
	// A temporary password leads to the password page first.
	expectRedirect(t, v.send(http.MethodPost, "/login", url.Values{"username": {"admin"}, "password": {adminPassword}, "next": {"/vms"}}), auth.PasswordPage+"?next=%2Fvms")
	expectRedirect(t, v.send(http.MethodGet, "/", nil), auth.PasswordPage)
	expectPage(t, v.send(http.MethodGet, auth.PasswordPage, nil), http.StatusOK, "Choose a new password", `name="new_password"`)
	expectPage(t, v.send(http.MethodPost, auth.PasswordPage, url.Values{"new_password": {"one new password"}, "confirm_password": {"another"}}),
		http.StatusBadRequest, "The two new passwords don&#39;t match.")
	expectPage(t, v.send(http.MethodPost, auth.PasswordPage, url.Values{"new_password": {"short"}, "confirm_password": {"short"}}),
		http.StatusBadRequest, "The new password must be at least 12 characters.")
	expectRedirect(t, v.send(http.MethodPost, auth.PasswordPage, url.Values{"new_password": {"one new password"}, "confirm_password": {"one new password"}}), "/")

	w = v.send(http.MethodGet, "/", nil)
	expectPage(t, w, http.StatusOK, `<span class="avatar" aria-hidden="true">A</span>admin`, `action="/logout"`, ">Sign out</button>")
	expectRedirect(t, v.send(http.MethodGet, "/login?next=/vms", nil), "/vms")
	// A voluntary change needs the current password.
	expectPage(t, v.send(http.MethodGet, auth.PasswordPage, nil), http.StatusOK, "Change your password", `name="current_password"`)
	expectPage(t, v.send(http.MethodPost, auth.PasswordPage, url.Values{"current_password": {"wrong"}, "new_password": {"two new password"},
		"confirm_password": {"two new password"}}), http.StatusBadRequest, "The current password is not right.")

	expectRedirect(t, v.send(http.MethodPost, "/logout", url.Values{}), "/login")
	expectRedirect(t, v.send(http.MethodGet, "/", nil), "/login")
	// Signing in again goes to next.
	expectRedirect(t, v.send(http.MethodPost, "/login", url.Values{"username": {"admin"}, "password": {"one new password"}, "next": {"//evil"}}), "/")
}

func TestFormRules(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	v := s.visitor()
	req := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(`{"username":"admin"}`))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	s.h.ServeHTTP(w, req)
	if w.Code != http.StatusUnsupportedMediaType {
		t.Errorf("JSON sign-in form: %d", w.Code)
	}
	big := url.Values{"username": {strings.Repeat("a", maxFormBody)}}
	if w := v.send(http.MethodPost, "/login", big); w.Code != http.StatusRequestEntityTooLarge || !strings.Contains(w.Body.String(), "The form is too large.") {
		t.Errorf("huge form: %d", w.Code)
	}
	for range 5 {
		v.send(http.MethodPost, "/login", url.Values{"username": {"admin"}, "password": {"wrong password"}})
	}
	expectPage(t, v.send(http.MethodPost, "/login", url.Values{"username": {"admin"}, "password": {adminPassword}}),
		http.StatusTooManyRequests, "Too many failed attempts. Try again in 1 minute(s).")
	// Forms from other sites are refused.
	v.header.Set("Sec-Fetch-Site", "cross-site")
	if w := v.send(http.MethodPost, "/login", url.Values{}); w.Code != http.StatusForbidden {
		t.Errorf("cross-site form: %d", w.Code)
	}
}

func TestInvitePages(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	admin := s.svc
	r := httptest.NewRequest(http.MethodPost, "/", nil)
	users, _ := admin.ListUsers(context.Background(), "", 1)
	r = r.WithContext(auth.WithPrincipal(r.Context(), &auth.Principal{User: users[0], Role: auth.RoleAdmin}))
	token, _, err := admin.CreateInvite(r, auth.RoleDeveloper, 0)
	if err != nil {
		t.Fatal(err)
	}
	v := s.visitor()
	expectPage(t, v.send(http.MethodGet, "/invite", nil), http.StatusNotFound, "This invite link is incomplete.")
	expectPage(t, v.send(http.MethodGet, "/invite?token="+token, nil), http.StatusOK, "Join Tidepool", `name="token" value="`+token+`"`)
	expectPage(t, v.send(http.MethodPost, "/invite", url.Values{"token": {token}, "username": {"vera"}, "password": {adminPassword},
		"confirm_password": {"different"}}), http.StatusBadRequest, "The two passwords don&#39;t match.")
	expectPage(t, v.send(http.MethodPost, "/invite", url.Values{"token": {token}, "username": {"admin"}, "password": {adminPassword},
		"confirm_password": {adminPassword}}), http.StatusConflict, "That username is taken.")
	expectPage(t, v.send(http.MethodPost, "/invite", url.Values{"token": {"tpi_nope"}, "username": {"vera"}, "password": {adminPassword},
		"confirm_password": {adminPassword}}), http.StatusNotFound, "This invite link is not valid")
	expectRedirect(t, v.send(http.MethodPost, "/invite", url.Values{"token": {token}, "username": {"vera"}, "password": {adminPassword},
		"confirm_password": {adminPassword}}), "/")
	expectPage(t, v.send(http.MethodGet, "/", nil), http.StatusOK, `<span class="avatar" aria-hidden="true">V</span>vera`)
	if w := v.send(http.MethodPost, "/invite", nil); w.Code != http.StatusUnsupportedMediaType {
		t.Errorf("invite without a form: %d", w.Code)
	}
	if w := v.send(http.MethodPost, auth.PasswordPage, nil); w.Code != http.StatusUnsupportedMediaType {
		t.Errorf("password without a form: %d", w.Code)
	}
}

func TestProxyUserPages(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	s.cfg.Auth.Proxy = config.AuthProxy{UserHeader: "X-User", TrustedProxies: []string{"192.0.2.0/24"}, TrustedProxiesExplicit: true}
	v := s.visitor()
	v.header.Set("X-User", "carol")
	if _, err := s.svc.UpdateProfile(context.Background(), mustUser(t, s, v), auth.Profile{DisplayName: ptr("Carol C")}); err != nil {
		t.Fatal(err)
	}
	w := v.send(http.MethodGet, "/", nil)
	expectPage(t, w, http.StatusOK, `<span class="avatar" aria-hidden="true">C</span>Carol C`)
	if strings.Contains(w.Body.String(), "Sign out") {
		t.Error("a proxy user is offered sign out")
	}
	expectPage(t, v.send(http.MethodGet, auth.PasswordPage, nil), http.StatusOK, "no Tidepool password")
	expectPage(t, v.send(http.MethodPost, auth.PasswordPage, url.Values{"new_password": {adminPassword}, "confirm_password": {adminPassword}}),
		http.StatusForbidden, "no Tidepool password")
	expectPage(t, v.send(http.MethodGet, "/invite?token=tpi_x", nil), http.StatusOK, "You are signed in as Carol C.")
}

func ptr[T any](v T) *T { return &v }

// mustUser returns the id of the visitor's proxy user, creating it.
func mustUser(t *testing.T, s *site, v *visitor) string {
	t.Helper()
	v.send(http.MethodGet, "/", nil)
	users, err := s.svc.ListUsers(context.Background(), "", 10)
	if err != nil {
		t.Fatal(err)
	}
	for _, u := range users {
		if u.Username == "carol" {
			return u.ID
		}
	}
	t.Fatal("no proxy user")
	return ""
}

func TestFormErrorFallback(t *testing.T) {
	t.Parallel()
	if status, _ := formError(context.Canceled); status != 0 {
		t.Errorf("unknown error status = %d", status)
	}
	if friendlyField("username") != "username" {
		t.Error("friendlyField")
	}
	s := newSite(t)
	u, _ := New(Options{Auth: s.svc, Logger: slog.New(slog.DiscardHandler)})
	w := httptest.NewRecorder()
	u.failForm(w, httptest.NewRequest(http.MethodGet, "/", nil), "login", "Sign in", formData{}, context.Canceled)
	if w.Code != http.StatusInternalServerError || !strings.Contains(w.Body.String(), "Something went wrong") {
		t.Errorf("failForm = %d %s", w.Code, w.Body)
	}
}
