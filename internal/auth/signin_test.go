package auth

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/config"
)

func TestSignInAndSessions(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	u := e.addUser("vera", RoleDeveloper, false)
	b := e.browser()
	if w := b.signIn("VERA", testPassword); w.Code != http.StatusOK {
		t.Fatalf("sign in: %d %s", w.Code, w.Body)
	}
	c := b.cookies[CookiePlain]
	if c == nil || !c.HttpOnly || c.SameSite != http.SameSiteLaxMode || c.MaxAge != int((7*24*time.Hour).Seconds()) {
		t.Fatalf("cookie = %+v", c)
	}
	me := b.me()
	if me["username"] != "vera" || me["method"] != MethodSession || me["actor"] != "user" {
		t.Fatalf("me = %v", me)
	}
	if !contains(e.actions(), "auth.sign_in success user") {
		t.Errorf("actions = %v", e.actions())
	}

	// The idle timeout slides with use, up to the absolute lifetime.
	for range 4 {
		e.clock.Advance(6 * 24 * time.Hour)
		if b.me() == nil {
			t.Fatalf("session ended at %s", e.clock.Now())
		}
	}
	e.clock.Advance(6 * 24 * time.Hour) // 30 days after sign-in
	if b.me() != nil {
		t.Error("session outlived the absolute lifetime")
	}

	// Idle for longer than the idle timeout ends it.
	b2 := e.browser()
	b2.signIn("vera", testPassword)
	e.clock.Advance(7*24*time.Hour + time.Second)
	if b2.me() != nil {
		t.Error("session outlived the idle timeout")
	}

	// Expired sessions are deleted by Run's hourly sweep.
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { e.svc.Run(ctx); close(done) }()
	if err := e.logs.WaitFor(wait(t), "deleted expired sessions"); err != nil {
		t.Fatal(err)
	}
	cancel()
	<-done
	if n := e.sessions(u.ID); n != 0 {
		t.Errorf("%d sessions left", n)
	}
}

func wait(t *testing.T) context.Context {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	t.Cleanup(cancel)
	return ctx
}

func TestSignOut(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	b, u := e.signedIn("vera", RoleDeveloper)
	if w := b.do(http.MethodDelete, "/api/session", ""); w.Code != http.StatusNoContent {
		t.Fatalf("sign out: %d", w.Code)
	}
	if b.me() != nil || e.sessions(u.ID) != 0 {
		t.Error("still signed in")
	}
	// Signing out without a session only clears the cookie.
	if w := e.browser().do(http.MethodDelete, "/api/session", ""); w.Code != http.StatusNoContent {
		t.Errorf("anonymous sign out: %d", w.Code)
	}
	acts := e.actions()
	if !contains(acts, "auth.sign_out success user") || len(acts) != 2 {
		t.Errorf("actions = %v", acts)
	}
}

func TestSignInFailures(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	e.addUser("vera", RoleDeveloper, false)
	dis := e.addUser("gone", RoleDeveloper, false)
	if _, err := e.svc.SetDisabled(context.Background(), &Principal{User: User{ID: "admin"}}, dis.ID, true); err != nil {
		t.Fatal(err)
	}
	proxyUser := User{ID: "p", Username: "proxied", Role: RoleDeveloper, Source: SourceProxy, CreatedAt: start}
	if err := insertTestUser(e, &proxyUser); err != nil {
		t.Fatal(err)
	}
	b := e.browser()
	for _, c := range [][2]string{{"vera", "wrong password"}, {"nobody", testPassword}, {"gone", testPassword},
		{"proxied", testPassword}, {"../bad", testPassword}, {"vera", strings.Repeat("x", 1025)}} {
		if w := b.signIn(c[0], c[1]); w.Code != http.StatusUnauthorized || !strings.Contains(w.Body.String(), "bad_credentials") {
			t.Errorf("sign in %s: %d %s", c[0], w.Code, w.Body)
		}
	}
	if !contains(e.actions(), "auth.sign_in failure anonymous") {
		t.Errorf("actions = %v", e.actions())
	}
	if w := b.do(http.MethodPost, "/api/session", "{"); w.Code != http.StatusBadRequest {
		t.Errorf("bad body: %d", w.Code)
	}
}

func TestSignInRateLimit(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	e.addUser("vera", RoleDeveloper, false)
	b := e.browser()
	for range pairMaxFailures {
		b.signIn("vera", "wrong password")
	}
	w := b.signIn("vera", testPassword)
	if w.Code != http.StatusTooManyRequests {
		t.Fatalf("after 5 failures: %d", w.Code)
	}
	if !contains(e.actions(), "auth.sign_in_blocked failure anonymous") {
		t.Errorf("actions = %v", e.actions())
	}
	// Another client isn't held back.
	other := e.browser()
	other.remote = "198.51.100.1:1"
	if w := other.signIn("vera", testPassword); w.Code != http.StatusOK {
		t.Errorf("another client: %d", w.Code)
	}
	e.clock.Advance(time.Minute)
	if w := b.signIn("vera", testPassword); w.Code != http.StatusOK {
		t.Errorf("after the block: %d", w.Code)
	}
	// A full limiter fails closed.
	e2 := newEnv(t, nil, func(o *Options) { o.LimiterCapacity = 1 })
	b1, b2 := e2.browser(), e2.browser()
	b2.remote = "[2001:db8::1]:1"
	for range ipMaxFailures {
		b1.signIn("x", "wrong password")
	}
	if w := b2.signIn("y", "wrong password"); w.Code != http.StatusTooManyRequests {
		t.Errorf("full limiter: %d", w.Code)
	}
}

func insertTestUser(e *env, u *User) error {
	tx, err := e.st.DB().Begin()
	if err != nil {
		return err
	}
	if err := insertUser(context.Background(), tx, u, e.cfg.Users.UIDBase); err != nil {
		_ = tx.Rollback()
		return err
	}
	return tx.Commit()
}

func TestMaxSessionsPerUser(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	u := e.addUser("vera", RoleDeveloper, false)
	first := e.browser()
	first.signIn("vera", testPassword)
	for range MaxSessionsPerUser {
		e.clock.Advance(time.Second)
		e.browser().signIn("vera", testPassword)
	}
	if n := e.sessions(u.ID); n != MaxSessionsPerUser {
		t.Errorf("%d sessions, want %d", n, MaxSessionsPerUser)
	}
	if first.me() != nil {
		t.Error("the oldest session survived")
	}
}

func TestGate(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	anon := e.browser()
	for _, tt := range []struct {
		method, path string
		status       int
		location     string
	}{
		{http.MethodGet, "/healthz", http.StatusOK, ""},
		{http.MethodHead, "/healthz", http.StatusOK, ""},
		{http.MethodGet, "/open", http.StatusOK, ""},
		{http.MethodGet, "/page?x=1", http.StatusSeeOther, "/login?next=%2Fpage%3Fx%3D1"},
		{http.MethodGet, "/", http.StatusSeeOther, "/login"},
		{http.MethodGet, "/api/me", http.StatusUnauthorized, ""},
		{http.MethodPost, "/api/thing", http.StatusUnauthorized, ""},
		{http.MethodGet, "/nowhere", http.StatusSeeOther, "/login?next=%2Fnowhere"},
		{http.MethodGet, "/api/nowhere", http.StatusUnauthorized, ""},
	} {
		w := anon.do(tt.method, tt.path, "")
		if w.Code != tt.status || w.Header().Get("Location") != tt.location {
			t.Errorf("%s %s = %d %q, want %d %q", tt.method, tt.path, w.Code, w.Header().Get("Location"), tt.status, tt.location)
		}
	}
	anon.header.Set("HX-Request", "true")
	if w := anon.do(http.MethodGet, "/page", ""); w.Code != http.StatusUnauthorized {
		t.Errorf("htmx request: %d", w.Code)
	}
	anon.header.Del("HX-Request")
	anon.header.Set("Accept", "text/event-stream")
	if w := anon.do(http.MethodGet, "/page", ""); w.Code != http.StatusUnauthorized {
		t.Errorf("event stream request: %d", w.Code)
	}
	anon.header.Del("Accept")

	b, _ := e.signedIn("vera", RoleDeveloper)
	if w := b.do(http.MethodGet, "/nowhere", ""); w.Code != http.StatusNotFound {
		t.Errorf("signed-in unknown path: %d", w.Code)
	}
	if w := b.do(http.MethodPost, "/api/thing", ""); w.Code != http.StatusNoContent {
		t.Errorf("signed-in write: %d", w.Code)
	}
	// Cross-origin writes are refused.
	b.header.Set("Sec-Fetch-Site", "cross-site")
	if w := b.do(http.MethodPost, "/api/thing", ""); w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "cross_origin") {
		t.Errorf("cross-site write: %d %s", w.Code, w.Body)
	}
	if w := b.do(http.MethodGet, "/api/me", ""); w.Code != http.StatusOK {
		t.Errorf("cross-site read: %d", w.Code)
	}
	b.header.Del("Sec-Fetch-Site")
	b.header.Set("Origin", "https://evil.example")
	if w := b.do(http.MethodPost, "/api/thing", ""); w.Code != http.StatusForbidden {
		t.Errorf("foreign origin write: %d", w.Code)
	}
}

func TestMustChangePassword(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	e.addUser("vera", RoleDeveloper, true)
	b := e.browser()
	b.signIn("vera", testPassword)
	if w := b.do(http.MethodGet, "/page", ""); w.Code != http.StatusSeeOther || w.Header().Get("Location") != PasswordPage+"?next=%2Fpage" {
		t.Errorf("page: %d %s", w.Code, w.Header().Get("Location"))
	}
	if w := b.do(http.MethodPost, "/api/thing", ""); w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "password_change_required") {
		t.Errorf("write: %d %s", w.Code, w.Body)
	}
	if b.me() == nil {
		t.Error("GET /api/me refused")
	}
	// A forced change needs no current password, but a new one.
	if w := b.do(http.MethodPost, "/api/me/password", jsonBody(map[string]string{"new": testPassword})); w.Code != http.StatusBadRequest {
		t.Errorf("same password: %d", w.Code)
	}
	if w := b.do(http.MethodPost, "/api/me/password", jsonBody(map[string]string{"new": "short"})); w.Code != http.StatusBadRequest {
		t.Errorf("short password: %d", w.Code)
	}
	if w := b.do(http.MethodPost, "/api/me/password", jsonBody(map[string]string{"new": "a brand new password"})); w.Code != http.StatusNoContent {
		t.Fatalf("change: %d %s", w.Code, w.Body)
	}
	if w := b.do(http.MethodGet, "/page", ""); w.Code != http.StatusOK {
		t.Errorf("page after the change: %d", w.Code)
	}
	if !contains(e.actions(), "user.password_change success user") {
		t.Errorf("actions = %v", e.actions())
	}
}

func TestChangePassword(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	b, u := e.signedIn("vera", RoleDeveloper)
	other := e.browser()
	other.signIn("vera", testPassword)
	body := func(cur, next string) string { return jsonBody(map[string]string{"current": cur, "new": next}) }
	if w := b.do(http.MethodPost, "/api/me/password", body("wrong", "a brand new password")); w.Code != http.StatusBadRequest ||
		!strings.Contains(w.Body.String(), "wrong_current_password") {
		t.Errorf("wrong current: %d %s", w.Code, w.Body)
	}
	if w := b.do(http.MethodPost, "/api/me/password", body(testPassword, "a brand new password")); w.Code != http.StatusNoContent {
		t.Fatalf("change: %d %s", w.Code, w.Body)
	}
	if b.me() == nil || other.me() != nil || e.sessions(u.ID) != 1 {
		t.Error("the change didn't keep this session and end the other")
	}
	if w := e.browser().signIn("vera", "a brand new password"); w.Code != http.StatusOK {
		t.Errorf("sign in with the new password: %d", w.Code)
	}
	// Wrong current passwords are rate-limited.
	for range pairMaxFailures {
		b.do(http.MethodPost, "/api/me/password", body("wrong", "another new password"))
	}
	if w := b.do(http.MethodPost, "/api/me/password", body("a brand new password", "another new password")); w.Code != http.StatusTooManyRequests {
		t.Errorf("after 5 wrong guesses: %d", w.Code)
	}
}

func TestBootstrap(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	t.Run("bare name gets a logged password", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t, func(c *config.Config) { c.Auth.BootstrapAdmin = config.BootstrapAdmin{Name: "admin"} })
		if err := e.svc.Bootstrap(ctx); err != nil {
			t.Fatal(err)
		}
		u := e.user("admin")
		if u.Role != RoleAdmin || !u.MustChangePassword || u.UID != 10000 || u.GID != 10000 {
			t.Fatalf("admin = %+v", u)
		}
		logs := e.logs.String()
		i := strings.Index(logs, `"temporary_password":"`)
		if i < 0 {
			t.Fatalf("no password in the log:\n%s", logs)
		}
		pw := logs[i+len(`"temporary_password":"`):]
		pw = pw[:strings.Index(pw, `"`)]
		b := e.browser()
		if w := b.signIn("admin", pw); w.Code != http.StatusOK {
			t.Fatalf("sign in with the logged password: %d", w.Code)
		}
		if !contains(e.actions(), "auth.bootstrap success system") {
			t.Errorf("actions = %v", e.actions())
		}
		// With an enabled admin, it is ignored.
		if err := e.svc.Bootstrap(ctx); err != nil || !strings.Contains(e.logs.String(), "is ignored") {
			t.Errorf("second bootstrap: %v", err)
		}
	})
	t.Run("name and password recover a disabled admin", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t, func(c *config.Config) {
			c.Auth.BootstrapAdmin = config.BootstrapAdmin{Name: "vera", Password: "a given password"}
		})
		u := e.addUser("vera", RoleDeveloper, false)
		b := e.browser()
		b.signIn("vera", testPassword)
		if err := e.svc.Bootstrap(ctx); err != nil {
			t.Fatal(err)
		}
		got := e.user("vera")
		if got.Role != RoleAdmin || !got.MustChangePassword || b.me() != nil || got.UID != u.UID {
			t.Errorf("recovered = %+v", got)
		}
		if w := e.browser().signIn("vera", "a given password"); w.Code != http.StatusOK {
			t.Errorf("sign in: %d", w.Code)
		}
		if strings.Contains(e.logs.String(), "a given password") {
			t.Error("a given password was logged")
		}
	})
	t.Run("nothing set", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t, nil)
		if err := e.svc.Bootstrap(ctx); err != nil || !strings.Contains(e.logs.String(), "there is no enabled admin") {
			t.Errorf("Bootstrap = %v\n%s", err, e.logs.String())
		}
		e2 := newEnv(t, func(c *config.Config) { c.Auth.Proxy.AdminGroup = "admins" })
		if err := e2.svc.Bootstrap(ctx); err != nil || strings.Contains(e2.logs.String(), "there is no enabled admin") {
			t.Errorf("Bootstrap with an admin group = %v", err)
		}
	})
}

func proxyConfig(c *config.Config) {
	c.Auth.Proxy = config.AuthProxy{UserHeader: "X-Forwarded-User", GroupsHeader: "X-Forwarded-Groups", AdminGroup: "ops",
		TrustedProxies: []string{"10.0.0.1"}, TrustedProxiesExplicit: true}
}

func TestProxySignIn(t *testing.T) {
	t.Parallel()
	e := newEnv(t, proxyConfig)
	b := e.browser()
	b.remote = "10.0.0.1:5000"
	b.header.Set("X-Forwarded-User", "carol")
	me := b.me()
	if me["username"] != "carol" || me["method"] != MethodProxy || me["role"] != RoleDeveloper {
		t.Fatalf("me = %v", me)
	}
	u := e.user("carol")
	if u.Source != SourceProxy || u.UID != 10000 {
		t.Errorf("proxy user = %+v", u)
	}
	b.header.Set("X-Forwarded-Groups", "dev, ops")
	if me := b.me(); me["role"] != RoleAdmin || me["group_admin"] != true {
		t.Errorf("admin group: %v", me)
	}
	// Outside a request, the group's role counts for an hour.
	stored := e.user("carol")
	if stored.Role == RoleAdmin || !e.svc.StillAdmin(stored) {
		t.Errorf("a member of the admin group is no admin: %+v", stored)
	}
	e.clock.Advance(groupAdminFor + time.Second)
	if e.svc.StillAdmin(stored) {
		t.Error("the group's role never ends")
	}
	b.me()
	if !e.svc.StillAdmin(stored) {
		t.Error("a new request doesn't count")
	}
	b.header.Set("X-Forwarded-Groups", "dev")
	b.me()
	if e.svc.StillAdmin(stored) {
		t.Error("leaving the group doesn't end the role")
	}
	b.header.Set("X-Forwarded-Groups", "dev, ops")
	if e.svc.StillAdmin(User{ID: "x", Role: RoleAdmin, DisabledAt: e.clock.Now()}) || !e.svc.StillAdmin(User{ID: "x", Role: RoleAdmin}) {
		t.Error("a stored admin counts unless disabled")
	}
	if !contains(e.actions(), "user.proxy_create success user") {
		t.Errorf("actions = %v", e.actions())
	}

	// From an untrusted peer the header is ignored.
	untrusted := e.browser()
	untrusted.header.Set("X-Forwarded-User", "carol")
	if untrusted.me() != nil {
		t.Error("an untrusted peer signed in through the header")
	}

	for name, set := range map[string]func(h http.Header){
		"duplicate user": func(h http.Header) { h.Add("X-Forwarded-User", "carol"); h.Add("X-Forwarded-User", "dave") },
		"duplicate groups": func(h http.Header) {
			h.Set("X-Forwarded-User", "carol")
			h.Add("X-Forwarded-Groups", "a")
			h.Add("X-Forwarded-Groups", "b")
		},
		"huge groups": func(h http.Header) {
			h.Set("X-Forwarded-User", "carol")
			h.Set("X-Forwarded-Groups", strings.Repeat("g", 9000))
		},
		"many groups": func(h http.Header) {
			h.Set("X-Forwarded-User", "carol")
			h.Set("X-Forwarded-Groups", strings.Repeat("g,", 300))
		},
		"invalid name": func(h http.Header) { h.Set("X-Forwarded-User", "../etc") },
	} {
		p := e.browser()
		p.remote = "10.0.0.1:5000"
		set(p.header)
		if w := p.do(http.MethodGet, "/api/me", ""); w.Code != http.StatusForbidden {
			t.Errorf("%s: %d", name, w.Code)
		}
	}
	if _, err := e.svc.SetDisabled(context.Background(), &Principal{User: User{ID: "x"}}, u.ID, true); err != nil {
		t.Fatal(err)
	}
	if w := b.do(http.MethodGet, "/api/me", ""); w.Code != http.StatusForbidden {
		t.Errorf("disabled proxy user: %d", w.Code)
	}
	if !contains(e.actions(), "auth.proxy failure anonymous") {
		t.Errorf("actions = %v", e.actions())
	}
	// A proxy user has no password to change.
	e2 := newEnv(t, proxyConfig)
	p := e2.browser()
	p.remote = "10.0.0.1:5000"
	p.header.Set("X-Forwarded-User", "erin")
	if w := p.do(http.MethodPost, "/api/me/password", jsonBody(map[string]string{"new": "a brand new password"})); w.Code != http.StatusForbidden {
		t.Errorf("proxy password change: %d", w.Code)
	}
}

func TestExtraAuthenticator(t *testing.T) {
	t.Parallel()
	var e *env
	tokens := AuthenticatorFunc(func(_ http.ResponseWriter, r *http.Request) (*Principal, error) {
		switch r.Header.Get("Authorization") {
		case "Bearer tp_good":
			return &Principal{User: e.user("vera"), Role: RoleDeveloper, Method: MethodToken, TokenID: "t1", Scope: ScopeRead}, nil
		case "Bearer tp_bad":
			return nil, &Denial{Status: http.StatusUnauthorized, Code: "unauthorized", Message: "bad token", Action: "auth.token", Reason: "unknown"}
		case "Bearer tp_broken":
			return nil, context.DeadlineExceeded
		}
		return nil, nil
	})
	e = newEnv(t, nil, func(o *Options) { o.Authenticators = []Authenticator{tokens} })
	e.addUser("vera", RoleDeveloper, false)
	b := e.browser()
	b.header.Set("Authorization", "Bearer tp_good")
	if me := b.me(); me["method"] != MethodToken || me["actor"] != "token" {
		t.Errorf("token me = %v", me)
	}
	b.header.Set("Authorization", "Bearer tp_bad")
	if w := b.do(http.MethodGet, "/api/me", ""); w.Code != http.StatusUnauthorized {
		t.Errorf("bad token: %d", w.Code)
	}
	b.header.Set("Authorization", "Bearer tp_broken")
	if w := b.do(http.MethodGet, "/api/me", ""); w.Code != http.StatusInternalServerError {
		t.Errorf("broken authenticator: %d", w.Code)
	}
}

func TestMiddlewareHelpers(t *testing.T) {
	t.Parallel()
	errU, errF := context.Canceled, context.DeadlineExceeded
	check := AdminCheck(errU, errF)
	r, _ := http.NewRequest(http.MethodGet, "/", nil)
	if check(r) != errU {
		t.Error("no principal")
	}
	dev := &Principal{User: User{ID: "d"}, Role: RoleDeveloper, Method: MethodSession}
	admin := &Principal{User: User{ID: "a"}, Role: RoleAdmin, Method: MethodToken}
	if check(r.WithContext(WithPrincipal(r.Context(), dev))) != errF || check(r.WithContext(WithPrincipal(r.Context(), admin))) != nil {
		t.Error("AdminCheck")
	}
	ok := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusTeapot) })
	for _, tt := range []struct {
		h    http.Handler
		p    *Principal
		want int
	}{
		{RequireAdmin(ok), nil, http.StatusUnauthorized},
		{RequireAdmin(ok), dev, http.StatusForbidden},
		{RequireAdmin(ok), admin, http.StatusTeapot},
		{RequireSession(ok), admin, http.StatusForbidden},
		{RequireSession(ok), dev, http.StatusTeapot},
	} {
		w := &recorder{}
		req := r
		if tt.p != nil {
			req = r.WithContext(WithPrincipal(r.Context(), tt.p))
		}
		tt.h.ServeHTTP(w, req)
		if w.code != tt.want {
			t.Errorf("got %d, want %d", w.code, tt.want)
		}
	}
}

type recorder struct {
	code int
	h    http.Header
}

func (r *recorder) Header() http.Header {
	if r.h == nil {
		r.h = http.Header{}
	}
	return r.h
}
func (r *recorder) Write(b []byte) (int, error) { return len(b), nil }
func (r *recorder) WriteHeader(c int)           { r.code = c }

// TestPublicRoutesDontSlide checks a signed-in request to a public
// route, whose response may be cached publicly, carries no session
// cookie, while other routes still slide the session.
func TestPublicRoutesDontSlide(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	b, _ := e.signedIn("vera", RoleDeveloper)
	e.clock.Advance(2 * time.Minute)
	for _, path := range []string{"/oidc/jwks", "/static/app.css"} {
		w := b.do(http.MethodGet, path, "")
		if w.Code != http.StatusOK || w.Header().Get("Set-Cookie") != "" {
			t.Errorf("%s = %d, Set-Cookie %q", path, w.Code, w.Header().Get("Set-Cookie"))
		}
	}
	if w := b.do(http.MethodGet, "/api/me", ""); w.Header().Get("Set-Cookie") == "" {
		t.Error("a signed-in route didn't slide the session")
	}
}
