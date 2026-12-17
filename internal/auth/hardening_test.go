package auth

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/config"
)

func TestProxyRefusesBuiltinAccounts(t *testing.T) {
	t.Parallel()
	e := newEnv(t, func(c *config.Config) {
		proxyConfig(c)
		c.Auth.BootstrapAdmin = config.BootstrapAdmin{Name: "admin", Password: "the bootstrap password"}
	})
	if err := e.svc.Bootstrap(context.Background()); err != nil {
		t.Fatal(err)
	}
	e.addUser("vera", RoleDeveloper, false)
	for _, name := range []string{"admin", "Admin", "ADMIN", "vera", "Vera"} {
		p := e.browser()
		p.remote = "10.0.0.1:5000"
		p.header.Set("X-Forwarded-User", name)
		p.header.Set("X-Forwarded-Groups", "ops")
		if w := p.do(http.MethodGet, "/api/me", ""); w.Code != http.StatusForbidden {
			t.Errorf("proxy sign-in as %q = %d", name, w.Code)
		}
	}
	if u := e.user("admin"); u.Source != SourceBuiltin || u.Role != RoleAdmin {
		t.Errorf("the bootstrap admin changed: %+v", u)
	}
	if n := e.sessions(e.user("admin").ID); n != 0 {
		t.Errorf("the bootstrap admin has %d sessions", n)
	}
	if !strings.Contains(e.logs.String(), `"reason":"builtin_account"`) || !contains(e.actions(), "auth.proxy failure anonymous") {
		t.Errorf("the refusal wasn't logged and audited: %v", e.actions())
	}
	// The built-in accounts still sign in with their passwords.
	if w := e.browser().signIn("Admin", "the bootstrap password"); w.Code != http.StatusOK {
		t.Errorf("password sign-in = %d", w.Code)
	}
}

func TestProxyBlankHeader(t *testing.T) {
	t.Parallel()
	e := newEnv(t, proxyConfig)
	for _, v := range []string{"", "   ", "\t"} {
		p := e.browser()
		p.remote = "10.0.0.1:5000"
		p.header["X-Forwarded-User"] = []string{v}
		if w := p.do(http.MethodGet, "/open", ""); w.Code != http.StatusOK {
			t.Errorf("public route with user header %q = %d", v, w.Code)
		}
		if w := p.do(http.MethodGet, "/api/me", ""); w.Code != http.StatusUnauthorized {
			t.Errorf("/api/me with user header %q = %d", v, w.Code)
		}
	}
}

func TestForwardedWarning(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	b := e.browser()
	b.header.Set("X-Forwarded-For", "198.51.100.9")
	const msg = "auth.proxy.trusted_proxies is unset"
	b.do(http.MethodGet, "/open", "")
	b.do(http.MethodGet, "/open", "")
	if n := strings.Count(e.logs.String(), msg); n != 1 {
		t.Errorf("%d warnings, want 1", n)
	}
	e.clock.Advance(ForwardedWarnInterval)
	b.do(http.MethodGet, "/open", "")
	if n := strings.Count(e.logs.String(), msg); n != 2 {
		t.Errorf("%d warnings after the interval, want 2", n)
	}

	trusted := newEnv(t, proxyConfig)
	tb := trusted.browser()
	tb.header.Set("X-Forwarded-For", "198.51.100.9")
	tb.do(http.MethodGet, "/open", "")
	if strings.Contains(trusted.logs.String(), msg) {
		t.Error("warned with trusted_proxies set")
	}
}

func TestSessionCapTieAndExpired(t *testing.T) {
	t.Parallel()
	t.Run("same instant", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t, nil)
		u := e.addUser("vera", RoleDeveloper, false)
		var last *browser
		for range MaxSessionsPerUser + 3 {
			last = e.browser()
			if w := last.signIn("vera", testPassword); w.Code != http.StatusOK {
				t.Fatalf("sign in = %d", w.Code)
			}
		}
		if last.me() == nil {
			t.Error("the newest session was evicted")
		}
		if n := e.sessions(u.ID); n != MaxSessionsPerUser {
			t.Errorf("%d sessions", n)
		}
	})
	t.Run("expired first", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t, nil)
		u := e.addUser("vera", RoleDeveloper, false)
		idle := e.cfg.Auth.Session.IdleTimeout.Std()
		a := e.browser()
		a.signIn("vera", testPassword)
		e.clock.Advance(time.Second)
		e.browser().signIn("vera", testPassword) // idles out below
		e.clock.Advance(idle - 10*time.Second)
		if a.me() == nil { // slides a's expiry
			t.Fatal("a expired early")
		}
		e.clock.Advance(20 * time.Second)
		for range MaxSessionsPerUser - 1 {
			e.browser().signIn("vera", testPassword)
		}
		if a.me() == nil {
			t.Error("a live session was evicted while an expired one was kept")
		}
		if n := e.sessions(u.ID); n != MaxSessionsPerUser {
			t.Errorf("%d sessions", n)
		}
	})
}

func TestSetDisabledUnchanged(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	ctx := context.Background()
	admin := e.addUser("ada", RoleAdmin, false)
	dev := e.addUser("vera", RoleDeveloper, false)
	by := &Principal{User: admin, Role: RoleAdmin}
	before := len(e.actions())
	u, err := e.svc.SetDisabled(ctx, by, dev.ID, false)
	if err != nil || u.ID != dev.ID || u.Disabled() {
		t.Errorf("enabling an enabled user = %+v, %v", u, err)
	}
	if _, err := e.svc.SetDisabled(ctx, by, dev.ID, true); err != nil {
		t.Fatal(err)
	}
	first := e.user("vera")
	e.clock.Advance(time.Hour)
	if _, err := e.svc.SetDisabled(ctx, by, dev.ID, true); err != nil {
		t.Fatal(err)
	}
	if again := e.user("vera"); !again.DisabledAt.Equal(first.DisabledAt) || !again.VolumesDeleteAfter.Equal(first.VolumesDeleteAfter) {
		t.Errorf("disabling twice moved the dates: %+v", again)
	}
	if n := len(e.actions()) - before; n != 1 {
		t.Errorf("%d entries, want 1", n)
	}
}

func TestInviteHardening(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	accept := func(e *env, token, name string) int {
		return e.browser().do(http.MethodPost, "/api/invites/accept",
			jsonBody(map[string]string{"token": token, "username": name, "password": testPassword})).Code
	}
	invite := func(e *env, by User, role string) string {
		r := httptest.NewRequest(http.MethodPost, "/", nil)
		r = r.WithContext(WithPrincipal(r.Context(), &Principal{User: by, Role: by.Role}))
		token, _, err := e.svc.CreateInvite(r, role, 0)
		if err != nil {
			t.Fatal(err)
		}
		return token
	}

	t.Run("disabled inviter", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t, nil)
		a, b := e.addUser("ada", RoleAdmin, false), e.addUser("bo", RoleAdmin, false)
		token := invite(e, a, RoleDeveloper)
		if _, err := e.svc.SetDisabled(ctx, &Principal{User: b, Role: RoleAdmin}, a.ID, true); err != nil {
			t.Fatal(err)
		}
		if c := accept(e, token, "newbie"); c != http.StatusNotFound {
			t.Errorf("accept = %d", c)
		}
	})

	t.Run("demoted inviter", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t, nil)
		a, b := e.addUser("ada", RoleAdmin, false), e.addUser("bo", RoleAdmin, false)
		adminToken, devToken := invite(e, a, RoleAdmin), invite(e, a, RoleDeveloper)
		role := RoleDeveloper
		if _, err := e.svc.UpdateUser(ctx, &Principal{User: b, Role: RoleAdmin}, a.ID, UserChange{Role: &role}); err != nil {
			t.Fatal(err)
		}
		if c := accept(e, adminToken, "newadmin"); c != http.StatusNotFound {
			t.Errorf("admin invite from a demoted admin = %d", c)
		}
		if c := accept(e, devToken, "newdev"); c != http.StatusCreated {
			t.Errorf("developer invite from a demoted admin = %d", c)
		}
	})

	t.Run("bad tokens are rate-limited", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t, nil)
		a := e.addUser("ada", RoleAdmin, false)
		token := invite(e, a, RoleDeveloper)
		limited := false
		for i := range 20 {
			if c := accept(e, InvitePrefix+"wrong", "newbie"); c == http.StatusTooManyRequests {
				limited = i > 0
				break
			}
		}
		if !limited {
			t.Fatal("bad invite tokens were never rate-limited")
		}
		if c := accept(e, token, "newbie"); c != http.StatusTooManyRequests {
			t.Errorf("a good token while limited = %d", c)
		}
		e.clock.Advance(limitWindow + time.Minute)
		if c := accept(e, token, "newbie"); c != http.StatusCreated {
			t.Errorf("a good token after the window = %d", c)
		}
	})

	t.Run("busy hasher", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t, nil)
		a := e.addUser("ada", RoleAdmin, false)
		token := invite(e, a, RoleDeveloper)
		e.svc.hasher.slot <- struct{}{}
		// A bad token is refused before any hashing.
		if c := accept(e, InvitePrefix+"wrong", "newbie"); c != http.StatusNotFound {
			t.Errorf("a bad token while hashing is busy = %d", c)
		}
		// A good one doesn't wait for the slot.
		if c := accept(e, token, "newbie"); c != http.StatusTooManyRequests {
			t.Errorf("a good token while hashing is busy = %d", c)
		}
		e.svc.hasher.release()
		if c := accept(e, token, "newbie"); c != http.StatusCreated {
			t.Errorf("a good token after = %d", c)
		}
	})

	t.Run("revoke", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t, nil)
		a := e.addUser("ada", RoleAdmin, false)
		r := httptest.NewRequest(http.MethodPost, "/", nil)
		r = r.WithContext(WithPrincipal(r.Context(), &Principal{User: a, Role: RoleAdmin}))
		token, inv, err := e.svc.CreateInvite(r, RoleDeveloper, 0)
		if err != nil {
			t.Fatal(err)
		}
		if err := e.svc.RevokeInvite(ctx, inv.ID); err != nil {
			t.Fatal(err)
		}
		if err := e.svc.RevokeInvite(ctx, inv.ID); !errors.Is(err, ErrNotFound) {
			t.Errorf("revoking twice = %v", err)
		}
		if c := accept(e, token, "newbie"); c != http.StatusNotFound {
			t.Errorf("a revoked invite = %d", c)
		}
		if !contains(e.actions(), "invite.revoke success anonymous") {
			t.Errorf("actions = %v", e.actions())
		}
	})
}
