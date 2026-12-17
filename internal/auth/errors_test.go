package auth

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net/http"
	"testing"

	"github.com/josegonzalez/tidepool/internal/config"
)

// breakTable makes a table unusable, so the code that reads or writes it
// fails as it would on a database error.
func (e *env) breakTable(table string) {
	e.t.Helper()
	if _, err := e.st.DB().Exec(`ALTER TABLE ` + table + ` RENAME TO broken_` + table); err != nil {
		e.t.Fatal(err)
	}
}

func TestDatabaseErrors(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	pub, _, _ := ed25519.GenerateKey(rand.Reader)

	t.Run("sessions", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t, func(c *config.Config) { c.Auth.BootstrapAdmin = config.BootstrapAdmin{Name: "vera"} })
		b, u := e.signedIn("vera", RoleDeveloper)
		forced := e.addUser("forced", RoleDeveloper, true)
		fb := e.browser()
		fb.signIn("forced", testPassword)
		e.clock.Advance(2 * 60 * 1e9)
		e.breakTable("web_sessions")
		if w := e.browser().signIn("vera", testPassword); w.Code != http.StatusInternalServerError {
			t.Errorf("sign in: %d", w.Code)
		}
		if w := b.do(http.MethodGet, "/api/me", ""); w.Code != http.StatusInternalServerError {
			t.Errorf("session lookup: %d", w.Code)
		}
		if _, err := deleteUserSessions(ctx, e.st.DB(), u.ID, ""); err == nil {
			t.Error("deleteUserSessions succeeded")
		}
		if _, err := deleteExpiredSessions(ctx, e.st.DB(), start); err == nil {
			t.Error("deleteExpiredSessions succeeded")
		}
		e.svc.deleteExpired(ctx)
		if _, err := e.svc.SetDisabled(ctx, &Principal{User: User{ID: "x"}}, forced.ID, true); err == nil {
			t.Error("SetDisabled succeeded")
		}
		if err := e.svc.Bootstrap(ctx); err == nil {
			t.Error("Bootstrap recovery succeeded")
		}
		r, _ := http.NewRequest(http.MethodPost, "/", nil)
		r = r.WithContext(WithPrincipal(ctx, &Principal{User: u, Method: MethodSession, sessionHash: "x"}))
		if err := e.svc.SignOut(&recorder{}, r); err == nil {
			t.Error("SignOut succeeded")
		}
		if err := e.svc.ChangePassword(&recorder{}, r, testPassword, "a brand new password"); err == nil {
			t.Error("ChangePassword succeeded")
		}
	})

	t.Run("users", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t, proxyConfig)
		admin := e.addUser("ada", RoleAdmin, false)
		e.breakTable("users")
		if w := e.browser().signIn("ada", testPassword); w.Code != http.StatusInternalServerError {
			t.Errorf("sign in: %d", w.Code)
		}
		p := e.browser()
		p.remote = "10.0.0.1:1"
		p.header.Set("X-Forwarded-User", "carol")
		if w := p.do(http.MethodGet, "/api/me", ""); w.Code != http.StatusInternalServerError {
			t.Errorf("proxy user: %d", w.Code)
		}
		if err := e.svc.Bootstrap(ctx); err == nil {
			t.Error("Bootstrap succeeded")
		}
		if _, err := e.svc.ListUsers(ctx, "", 10); err == nil {
			t.Error("ListUsers succeeded")
		}
		if _, err := e.svc.CreateUser(ctx, NewUser{Username: "x", Role: RoleDeveloper, Password: testPassword}); err == nil {
			t.Error("CreateUser succeeded")
		}
		if _, err := e.svc.UpdateProfile(ctx, admin.ID, Profile{}); err == nil {
			t.Error("UpdateProfile succeeded")
		}
		r, _ := http.NewRequest(http.MethodPost, "/", nil)
		r = r.WithContext(WithPrincipal(ctx, &Principal{User: admin, Method: MethodSession}))
		if err := e.svc.ChangePassword(&recorder{}, r, testPassword, "a brand new password"); err == nil {
			t.Error("ChangePassword succeeded")
		}
	})

	t.Run("admin count", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t, func(c *config.Config) { c.Auth.BootstrapAdmin = config.BootstrapAdmin{Name: "vera"} })
		admin := e.addUser("ada", RoleAdmin, false)
		other := e.addUser("bo", RoleAdmin, false)
		if _, err := e.st.DB().Exec(`CREATE TRIGGER no_admin_count BEFORE UPDATE ON users BEGIN SELECT RAISE(ABORT, 'broken'); END`); err != nil {
			t.Fatal(err)
		}
		if _, err := e.svc.UpdateUser(ctx, &Principal{User: admin}, other.ID, UserChange{}); err == nil {
			t.Error("UpdateUser succeeded")
		}
	})

	t.Run("keys and invites", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t, nil)
		u := e.addUser("vera", RoleAdmin, false)
		k, err := e.svc.AddKey(ctx, u.ID, authorizedKey(t, pub, ""), "")
		if err != nil {
			t.Fatal(err)
		}
		e.breakTable("ssh_keys")
		if _, err := e.svc.AddKey(ctx, u.ID, authorizedKey(t, pub, ""), ""); err == nil {
			t.Error("AddKey succeeded")
		}
		if _, err := e.svc.ListKeys(ctx, u.ID); err == nil {
			t.Error("ListKeys succeeded")
		}
		if err := e.svc.DeleteKey(ctx, u.ID, k.ID); err == nil || errors.Is(err, ErrNotFound) {
			t.Errorf("DeleteKey = %v", err)
		}
		e.breakTable("invites")
		r, _ := http.NewRequest(http.MethodPost, "/", nil)
		r = r.WithContext(WithPrincipal(ctx, &Principal{User: u, Role: RoleAdmin}))
		if _, _, err := e.svc.CreateInvite(r, RoleDeveloper, 0); err == nil {
			t.Error("CreateInvite succeeded")
		}
		if _, err := e.svc.AcceptInvite(&recorder{}, r, InvitePrefix+"x", "newbie", testPassword); err == nil || errors.Is(err, ErrInviteInvalid) {
			t.Errorf("AcceptInvite = %v", err)
		}
	})

	t.Run("busy hashing", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t, nil)
		b, u := e.signedIn("vera", RoleDeveloper)
		e.svc.hasher.waiting.Store(MaxHashWaiters)
		e.svc.hasher.slot <- struct{}{}
		r0, _ := http.NewRequest(http.MethodPost, "/", nil)
		if _, err := e.svc.SignIn(&recorder{}, r0, "vera", testPassword); err == nil {
			t.Error("SignIn succeeded")
		} else if rl, ok := errors.AsType[*RateLimitedError](err); !ok || !rl.Busy || rl.Seconds() != 5 {
			t.Errorf("SignIn = %v, want a busy refusal", err)
		}
		if w := b.do(http.MethodPost, "/api/me/password", jsonBody(map[string]string{"current": testPassword, "new": "a brand new password"})); w.Code != http.StatusTooManyRequests {
			t.Errorf("password change: %d", w.Code)
		}
		if _, err := e.svc.CreateUser(ctx, NewUser{Username: "x", Role: RoleDeveloper, Password: testPassword}); err == nil {
			t.Error("CreateUser succeeded")
		} else if rl, ok := errors.AsType[*RateLimitedError](err); !ok || !rl.Busy {
			t.Errorf("CreateUser = %v, want a busy refusal", err)
		}
		r, _ := http.NewRequest(http.MethodPost, "/", nil)
		if _, err := e.svc.AcceptInvite(&recorder{}, r, InvitePrefix+"x", "newbie", testPassword); err == nil {
			t.Error("AcceptInvite succeeded")
		}
		if err := e.svc.Bootstrap(ctx); err != nil {
			t.Errorf("Bootstrap with nothing to do: %v", err)
		}
		_ = u
	})
}
