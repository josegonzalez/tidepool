package auth

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/josegonzalez/tidepool/internal/config"
)

func TestInviteProblems(t *testing.T) {
	t.Parallel()
	for code, want := range map[string]error{
		InviteInviterDisabled:   ErrInviteInvalid,
		InviteInviterNotAdmin:   ErrInviteInvalid,
		InviteAccountDisabled:   nil,
		InviteAccountLinked:     ErrAlreadyLinked,
		InviteAccountMustChange: ErrMustChangePassword,
		InviteProxyNameTaken:    ErrProxyNameTaken,
		InviteProxyRequired:     ErrProxyRequired,
		InviteProxyNameMismatch: ErrProxyNameMismatch,
		InviteProxyNameBuiltin:  ErrProxyBuiltin,
	} {
		if InviteProblemText(code) == "" {
			t.Errorf("%s has no text", code)
		}
		err := problemErr(code)
		if want == nil {
			if ie, ok := errors.AsType[*InputError](err); !ok || ie.Field != "user_id" {
				t.Errorf("%s: %v", code, err)
			}
		} else if !errors.Is(err, want) {
			t.Errorf("%s: %v, want %v", code, err, want)
		}
	}
	if InviteProblemText("nope") != "" {
		t.Error("an unknown code has text")
	}
}

func TestLinkPasswordLimits(t *testing.T) {
	t.Parallel()
	e := newEnv(t, proxyConfig)
	ada := e.addUser("ada", RoleAdmin, false)
	jose := e.addUser("jose", RoleDeveloper, false)
	token := e.mustLinkInvite(ada, jose.ID, "jd")
	jd := e.proxied("jd")
	// A password too long to hash counts as wrong.
	long := make([]byte, config.MaxPasswordBytes+1)
	for i := range long {
		long[i] = 'a'
	}
	if status, code, _ := jd.acceptWith(token, string(long)); status != http.StatusBadRequest || code != "wrong_password" {
		t.Errorf("long password = %d %s", status, code)
	}
	// Wrong passwords block the account's sign-ins from the client, like
	// signing in.
	limited := false
	for range 40 {
		status, code, _ := jd.acceptWith(token, "not the password")
		if status == http.StatusTooManyRequests && code == "rate_limited" {
			limited = true
			break
		}
	}
	if !limited {
		t.Fatal("wrong passwords were never limited")
	}
	if status, _, _ := jd.acceptWith(token, testPassword); status != http.StatusTooManyRequests {
		t.Errorf("the right password while blocked = %d", status)
	}
	if w := e.browser().signIn("jose", testPassword); w.Code != http.StatusOK {
		// The pair limit is per client; another client still signs in.
		t.Errorf("sign in from another client = %d", w.Code)
	}

	// A busy hasher answers "try again".
	e2 := newEnv(t, proxyConfig)
	ada2 := e2.addUser("ada", RoleAdmin, false)
	jose2 := e2.addUser("jose", RoleDeveloper, false)
	token2 := e2.mustLinkInvite(ada2, jose2.ID, "jd")
	e2.svc.hasher.waiting.Store(MaxHashWaiters)
	e2.svc.hasher.slot <- struct{}{}
	if status, _, _ := e2.proxied("jd").acceptWith(token2, testPassword); status != http.StatusTooManyRequests {
		t.Errorf("busy hasher = %d", status)
	}
}

func TestLinkDatabaseErrors(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	setup := func(t *testing.T) (*env, User, User, *Principal) {
		e := newEnv(t, func(c *config.Config) {
			proxyConfig(c)
			c.Auth.BootstrapAdmin = config.BootstrapAdmin{Name: "jose"}
		})
		ada := e.addUser("ada", RoleAdmin, false)
		jose := e.addUser("jose", RoleDeveloper, false)
		return e, ada, jose, &Principal{User: ada, Role: RoleAdmin}
	}
	linkReq := func(p *Principal) *http.Request {
		r := httptest.NewRequest(http.MethodPost, "/", nil)
		return r.WithContext(WithPrincipal(r.Context(), p))
	}

	t.Run("invites", func(t *testing.T) {
		t.Parallel()
		e, _, jose, admin := setup(t)
		e.breakTable("invites")
		if _, _, err := e.svc.CreateLinkInvite(linkReq(admin), jose.ID, "jd", 0); err == nil {
			t.Error("CreateLinkInvite succeeded")
		}
		if _, err := e.svc.ListInvites(ctx); err == nil {
			t.Error("ListInvites succeeded")
		}
		if _, err := e.svc.SetDisabled(ctx, admin, jose.ID, true); err == nil {
			t.Error("SetDisabled succeeded")
		}
		role := RoleAdmin
		if _, err := e.svc.UpdateUser(ctx, admin, jose.ID, UserChange{Role: &role}); err == nil {
			t.Error("UpdateUser succeeded")
		}
		if _, err := e.st.DB().Exec(`UPDATE users SET proxy_name = 'jd', proxy_linked_at = ? WHERE id = ?`, start, jose.ID); err != nil {
			t.Fatal(err)
		}
		if _, err := e.svc.UnlinkProxy(ctx, jose.ID); err == nil {
			t.Error("UnlinkProxy succeeded")
		}
		if _, err := e.st.DB().Exec(`UPDATE users SET disabled_at = ? WHERE id = ?`, start, admin.User.ID); err != nil {
			t.Fatal(err)
		}
		if err := e.svc.Bootstrap(ctx); err == nil {
			t.Error("Bootstrap succeeded")
		}
	})

	t.Run("audit", func(t *testing.T) {
		t.Parallel()
		e, ada, jose, admin := setup(t)
		token := e.mustLinkInvite(ada, jose.ID, "jd")
		bob := e.addUser("bob", RoleDeveloper, false)
		e.mustLinkInvite(ada, bob.ID, "bb")
		e.breakTable("audit_events")
		if _, _, err := e.linkInviteAs(admin, jose.ID, "jd2", 0); err == nil {
			t.Error("CreateLinkInvite succeeded")
		}
		if status, _, _ := e.proxied("jd").acceptWith(token, testPassword); status != http.StatusInternalServerError {
			t.Errorf("accept = %d", status)
		}
		if _, err := e.svc.SetDisabled(ctx, admin, bob.ID, true); err == nil {
			t.Error("SetDisabled succeeded")
		}
		if _, err := e.st.DB().Exec(`UPDATE users SET proxy_name = 'jd', proxy_linked_at = ? WHERE id = ?`, start, jose.ID); err != nil {
			t.Fatal(err)
		}
		if _, err := e.svc.UnlinkProxy(ctx, jose.ID); err == nil {
			t.Error("UnlinkProxy succeeded")
		}
	})

	t.Run("group members", func(t *testing.T) {
		t.Parallel()
		e, ada, jose, _ := setup(t)
		if _, err := e.st.DB().Exec(`UPDATE users SET proxy_name = 'jd', proxy_linked_at = ? WHERE id = ?`, start, jose.ID); err != nil {
			t.Fatal(err)
		}
		e.breakTable("group_members")
		if _, err := e.svc.UnlinkProxy(ctx, jose.ID); err == nil {
			t.Error("UnlinkProxy succeeded")
		}
		if _, err := e.st.DB().Exec(`UPDATE users SET disabled_at = ? WHERE id = ?`, start, ada.ID); err != nil {
			t.Fatal(err)
		}
		if err := e.svc.Bootstrap(ctx); err == nil {
			t.Error("Bootstrap succeeded")
		}
	})

	t.Run("tokens", func(t *testing.T) {
		t.Parallel()
		e, _, jose, _ := setup(t)
		if _, err := e.st.DB().Exec(`UPDATE users SET proxy_name = 'jd', proxy_linked_at = ? WHERE id = ?`, start, jose.ID); err != nil {
			t.Fatal(err)
		}
		e.breakTable("api_tokens")
		if _, err := e.svc.UnlinkProxy(ctx, jose.ID); err == nil {
			t.Error("UnlinkProxy succeeded")
		}
	})

	t.Run("keys", func(t *testing.T) {
		t.Parallel()
		e, _, jose, _ := setup(t)
		if _, err := e.st.DB().Exec(`UPDATE users SET proxy_unlinked_at = ?, unlinked_proxy_linked_at = ? WHERE id = ?`,
			start, start, jose.ID); err != nil {
			t.Fatal(err)
		}
		e.breakTable("ssh_keys")
		if _, err := e.svc.KeysAddedWhileLinked(ctx, jose.ID); err == nil {
			t.Error("KeysAddedWhileLinked succeeded")
		}
	})

	t.Run("users", func(t *testing.T) {
		t.Parallel()
		e, ada, jose, admin := setup(t)
		token := e.mustLinkInvite(ada, jose.ID, "jd")
		e.breakTable("users")
		if _, err := e.svc.InviteInfo(ctx, token); err == nil {
			t.Error("InviteInfo succeeded")
		}
		if _, _, err := e.svc.CreateLinkInvite(linkReq(admin), jose.ID, "jd", 0); err == nil {
			t.Error("CreateLinkInvite succeeded")
		}
		if _, err := linkProblem(ctx, e.st.ReadDB(), Invite{ProxyName: "jd"}, User{Source: SourceBuiltin}); err == nil {
			t.Error("linkProblem succeeded")
		}
	})
}
