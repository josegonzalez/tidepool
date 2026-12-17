package auth

import (
	"context"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/permissions"
)

// proxyBrowser is a browser signed in through the proxy as name.
func (e *env) proxyBrowser(name string) *browser {
	b := e.browser()
	b.remote = "10.0.0.1:5000"
	b.header.Set("X-Forwarded-User", name)
	return b
}

func TestProxyUsersTokensNeedRecentProxySignIns(t *testing.T) {
	t.Parallel()
	const window = 7 * 24 * time.Hour
	e := newEnv(t, func(c *config.Config) {
		proxyConfig(c)
		c.Auth.Proxy.TokenSignInWindow = config.Duration(window)
	})
	ctx := context.Background()
	p := e.proxyBrowser("carol")
	if me := p.me(); me["username"] != "carol" {
		t.Fatalf("me = %v", me)
	}
	carol := e.user("carol")
	if !carol.LastProxySignInAt.Equal(start) {
		t.Errorf("last proxy sign-in = %v", carol.LastProxySignInAt)
	}
	value, _, err := e.svc.CreateToken(ctx, &Principal{User: carol, Role: RoleDeveloper}, carol.ID,
		NewToken{Name: "cli", Scope: ScopeRead, ExpiresAt: start.Add(60 * 24 * time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	tb := e.browser()
	tb.header.Set("Authorization", "Bearer "+value)
	if w := tb.do(http.MethodGet, "/api/me", ""); w.Code != http.StatusOK {
		t.Fatalf("a fresh proxy user's token = %d", w.Code)
	}
	// A stream opened with the token ends at the recheck after the
	// window passes.
	done := e.openStream(tb)
	// The token's expiry timer and the recheck ticker.
	if err := e.clock.BlockUntil(t.Context(), 2); err != nil {
		t.Fatal(err)
	}

	// Using the token doesn't count as a proxy sign-in.
	e.clock.Advance(window - time.Minute)
	if w := tb.do(http.MethodGet, "/api/me", ""); w.Code != http.StatusOK {
		t.Errorf("inside the window = %d", w.Code)
	}
	e.clock.Advance(time.Minute)
	w := tb.do(http.MethodGet, "/api/me", "")
	if w.Code != http.StatusUnauthorized || !strings.Contains(w.Body.String(), "auth proxy") {
		t.Errorf("past the window = %d %s", w.Code, w.Body)
	}
	e.clock.Advance(StreamRecheck)
	<-done
	if !contains(e.actions(), "auth.token failure anonymous") {
		t.Errorf("actions = %v", e.actions())
	}
	var details string
	if err := e.st.ReadDB().QueryRow(`SELECT COALESCE(details, '') FROM audit_events WHERE action = 'auth.token' ORDER BY rowid DESC LIMIT 1`).Scan(&details); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(details, "proxy_sign_in_stale") {
		t.Errorf("details = %q", details)
	}

	// The next proxy sign-in brings the token back.
	p.me()
	if w := tb.do(http.MethodGet, "/api/me", ""); w.Code != http.StatusOK {
		t.Errorf("after signing in again = %d", w.Code)
	}

	// With the window off, tokens don't depend on proxy sign-ins.
	e.cfg.Auth.Proxy.TokenSignInWindow = 0
	e.clock.Advance(30 * 24 * time.Hour)
	if w := tb.do(http.MethodGet, "/api/me", ""); w.Code != http.StatusOK {
		t.Errorf("window off = %d", w.Code)
	}
	// Built-in users' tokens never depend on it.
	e.cfg.Auth.Proxy.TokenSignInWindow = config.Duration(window)
	admin := e.addUser("ada", RoleAdmin, false)
	av, _ := e.newToken(admin, admin, ScopeRead)
	ab := e.browser()
	ab.header.Set("Authorization", "Bearer "+av)
	if w := ab.do(http.MethodGet, "/api/me", ""); w.Code != http.StatusOK {
		t.Errorf("a built-in user's token = %d", w.Code)
	}
}

func TestProxyMembershipsWithoutTheGroupsHeader(t *testing.T) {
	t.Parallel()
	e := newEnv(t, proxyConfig)
	ctx := context.Background()
	g, err := e.svc.CreateGroup(ctx, GroupInput{Name: ptr("platform"), ProxyGroup: ptr("platform")})
	if err != nil {
		t.Fatal(err)
	}
	ps, err := e.svc.CreatePermissionSet(ctx, PermissionSetInput{Name: ptr("shell"), Permissions: &permissions.Permissions{HostShell: true}})
	if err != nil {
		t.Fatal(err)
	}
	if err := e.svc.SetAssigned(ctx, SubjectGroup, g.ID, ps.ID, true); err != nil {
		t.Fatal(err)
	}
	p := e.proxyBrowser("carol")
	p.header.Set("X-Forwarded-Groups", "platform")
	p.me()
	carol := e.user("carol")
	check := func(want bool) {
		t.Helper()
		perms, err := e.svc.Permissions(ctx, carol.ID)
		if err != nil || perms.HostShell != want {
			t.Errorf("host shell = %v, %v; want %v", perms.HostShell, err, want)
		}
		a, _ := e.svc.UserAccess(ctx, carol.ID)
		d, _ := e.svc.GetGroup(ctx, g.ID)
		list, _ := e.svc.ListGroups(ctx)
		count := -1
		for _, l := range list {
			if l.ID == g.ID {
				count = l.MemberCount
			}
		}
		n := 0
		if want {
			n = 1
		}
		if len(a.Groups) != n || len(d.Members) != n || count != n {
			t.Errorf("groups %v, members %v, count %d; want %d", a.Groups, d.Members, count, n)
		}
	}
	check(true)
	// Unsetting the header: the proxy no longer keeps the membership up
	// to date, so it grants nothing and isn't listed.
	e.cfg.Auth.Proxy.GroupsHeader = ""
	check(false)
	// A local membership still counts.
	other, err := e.svc.CreateGroup(ctx, GroupInput{Name: ptr("local")})
	if err != nil {
		t.Fatal(err)
	}
	if err := e.svc.SetAssigned(ctx, SubjectGroup, other.ID, ps.ID, true); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.SetMember(ctx, other.ID, carol.ID, true); err != nil {
		t.Fatal(err)
	}
	if perms, _ := e.svc.Permissions(ctx, carol.ID); !perms.HostShell {
		t.Error("a local membership stopped counting")
	}
	if err := e.svc.SetMember(ctx, other.ID, carol.ID, false); err != nil {
		t.Fatal(err)
	}
	// Setting it again brings the rows back.
	e.cfg.Auth.Proxy.GroupsHeader = "X-Forwarded-Groups"
	check(true)
}

func TestBootstrapRecoveryRevokesTokens(t *testing.T) {
	t.Parallel()
	e := newEnv(t, func(c *config.Config) { c.Auth.BootstrapAdmin = config.BootstrapAdmin{Name: "vera"} })
	vera := e.addUser("vera", RoleDeveloper, false)
	value, _ := e.newToken(vera, vera, ScopeRead)
	if err := e.svc.Bootstrap(context.Background()); err != nil {
		t.Fatal(err)
	}
	b := e.browser()
	b.header.Set("Authorization", "Bearer "+value)
	if w := b.do(http.MethodGet, "/api/me", ""); w.Code != http.StatusUnauthorized {
		t.Errorf("the token after the takeover = %d", w.Code)
	}
	var actor, details string
	if err := e.st.ReadDB().QueryRow(`SELECT actor_kind, details FROM audit_events WHERE action = 'token.revoke'`).Scan(&actor, &details); err != nil {
		t.Fatal(err)
	}
	if actor != "system" || !strings.Contains(details, "bootstrap recovery") {
		t.Errorf("revoke entry = %s %s", actor, details)
	}
}

func TestCreatedTokensEndWithTheCreatorsRole(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	ctx := context.Background()
	ada := e.addUser("ada", RoleAdmin, false)
	ops := e.addUser("ops", RoleAdmin, false)
	vera := e.addUser("vera", RoleDeveloper, false)
	value, _ := e.newToken(ops, vera, ScopeVMControl)
	b := e.browser()
	b.header.Set("Authorization", "Bearer "+value)
	done := e.openStream(b)
	if _, err := e.svc.UpdateUser(ctx, &Principal{User: ada, Role: RoleAdmin}, ops.ID, UserChange{Role: ptr(RoleDeveloper)}); err != nil {
		t.Fatal(err)
	}
	<-done
	if w := b.do(http.MethodGet, "/api/me", ""); w.Code != http.StatusUnauthorized {
		t.Errorf("a token the demoted admin made = %d", w.Code)
	}
}

// TestDeclaredSetsUnderConcurrentReads resolves permissions from a
// declared set from many goroutines; run with -race.
func TestDeclaredSetsUnderConcurrentReads(t *testing.T) {
	t.Parallel()
	e := newEnv(t, func(c *config.Config) {
		c.PermissionSets = config.PermissionSets{{Name: "hosts", Permissions: permissions.Permissions{
			HostLogins:  []permissions.HostLogin{{Labels: permissions.Labels{"env": "dev"}, Logins: []string{"b", "a"}}},
			EnrollHosts: []permissions.EnrollHosts{{Profiles: []string{"y", "x"}}},
		}}}
	})
	ctx := context.Background()
	vera := e.addUser("vera", RoleDeveloper, false)
	if err := e.svc.SetAssigned(ctx, SubjectUser, vera.ID, "config:hosts", true); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 20 {
				if _, err := e.svc.Permissions(ctx, vera.ID); err != nil {
					t.Error(err)
				}
				if _, err := e.svc.ListPermissionSets(ctx); err != nil {
					t.Error(err)
				}
			}
		})
	}
	wg.Wait()
	if got := e.cfg.PermissionSets[0].Permissions.HostLogins[0].Logins; got[0] != "b" {
		t.Errorf("the configuration changed: %v", got)
	}
}
