package auth

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/permissions"
)

// newToken creates a token for owner as by and returns its value.
func (e *env) newToken(by, owner User, scope string, servers ...string) (string, Token) {
	e.t.Helper()
	v, tok, err := e.svc.CreateToken(context.Background(), &Principal{User: by, Role: by.Role}, owner.ID,
		NewToken{Name: "t", Scope: scope, Servers: servers, ExpiresAt: e.clock.Now().Add(24 * time.Hour)})
	if err != nil {
		e.t.Fatal(err)
	}
	return v, tok
}

func TestTokenInputRules(t *testing.T) {
	t.Parallel()
	now := start
	dev := User{Role: RoleDeveloper}
	adm := User{Role: RoleAdmin}
	day := now.Add(24 * time.Hour)
	for _, tc := range []struct {
		owner User
		in    NewToken
		err   string
	}{
		{dev, NewToken{Name: " ", Scope: ScopeRead, ExpiresAt: day}, "name"},
		{dev, NewToken{Name: strings.Repeat("x", 129), Scope: ScopeRead, ExpiresAt: day}, "name"},
		{dev, NewToken{Name: "a\x00b", Scope: ScopeRead, ExpiresAt: day}, "name"},
		{dev, NewToken{Name: "n", Scope: "root", ExpiresAt: day}, "scope"},
		{dev, NewToken{Name: "n", Scope: ScopeAdmin, ExpiresAt: day}, "admin-scope"},
		{adm, NewToken{Name: "n", Scope: ScopeAdmin, Servers: []string{"s"}, ExpiresAt: day}, "servers"},
		{dev, NewToken{Name: "n", Scope: ScopeRead, Servers: make([]string, 101), ExpiresAt: day}, "servers"},
		{dev, NewToken{Name: "n", Scope: ScopeRead, Servers: []string{"a b"}, ExpiresAt: day}, "servers"},
		{dev, NewToken{Name: "n", Scope: ScopeRead}, "expires_at"},
		{dev, NewToken{Name: "n", Scope: ScopeRead, ExpiresAt: now}, "expires_at"},
		{dev, NewToken{Name: "n", Scope: ScopeRead, ExpiresAt: now.Add(MaxTokenLifetime + time.Second)}, "expires_at"},
		{dev, NewToken{Name: " ok ", Scope: ScopeVMControl, Servers: []string{"b", "a", "b"}, ExpiresAt: day}, ""},
		{adm, NewToken{Name: "ok", Scope: ScopeAdmin, ExpiresAt: now.Add(MaxTokenLifetime)}, ""},
	} {
		in := tc.in
		err := in.check(tc.owner, now)
		switch {
		case tc.err == "" && err != nil:
			t.Errorf("%+v: %v", tc.in, err)
		case tc.err != "" && (err == nil || !strings.Contains(err.Error(), tc.err)):
			t.Errorf("%+v: err = %v, want %s", tc.in, err, tc.err)
		case tc.err == "" && in.Scope == ScopeVMControl && (in.Name != "ok" || len(in.Servers) != 2 || in.Servers[0] != "a"):
			t.Errorf("not normalized: %+v", in)
		}
	}
}

func TestBearerParsing(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		header, want string
		ok           bool
	}{
		{"Bearer abc", "abc", true},
		{"  bearer   abc  ", "abc", true},
		{"BEARER abc", "abc", true},
		{"Basic abc", "", false},
		{"Bearer ", "", false},
		{"Bearer a b", "", false},
		{"", "", false},
	} {
		got, ok := ParseBearer(tc.header)
		if got != tc.want || ok != tc.ok {
			t.Errorf("ParseBearer(%q) = %q, %v", tc.header, got, ok)
		}
	}
	good := TokenPrefix + strings.Repeat("a1", 24)
	for s, want := range map[string]bool{
		good:                                   true,
		good[:len(good)-1]:                     false,
		"xx_" + good[3:]:                       false,
		TokenPrefix + strings.Repeat("A1", 24): false,
		TokenPrefix + strings.Repeat("g1", 24): false,
	} {
		if tokenShaped(s) != want {
			t.Errorf("tokenShaped(%q) = %v", s, !want)
		}
	}
	if ValidScope("") || !ValidScope(ScopeVMControl) {
		t.Error("ValidScope")
	}
}

func TestTokenAuthentication(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	admin := e.addUser("ada", RoleAdmin, false)
	vera := e.addUser("vera", RoleDeveloper, false)
	value, tok := e.newToken(admin, vera, ScopeRead, "s1")
	if tok.CreatedBy != admin.ID || tok.UserID != vera.ID {
		t.Errorf("token = %+v", tok)
	}

	b := e.browser()
	b.header.Set("Authorization", "Bearer "+value)
	me := b.me()
	if me["username"] != "vera" || me["method"] != MethodToken || me["actor"] != "token" {
		t.Fatalf("me = %v", me)
	}
	list, err := e.svc.ListTokens(context.Background(), vera.ID)
	if err != nil || len(list) != 1 || !list[0].LastUsedAt.Equal(start) || list[0].Servers[0] != "s1" {
		t.Fatalf("list = %+v, %v", list, err)
	}
	// Last use is written at most once a minute.
	e.clock.Advance(30 * time.Second)
	b.me()
	list, _ = e.svc.ListTokens(context.Background(), vera.ID)
	if !list[0].LastUsedAt.Equal(start) {
		t.Errorf("last used = %v", list[0].LastUsedAt)
	}
	// A read token can't write.
	if w := b.do(http.MethodPost, "/api/thing", ""); w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "insufficient_scope") {
		t.Errorf("write with a read token = %d %s", w.Code, w.Body)
	}

	// A disabled user's token is refused even while it still exists.
	if _, err := e.st.DB().Exec(`UPDATE users SET disabled_at = ? WHERE id = ?`, start, vera.ID); err != nil {
		t.Fatal(err)
	}
	if w := b.do(http.MethodGet, "/api/me", ""); w.Code != http.StatusForbidden {
		t.Errorf("disabled = %d", w.Code)
	}
	if _, err := e.st.DB().Exec(`UPDATE users SET disabled_at = NULL WHERE id = ?`, vera.ID); err != nil {
		t.Fatal(err)
	}
	// Expired, then cleaned up.
	e.clock.Advance(24 * time.Hour)
	if w := b.do(http.MethodGet, "/api/me", ""); w.Code != http.StatusUnauthorized || !strings.Contains(w.Body.String(), "expired") {
		t.Errorf("expired = %d %s", w.Code, w.Body)
	}
	e.svc.deleteExpired(context.Background())
	if list, _ := e.svc.ListTokens(context.Background(), vera.ID); len(list) != 0 {
		t.Errorf("expired tokens kept: %+v", list)
	}
	if !strings.Contains(e.logs.String(), "deleted expired API tokens") {
		t.Error("cleanup not logged")
	}
	if err := e.svc.RevokeToken(context.Background(), vera.ID, tok.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("revoke a deleted token = %v", err)
	}
	if strings.Contains(e.logs.String(), value) {
		t.Error("the log holds a token value")
	}
	acts := e.actions()
	for _, want := range []string{"token.create success anonymous", "auth.token failure anonymous"} {
		if !contains(acts, want) {
			t.Errorf("actions lack %q: %v", want, acts)
		}
	}
	var details string
	if err := e.st.ReadDB().QueryRow(`SELECT group_concat(COALESCE(details, ''), ' ') FROM audit_events`).Scan(&details); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(details, value) || strings.Contains(details, hashToken(value)) {
		t.Error("the audit log holds a token value or hash")
	}

	// Creating for a disabled or unknown user fails.
	if _, err := e.st.DB().Exec(`UPDATE users SET disabled_at = ? WHERE id = ?`, start, vera.ID); err != nil {
		t.Fatal(err)
	}
	p := &Principal{User: admin, Role: RoleAdmin}
	in := NewToken{Name: "n", Scope: ScopeRead, ExpiresAt: e.clock.Now().Add(time.Hour)}
	for _, id := range []string{vera.ID, "nope"} {
		if _, _, err := e.svc.CreateToken(context.Background(), p, id, in); !errors.Is(err, ErrNotFound) {
			t.Errorf("create for %s = %v", id, err)
		}
	}
}

func TestTokenLimits(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	ctx := context.Background()
	admin := e.addUser("ada", RoleAdmin, false)
	vera := e.addUser("vera", RoleDeveloper, false)
	p := &Principal{User: admin, Role: RoleAdmin}
	in := NewToken{Name: "n", Scope: ScopeAdmin, ExpiresAt: e.clock.Now().Add(time.Hour)}
	if _, _, err := e.svc.CreateToken(ctx, &Principal{User: vera, Role: RoleDeveloper}, vera.ID, in); !errors.Is(err, ErrAdminScope) {
		t.Errorf("a developer's own admin token = %v", err)
	}
	if _, _, err := e.svc.CreateToken(ctx, p, vera.ID, in); !errors.Is(err, ErrAdminScopeForOthers) {
		t.Errorf("an admin token for another user = %v", err)
	}
	// Only a stored admin makes tokens for others: not a developer, nor
	// an admin through the proxy's admin group.
	otto := e.addUser("otto", RoleDeveloper, false)
	in.Scope = ScopeRead
	for _, by := range []*Principal{{User: otto, Role: RoleDeveloper}, {User: otto, Role: RoleAdmin, GroupAdmin: true}} {
		if _, _, err := e.svc.CreateToken(ctx, by, vera.ID, in); !errors.Is(err, ErrForbidden) {
			t.Errorf("a token for another user by %+v = %v", by, err)
		}
	}
	// Nor for a user who must change their password.
	fresh := e.addUser("fresh", RoleDeveloper, true)
	if _, _, err := e.svc.CreateToken(ctx, p, fresh.ID, in); !errors.Is(err, ErrMustChangePassword) {
		t.Errorf("a token for a user with a temporary password = %v", err)
	}
	in.Scope = ScopeRead
	for range MaxTokensPerUser {
		if _, _, err := e.svc.CreateToken(ctx, p, vera.ID, in); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := e.svc.CreateToken(ctx, p, vera.ID, in); !errors.Is(err, ErrTooManyTokens) {
		t.Errorf("token %d = %v", MaxTokensPerUser+1, err)
	}
	// Expired tokens don't count.
	e.clock.Advance(time.Hour)
	in.ExpiresAt = e.clock.Now().Add(time.Hour)
	if _, _, err := e.svc.CreateToken(ctx, p, vera.ID, in); err != nil {
		t.Errorf("after the others expired = %v", err)
	}
}

func TestPrincipalScope(t *testing.T) {
	t.Parallel()
	var nilP *Principal
	if nilP.ScopeAllows(ScopeRead) || nilP.AllowsServer("s") {
		t.Error("nil principal")
	}
	s := &Principal{Method: MethodSession}
	if !s.ScopeAllows(ScopeAdmin) || !s.AllowsServer("any") {
		t.Error("session principal")
	}
	tk := &Principal{Method: MethodToken, Scope: ScopeVMControl, Servers: []string{"s1"}}
	if !tk.ScopeAllows(ScopeRead) || !tk.ScopeAllows(ScopeVMControl) || tk.ScopeAllows(ScopeAdmin) ||
		!tk.AllowsServer("s1") || tk.AllowsServer("s2") {
		t.Error("token principal")
	}
	for _, tc := range []struct {
		p    *Principal
		want bool
	}{
		{nil, false},
		{&Principal{Method: MethodSession, User: User{ID: "u"}}, false},
		{&Principal{Method: MethodToken, User: User{ID: "u"}, TokenBy: "u"}, false},
		{&Principal{Method: MethodToken, User: User{ID: "u"}, TokenBy: "admin"}, true},
	} {
		if got := tc.p.ByOthersToken(); got != tc.want {
			t.Errorf("ByOthersToken of %+v = %v", tc.p, got)
		}
	}
	if !(&Principal{Method: MethodToken, Scope: ScopeRead}).AllowsServer("any") {
		t.Error("an unlimited token")
	}
	for _, tc := range []struct {
		p    *Principal
		want bool
	}{
		{nilP, false},
		{&Principal{Role: RoleAdmin, Method: MethodSession}, true},
		{&Principal{Role: RoleAdmin, Method: MethodProxy}, true},
		{&Principal{Role: RoleAdmin, Method: MethodToken, Scope: ScopeAdmin}, true},
		{&Principal{Role: RoleAdmin, Method: MethodToken, Scope: ScopeVMControl}, false},
		{&Principal{Role: RoleAdmin, Method: MethodToken, Scope: ScopeRead}, false},
		{&Principal{Role: RoleDeveloper, Method: MethodSession}, false},
	} {
		if got := tc.p.ActsAsAdmin(); got != tc.want {
			t.Errorf("ActsAsAdmin(%+v) = %v", tc.p, got)
		}
	}
	for method, want := range map[string]string{http.MethodGet: ScopeRead, http.MethodPost: ScopeAdmin} {
		if got := (Rule{}).scope(method); got != want {
			t.Errorf("default scope for %s = %s", method, got)
		}
	}
	if (Rule{Scope: ScopeVMControl}).scope(http.MethodPost) != ScopeVMControl || (Rule{Admin: true}).scope(http.MethodGet) != ScopeAdmin {
		t.Error("explicit scopes")
	}
}

func TestTokenStreams(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	admin := e.addUser("ada", RoleAdmin, false)
	vera := e.addUser("vera", RoleDeveloper, false)
	open := func() (<-chan struct{}, Token) {
		value, tok := e.newToken(admin, vera, ScopeRead)
		b := e.browser()
		b.header.Set("Authorization", "Bearer "+value)
		return e.openStream(b), tok
	}

	rechecks := e.watchRechecks()
	revoked, tok := open()
	other, otherTok := open()
	expiring, expiringTok := open()
	// Each stream's expiry timer and recheck ticker. The tickers start on
	// their own goroutines, and a ticker stays registered until its stream
	// ends, so waiting for all six now means no later Advance can run
	// ahead of one. Waiting later could count a ticker an ended stream
	// hasn't stopped yet.
	if err := e.clock.BlockUntil(t.Context(), 6); err != nil {
		t.Fatal(err)
	}

	// Revoking ends the token's streams, not the user's others.
	if err := e.svc.RevokeToken(context.Background(), vera.ID, tok.ID); err != nil {
		t.Fatal(err)
	}
	<-revoked
	select {
	case <-other:
		t.Fatal("another token's stream ended")
	default:
	}

	// A token deleted behind the service's back ends at the recheck; a
	// live one survives it.
	if _, err := e.st.DB().Exec(`DELETE FROM api_tokens WHERE id = ?`, otherTok.ID); err != nil {
		t.Fatal(err)
	}
	e.clock.Advance(StreamRecheck)
	kept := map[string]bool{}
	for range 2 {
		r := <-rechecks
		kept[r.entry.tokenID] = r.kept
	}
	if kept[otherTok.ID] || !kept[expiringTok.ID] {
		t.Fatalf("recheck kept %v, want only %s", kept, expiringTok.ID)
	}
	<-other

	// A token's stream ends at its expiry.
	e.clock.Advance(24 * time.Hour)
	<-expiring
}

func TestRules(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil, func(o *Options) {
		o.Rules = map[string]Rule{"GET /page": {Permission: permissions.FlagBreakGlass}, "POST /api/thing": {Session: true}}
	})
	// /open and /healthz have rules; /api/me too. A route without one
	// is refused for everyone.
	a, admin := e.signedIn("ada", RoleAdmin)
	d, dev := e.signedIn("vera", RoleDeveloper)
	if _, ok := e.svc.RuleFor("GET /page"); !ok {
		t.Error("RuleFor")
	}
	if _, ok := e.svc.RuleFor("GET /stream"); ok {
		t.Error("an unruled route has a rule")
	}

	// The permission flag: admins have it, developers through a set.
	if w := a.do(http.MethodGet, "/page", ""); w.Code != http.StatusOK {
		t.Errorf("admin /page = %d", w.Code)
	}
	if w := d.do(http.MethodGet, "/page", ""); w.Code != http.StatusForbidden {
		t.Errorf("developer /page = %d", w.Code)
	}
	ctx := context.Background()
	ps, err := e.svc.CreatePermissionSet(ctx, PermissionSetInput{Name: ptr("bg"), Permissions: &permissions.Permissions{BreakGlass: true}})
	if err != nil {
		t.Fatal(err)
	}
	if err := e.svc.SetAssigned(ctx, SubjectUser, dev.ID, ps.ID, true); err != nil {
		t.Fatal(err)
	}
	if w := d.do(http.MethodGet, "/page", ""); w.Code != http.StatusOK {
		t.Errorf("developer with the set /page = %d", w.Code)
	}

	// Session-only refuses tokens.
	value, _ := e.newToken(admin, admin, ScopeAdmin)
	tb := e.browser()
	tb.header.Set("Authorization", "Bearer "+value)
	if w := tb.do(http.MethodPost, "/api/thing", ""); w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "session_required") {
		t.Errorf("token on a session route = %d %s", w.Code, w.Body)
	}

	// No rule: refused and logged.
	e2 := newEnv(t, nil, func(o *Options) { o.Rules = map[string]Rule{} })
	b, _ := e2.signedIn("ada", RoleAdmin)
	if w := b.do(http.MethodGet, "/page", ""); w.Code != http.StatusForbidden {
		t.Errorf("unruled = %d", w.Code)
	}
	if !strings.Contains(e2.logs.String(), "no access rule") {
		t.Error("an unruled route wasn't logged")
	}
}

func TestRulesPermissionLookupFails(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil, func(o *Options) { o.Rules = map[string]Rule{"GET /page": {Permission: permissions.FlagHostShell}} })
	d, _ := e.signedIn("vera", RoleDeveloper)
	if _, err := e.st.DB().Exec(`DROP TABLE subject_permission_sets`); err != nil {
		t.Fatal(err)
	}
	if w := d.do(http.MethodGet, "/page", ""); w.Code != http.StatusInternalServerError {
		t.Errorf("= %d", w.Code)
	}
}

func TestPermissionSetService(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	ctx := context.Background()
	b, vera := e.signedIn("vera", RoleDeveloper)
	other, _ := e.signedIn("otto", RoleDeveloper)

	for _, in := range []PermissionSetInput{
		{},
		{Name: ptr("bad!")},
		{Name: ptr("ok"), Description: ptr(strings.Repeat("d", 257))},
		{Name: ptr("ok"), Permissions: &permissions.Permissions{Templates: []string{"no spaces"}}},
	} {
		if _, err := e.svc.CreatePermissionSet(ctx, in); err == nil {
			t.Errorf("created %+v", in)
		}
	}
	ps, err := e.svc.CreatePermissionSet(ctx, PermissionSetInput{Name: ptr("ops"), Description: ptr("d"),
		Permissions: &permissions.Permissions{Server: []string{"stop"}}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.CreatePermissionSet(ctx, PermissionSetInput{Name: ptr("OPS")}); !errors.Is(err, ErrNameTaken) {
		t.Errorf("duplicate = %v", err)
	}
	g, err := e.svc.CreateGroup(ctx, GroupInput{Name: ptr("team")})
	if err != nil {
		t.Fatal(err)
	}
	if err := e.svc.SetMember(ctx, g.ID, vera.ID, true); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.SetAssigned(ctx, SubjectGroup, g.ID, ps.ID, true); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.SetAssigned(ctx, "robot", g.ID, ps.ID, true); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown subject kind = %v", err)
	}
	perms, err := e.svc.Permissions(ctx, vera.ID)
	if err != nil || !perms.CanServer("stop") {
		t.Errorf("perms = %+v, %v", perms, err)
	}

	// Changing a set ends the streams of the users it reaches.
	done := e.openStream(b)
	untouched := e.openStream(other)
	if _, err := e.svc.UpdatePermissionSet(ctx, ps.ID, PermissionSetInput{Description: ptr("d")}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
		t.Fatal("an unchanged update ended a stream")
	default:
	}
	if _, err := e.svc.UpdatePermissionSet(ctx, ps.ID, PermissionSetInput{Name: ptr("Ops2"),
		Permissions: &permissions.Permissions{Server: []string{"connect"}}}); err != nil {
		t.Fatal(err)
	}
	<-done
	if _, err := e.svc.UpdatePermissionSet(ctx, ps.ID, PermissionSetInput{Name: ptr("viewer")}); !errors.Is(err, ErrNameTaken) {
		t.Errorf("rename onto a seed = %v", err)
	}
	if _, err := e.svc.UpdatePermissionSet(ctx, ps.ID, PermissionSetInput{Name: ptr("!")}); err == nil {
		t.Error("bad rename")
	}
	e.cfg.PermissionSets = config.PermissionSets{{Name: "Cfg"}}
	if _, err := e.svc.UpdatePermissionSet(ctx, ps.ID, PermissionSetInput{Name: ptr("cfg")}); !errors.Is(err, ErrNameTaken) {
		t.Errorf("rename onto a configuration set = %v", err)
	}
	e.cfg.PermissionSets = nil

	done = e.openStream(b)
	if err := e.svc.DeletePermissionSet(ctx, ps.ID); err != nil {
		t.Fatal(err)
	}
	<-done
	select {
	case <-untouched:
		t.Error("another user's stream ended")
	default:
	}
	if err := e.svc.DeletePermissionSet(ctx, ps.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("delete again = %v", err)
	}
	if _, err := e.svc.UserAccess(ctx, "nope"); !errors.Is(err, ErrNotFound) {
		t.Errorf("access of an unknown user = %v", err)
	}
	acts := e.actions()
	for _, want := range []string{"permission_set.create success anonymous", "permission_set.update success anonymous",
		"permission_set.assign success anonymous", "permission_set.delete success anonymous"} {
		if !contains(acts, want) {
			t.Errorf("actions lack %q: %v", want, acts)
		}
	}
}

func TestGroupService(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	ctx := context.Background()
	b, vera := e.signedIn("vera", RoleDeveloper)

	for _, in := range []GroupInput{
		{},
		{Name: ptr("")},
		{Name: ptr("ok"), Description: ptr(strings.Repeat("d", 257))},
		{Name: ptr("ok"), ProxyGroup: ptr(" padded")},
		{Name: ptr("ok"), ProxyGroup: ptr(strings.Repeat("p", 257))},
	} {
		if _, err := e.svc.CreateGroup(ctx, in); err == nil {
			t.Errorf("created %+v", in)
		}
	}
	g, err := e.svc.CreateGroup(ctx, GroupInput{Name: ptr("team"), ProxyGroup: ptr("cn=team")})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.UpdateGroup(ctx, g.ID, GroupInput{Name: ptr("x y!")}); err == nil {
		t.Error("bad rename")
	}
	g2, err := e.svc.CreateGroup(ctx, GroupInput{Name: ptr("other")})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.UpdateGroup(ctx, g2.ID, GroupInput{Name: ptr("TEAM")}); !errors.Is(err, ErrNameTaken) {
		t.Errorf("rename onto a name = %v", err)
	}
	if _, err := e.svc.UpdateGroup(ctx, g2.ID, GroupInput{ProxyGroup: ptr("cn=team")}); !errors.Is(err, ErrProxyGroupTaken) {
		t.Errorf("link onto a link = %v", err)
	}

	// A proxy member made local stays through a relink; proxy members
	// are dropped.
	otto := e.addUser("otto", RoleDeveloper, false)
	for _, id := range []string{vera.ID, otto.ID} {
		if _, err := e.st.DB().Exec(`INSERT INTO group_members (group_id, user_id, source, added_at) VALUES (?, ?, ?, ?)`,
			g.ID, id, MemberProxy, start); err != nil {
			t.Fatal(err)
		}
	}
	done := e.openStream(b)
	if err := e.svc.SetMember(ctx, g.ID, vera.ID, true); err != nil {
		t.Fatal(err)
	}
	<-done
	if err := e.svc.SetMember(ctx, g.ID, vera.ID, true); err != nil {
		t.Fatal(err)
	}
	up, err := e.svc.UpdateGroup(ctx, g.ID, GroupInput{ProxyGroup: ptr("cn=new")})
	if err != nil || up.MemberCount != 1 {
		t.Fatalf("relinked = %+v, %v", up, err)
	}
	d, err := e.svc.GetGroup(ctx, g.ID)
	if err != nil || len(d.Members) != 1 || d.Members[0].UserID != vera.ID || d.Members[0].Source != MemberLocal {
		t.Errorf("members = %+v, %v", d.Members, err)
	}
	if _, err := e.svc.GetGroup(ctx, "nope"); !errors.Is(err, ErrNotFound) {
		t.Errorf("get unknown = %v", err)
	}
	if err := e.svc.SetMember(ctx, g.ID, otto.ID, false); !errors.Is(err, ErrNotFound) {
		t.Errorf("remove a non-member = %v", err)
	}
	if err := e.svc.SetMember(ctx, "nope", otto.ID, true); !errors.Is(err, ErrNotFound) {
		t.Errorf("add to an unknown group = %v", err)
	}

	done = e.openStream(b)
	if err := e.svc.DeleteGroup(ctx, g.ID); err != nil {
		t.Fatal(err)
	}
	<-done
	if err := e.svc.DeleteGroup(ctx, g.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("delete again = %v", err)
	}
	groups, err := e.svc.ListGroups(ctx)
	if err != nil || len(groups) != 1 {
		t.Errorf("groups = %+v, %v", groups, err)
	}
}

func TestProxyGroupSync(t *testing.T) {
	t.Parallel()
	e := newEnv(t, proxyConfig)
	ctx := context.Background()
	linked, err := e.svc.CreateGroup(ctx, GroupInput{Name: ptr("platform"), ProxyGroup: ptr("platform")})
	if err != nil {
		t.Fatal(err)
	}
	other, err := e.svc.CreateGroup(ctx, GroupInput{Name: ptr("data"), ProxyGroup: ptr("data")})
	if err != nil {
		t.Fatal(err)
	}
	local, err := e.svc.CreateGroup(ctx, GroupInput{Name: ptr("local")})
	if err != nil {
		t.Fatal(err)
	}
	b := e.browser()
	b.remote = "10.0.0.1:5000"
	b.header.Set("X-Forwarded-User", "carol")
	b.header.Set("X-Forwarded-Groups", "platform, data, unknown")
	if me := b.me(); me["username"] != "carol" {
		t.Fatalf("me = %v", me)
	}
	carol := e.user("carol")
	if err := e.svc.SetMember(ctx, local.ID, carol.ID, true); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.SetMember(ctx, other.ID, carol.ID, true); err != nil {
		t.Fatal(err)
	}
	groupsOf := func() map[string]string {
		a, err := e.svc.UserAccess(ctx, carol.ID)
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]string{}
		for _, m := range a.Groups {
			out[m.GroupName] = m.Source
		}
		return out
	}
	if g := groupsOf(); g["platform"] != MemberProxy || g["data"] != MemberLocal || g["local"] != MemberLocal {
		t.Fatalf("groups = %v", g)
	}

	// The same header changes nothing; dropping a group removes the
	// proxy membership and ends the user's streams, but keeps local ones.
	b.me()
	done := e.openStream(b)
	b.header.Set("X-Forwarded-Groups", "data")
	b.me()
	<-done
	if g := groupsOf(); len(g) != 2 || g["data"] != MemberLocal || g["local"] != MemberLocal {
		t.Errorf("after dropping platform = %v", g)
	}
	// Without the header the proxy names no groups.
	b.header.Set("X-Forwarded-Groups", "platform")
	b.me()
	b.header.Del("X-Forwarded-Groups")
	b.me()
	if g := groupsOf(); g["platform"] != "" {
		t.Errorf("without the header = %v", g)
	}
	n := 0
	for _, a := range e.actions() {
		if a == "group.proxy_sync success user" {
			n++
		}
	}
	if n != 4 {
		t.Errorf("proxy_sync entries = %d", n)
	}
	_ = linked

	// A failing sync refuses the request rather than keep stale access.
	if _, err := e.st.DB().Exec(`DROP TABLE group_members`); err != nil {
		t.Fatal(err)
	}
	if w := b.do(http.MethodGet, "/api/me", ""); w.Code != http.StatusInternalServerError {
		t.Errorf("failing sync = %d", w.Code)
	}
}

func TestConfigPermissionSets(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	ctx := context.Background()
	vera := e.addUser("vera", RoleDeveloper, false)
	e.cfg.PermissionSets = config.PermissionSets{
		{Name: "Viewer", Description: "from the file", Permissions: permissions.Permissions{HostShell: true}},
		{Name: "agents", Permissions: permissions.Permissions{AgentForwarding: true}},
	}
	sets, err := e.svc.ListPermissionSets(ctx)
	if err != nil || len(sets) != 5 || sets[0].Name != "agents" || sets[1].ID != "config:viewer" {
		t.Fatalf("sets = %+v, %v", sets, err)
	}
	var seed PermissionSet
	for _, s := range sets {
		if s.ID == "ps-viewer" {
			seed = s
		}
	}
	if !seed.HiddenByConfig || !seed.ReadOnly() {
		t.Errorf("seed = %+v", seed)
	}
	// A hidden set can't be assigned, but an assignment made before the
	// file declared its name gets the declared permissions.
	if err := e.svc.SetAssigned(ctx, SubjectUser, vera.ID, "ps-viewer", true); !errors.Is(err, ErrConfigManaged) {
		t.Errorf("assign a hidden set = %v", err)
	}
	if _, err := e.st.DB().Exec(`INSERT INTO subject_permission_sets VALUES ('user', ?, 'ps-viewer')`, vera.ID); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.SetAssigned(ctx, SubjectUser, vera.ID, "config:agents", true); err != nil {
		t.Fatal(err)
	}
	perms, _ := e.svc.Permissions(ctx, vera.ID)
	if !perms.HostShell || !perms.AgentForwarding || perms.CanServer(permissions.ServerViewSessions) {
		t.Errorf("perms = %+v", perms)
	}
	if err := e.svc.DeletePermissionSet(ctx, "config:agents"); !errors.Is(err, ErrConfigManaged) {
		t.Errorf("delete a configuration set = %v", err)
	}
	// Reloading without the sets: the seed applies again, and the
	// configuration set's assignment is skipped.
	e.cfg.PermissionSets = nil
	a, err := e.svc.UserAccess(ctx, vera.ID)
	if err != nil || len(a.Sets) != 1 || !a.Permissions.CanServer(permissions.ServerViewSessions) {
		t.Errorf("after reload = %+v, %v", a, err)
	}
	if _, err := e.svc.GetPermissionSet(ctx, "config:agents"); !errors.Is(err, ErrNotFound) {
		t.Errorf("get a removed configuration set = %v", err)
	}
	if err := e.svc.SetAssigned(ctx, SubjectUser, vera.ID, "config:agents", true); !errors.Is(err, ErrNotFound) {
		t.Errorf("assign a removed configuration set = %v", err)
	}
	if err := e.svc.SetAssigned(ctx, SubjectUser, "nobody", "ps-viewer", false); !errors.Is(err, ErrNotFound) {
		t.Errorf("unassign from an unknown user = %v", err)
	}
	// A group's removed configuration set is skipped too.
	e.cfg.PermissionSets = config.PermissionSets{{Name: "agents"}}
	g, err := e.svc.CreateGroup(ctx, GroupInput{Name: ptr("team")})
	if err != nil {
		t.Fatal(err)
	}
	if err := e.svc.SetAssigned(ctx, SubjectGroup, g.ID, "config:agents", true); err != nil {
		t.Fatal(err)
	}
	e.cfg.PermissionSets = nil
	if d, err := e.svc.GetGroup(ctx, g.ID); err != nil || len(d.Sets) != 0 {
		t.Errorf("group sets = %+v, %v", d.Sets, err)
	}
	if e.svc.Now() != e.clock.Now() {
		t.Error("Now")
	}
}
