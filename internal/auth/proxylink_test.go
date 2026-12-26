package auth

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/config"
)

// linkInviteAs makes a link invite for the user and proxy name as the
// principal by.
func (e *env) linkInviteAs(by *Principal, userID, proxyName string, ttl time.Duration) (string, Invite, error) {
	e.t.Helper()
	r := httptest.NewRequest(http.MethodPost, "/", nil)
	r = r.WithContext(WithPrincipal(r.Context(), by))
	return e.svc.CreateLinkInvite(r, userID, proxyName, ttl)
}

// mustLinkInvite makes a link invite for the user and proxy name as the
// stored admin by.
func (e *env) mustLinkInvite(by User, userID, proxyName string) string {
	e.t.Helper()
	token, _, err := e.linkInviteAs(&Principal{User: by, Role: by.Role}, userID, proxyName, 0)
	if err != nil {
		e.t.Fatal(err)
	}
	return token
}

// proxied returns a browser behind the trusted proxy, signed in as name.
func (e *env) proxied(name string) *browser {
	b := e.browser()
	b.remote = "10.0.0.1:5000"
	b.header.Set("X-Forwarded-User", name)
	return b
}

// accept posts an invite token as b, returning the status, the error
// code and the body.
func (b *browser) accept(token string) (int, string, map[string]any) {
	b.e.t.Helper()
	return b.acceptWith(token, "")
}

// acceptWith posts an invite token and a password as b.
func (b *browser) acceptWith(token, password string) (int, string, map[string]any) {
	b.e.t.Helper()
	w := b.do(http.MethodPost, "/api/invites/accept", jsonBody(map[string]string{"token": token, "password": password}))
	var m map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &m)
	code := ""
	if eb, ok := m["error"].(map[string]any); ok {
		code, _ = eb["code"].(string)
	}
	return w.Code, code, m
}

// invitePage opens the invite page for token as b.
func (b *browser) invitePage(token string) (int, map[string]any) {
	b.e.t.Helper()
	w := b.do(http.MethodGet, "/invite?token="+token, "")
	var m map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &m)
	return w.Code, m
}

func (e *env) exists(name string) bool {
	e.t.Helper()
	_, err := getUserByName(context.Background(), e.st.ReadDB(), name)
	if err != nil && !errors.Is(err, ErrNotFound) {
		e.t.Fatal(err)
	}
	return err == nil
}

// lastDetails returns the details of the last audit entry with the action
// and outcome.
func (e *env) lastDetails(action, outcome string) string {
	e.t.Helper()
	e.rec.Flush()
	var details string
	if err := e.st.ReadDB().QueryRow(`SELECT COALESCE(details, '') FROM audit_events WHERE action = ? AND outcome = ?
		ORDER BY rowid DESC LIMIT 1`, action, outcome).Scan(&details); err != nil {
		e.t.Fatal(err)
	}
	return details
}

// hasDetails reports whether an audit entry with the action and outcome
// has details containing want. Failures are written in batches, not in
// request order.
func (e *env) hasDetails(action, outcome, want string) bool {
	e.t.Helper()
	e.rec.Flush()
	var n int
	if err := e.st.ReadDB().QueryRow(`SELECT COUNT(*) FROM audit_events WHERE action = ? AND outcome = ? AND details LIKE ?`,
		action, outcome, "%"+want+"%").Scan(&n); err != nil {
		e.t.Fatal(err)
	}
	return n > 0
}

// count returns how many audit entries have the action and outcome.
func (e *env) count(action, outcome string) int {
	e.t.Helper()
	n := 0
	for _, a := range e.actions() {
		if strings.HasPrefix(a, action+" "+outcome+" ") {
			n++
		}
	}
	return n
}

func (e *env) addKey(u User) SSHKey {
	e.t.Helper()
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	k, err := e.svc.AddKey(context.Background(), u.ID, authorizedKey(e.t, pub, ""), "")
	if err != nil {
		e.t.Fatal(err)
	}
	return k
}

func TestLinkInvite(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	e := newEnv(t, proxyConfig)
	ada := e.addUser("ada", RoleAdmin, false)
	jose := e.addUser("jose", RoleDeveloper, false)
	token, inv, err := e.linkInviteAs(&Principal{User: ada, Role: RoleAdmin}, jose.ID, " jdiaz ", 0)
	if err != nil || !inv.Link() || inv.Username != "jose" || inv.ProxyName != "jdiaz" || inv.Role != "" ||
		!inv.ExpiresAt.Equal(start.Add(DefaultInviteTTL)) {
		t.Fatalf("link invite = %+v, %v", inv, err)
	}
	if info, err := e.svc.InviteInfo(ctx, token); err != nil || info.UserID != jose.ID || info.ProxyName != "jdiaz" ||
		info.Problem != InviteProxyRequired {
		t.Errorf("info = %+v, %v", info, err)
	}
	if !strings.Contains(e.lastDetails("invite.create", "success"), `"proxy_name":"jdiaz"`) {
		t.Errorf("invite.create details = %s", e.lastDetails("invite.create", "success"))
	}

	// The browser's own requests (an unrouted /favicon.ico, an <img> to
	// a missing file) answer 404 without a redirect to the sign-in page,
	// and neither they, the sign-in page nor the invite page's static
	// files, through the proxy, create the account.
	jd := e.proxied("jdiaz")
	for _, path := range []string{"/favicon.ico", "/images/missing.png"} {
		if w := jd.do(http.MethodGet, path, ""); w.Code != http.StatusNotFound || w.Header().Get("Location") != "" {
			t.Errorf("unrouted %s = %d %s", path, w.Code, w.Header().Get("Location"))
		}
	}
	if w := jd.do(http.MethodGet, LoginPage+"?next=%2Ffavicon.ico", ""); w.Code != http.StatusOK {
		t.Errorf("sign-in page = %d", w.Code)
	}
	if w := jd.do(http.MethodGet, "/static/app.css", ""); w.Code != http.StatusOK {
		t.Errorf("static file = %d", w.Code)
	}
	// Nor does the invite page, which keeps the name for accepting.
	if status, page := jd.invitePage(token); status != http.StatusOK || page["proxy_identity"] != "jdiaz" ||
		page["principal"] != "" || page["builtin"] != false || page["problem"] != "" {
		t.Errorf("invite page = %d %v", status, page)
	}
	if e.exists("jdiaz") {
		t.Fatal("a request before accepting created the proxy account")
	}
	// A built-in account's name isn't refused there either, and another
	// name is told the invite isn't theirs.
	if status, page := e.proxied("JOSE").invitePage(token); status != http.StatusOK || page["proxy_identity"] != "JOSE" ||
		page["builtin"] != true || page["problem"] != InviteProxyNameMismatch {
		t.Errorf("invite page for a built-in name = %d %v", status, page)
	}

	// Accepting it other than through the trusted proxy, or as another
	// name, is refused, and leaves the invite usable.
	if status, code, _ := e.browser().acceptWith(token, testPassword); status != http.StatusForbidden || code != "proxy_required" {
		t.Errorf("without the proxy = %d %s", status, code)
	}
	untrusted := e.browser()
	untrusted.header.Set("X-Forwarded-User", "jdiaz")
	if status, code, _ := untrusted.acceptWith(token, testPassword); status != http.StatusForbidden || code != "proxy_required" {
		t.Errorf("from an untrusted peer = %d %s", status, code)
	}
	signedIn, _ := e.signedIn("vera", RoleDeveloper)
	if status, code, _ := signedIn.acceptWith(token, testPassword); status != http.StatusForbidden || code != "proxy_required" {
		t.Errorf("in a password session = %d %s", status, code)
	}
	if status, code, _ := e.proxied("mallory").acceptWith(token, testPassword); status != http.StatusForbidden ||
		code != "proxy_name_mismatch" {
		t.Errorf("another name = %d %s", status, code)
	}
	// The account's password is checked, and a wrong one recorded.
	if status, code, _ := jd.acceptWith(token, "not the password"); status != http.StatusBadRequest || code != "wrong_password" {
		t.Errorf("wrong password = %d %s", status, code)
	}
	for _, reason := range []string{"proxy_required", "proxy_name_mismatch", "wrong_password"} {
		if !e.hasDetails("user.proxy_link", "failure", `"reason":"`+reason+`"`) {
			t.Errorf("no %s failure: %v", reason, e.actions())
		}
	}

	status, _, body := e.proxied("JDiaz").acceptWith(token, testPassword)
	if status != http.StatusCreated || body["username"] != "jose" || body["proxy_name"] != "JDiaz" || body["role"] != RoleDeveloper {
		t.Fatalf("accept = %d %v", status, body)
	}
	if e.exists("jdiaz") {
		t.Error("linking created an account")
	}
	linked := e.user("jose")
	if linked.ProxyName != "JDiaz" || !linked.ProxyLinkedAt.Equal(start) || linked.ProxyLinkedBy != ada.ID ||
		linked.Source != SourceBuiltin || linked.Role != RoleDeveloper || !linked.LastProxySignInAt.Equal(start) {
		t.Errorf("linked = %+v", linked)
	}
	if d := e.lastDetails("user.proxy_link", "success"); !strings.Contains(d, `"invited_by":"`+ada.ID+`"`) ||
		!strings.Contains(d, `"invited_by_name":"ada"`) {
		t.Errorf("link details = %s", d)
	}
	if !contains(e.actions(), "user.proxy_link success user") || !contains(e.actions(), "invite.create success anonymous") {
		t.Errorf("actions = %v", e.actions())
	}
	if status, _, _ := jd.acceptWith(token, testPassword); status != http.StatusNotFound {
		t.Errorf("used link invite = %d", status)
	}

	// Proxy sign-in with the name, in any case, signs into the account,
	// with its stored role, and the admin group per request.
	e.clock.Advance(2 * time.Minute)
	if me := jd.me(); me["username"] != "jose" || me["method"] != MethodProxy || me["role"] != RoleDeveloper {
		t.Errorf("proxy sign-in = %v", me)
	}
	if e.user("jose").LastProxySignInAt.Equal(start) {
		t.Error("the proxy sign-in wasn't recorded")
	}
	upper := e.proxied("JDiaz")
	upper.header.Set("X-Forwarded-Groups", "ops")
	if me := upper.me(); me["username"] != "jose" || me["role"] != RoleAdmin || me["group_admin"] != true {
		t.Errorf("admin group = %v", me)
	}
	if e.user("jose").Role != RoleDeveloper {
		t.Error("the admin group changed the stored role")
	}
	// The password still works, and the account's own name still isn't
	// a proxy name.
	pw := e.browser()
	if w := pw.signIn("jose", testPassword); w.Code != http.StatusOK {
		t.Errorf("password sign-in = %d", w.Code)
	}
	if w := e.proxied("jose").do(http.MethodGet, "/api/me", ""); w.Code != http.StatusForbidden {
		t.Errorf("the unlinked username = %d", w.Code)
	}

	// A linked account can't get another link invite.
	if _, _, err := e.linkInviteAs(&Principal{User: ada, Role: RoleAdmin}, jose.ID, "other", 0); !errors.Is(err, ErrAlreadyLinked) {
		t.Errorf("second link invite = %v", err)
	}

	// Unlinking ends the proxy streams, not the password session's.
	proxyStream := e.openStream(jd)
	sessionStream := e.openStream(pw)
	unlinked := make(chan string, 1)
	e.svc.OnProxyUnlinked(func(id string) { unlinked <- id })
	u, err := e.svc.UnlinkProxy(ctx, jose.ID)
	if id := <-unlinked; id != jose.ID {
		t.Errorf("the unlink hook saw %q", id)
	}
	if err != nil || u.Linked() || !u.ProxyLinkedAt.IsZero() || u.ProxyLinkedBy != "" || u.UnlinkedProxyName != "JDiaz" ||
		!u.UnlinkedProxyLinkedAt.Equal(start) || !u.ProxyUnlinkedAt.Equal(start.Add(2*time.Minute)) {
		t.Fatalf("unlink = %+v, %v", u, err)
	}
	<-proxyStream
	select {
	case <-sessionStream:
		t.Error("unlinking ended a password session's stream")
	default:
	}
	if e.sessions(jose.ID) == 0 {
		t.Error("unlinking ended the password sessions")
	}
	if !contains(e.actions(), "user.proxy_unlink success anonymous") {
		t.Errorf("actions = %v", e.actions())
	}
	if _, err := e.svc.UnlinkProxy(ctx, jose.ID); !errors.Is(err, ErrNotLinked) {
		t.Errorf("unlink again = %v", err)
	}
	if _, err := e.svc.UnlinkProxy(ctx, "nobody"); !errors.Is(err, ErrNotFound) {
		t.Errorf("unlink nobody = %v", err)
	}
	// The name is new to the proxy again.
	if me := jd.me(); me["username"] != "jdiaz" || !e.exists("jdiaz") {
		t.Errorf("after unlinking = %v", me)
	}
	// Linking again clears what the last link was.
	if _, err := e.svc.UnlinkProxy(ctx, jose.ID); !errors.Is(err, ErrNotLinked) {
		t.Errorf("unlink again = %v", err)
	}
	again := e.mustLinkInvite(ada, jose.ID, "jose2")
	if status, _, _ := e.proxied("jose2").acceptWith(again, testPassword); status != http.StatusCreated {
		t.Fatalf("link again = %d", status)
	}
	if u := e.user("jose"); u.UnlinkedProxyName != "" || !u.ProxyUnlinkedAt.IsZero() || u.ProxyName != "jose2" {
		t.Errorf("relinked = %+v", u)
	}
}

func TestUnlinkCleansUp(t *testing.T) {
	t.Parallel()
	const window = 7 * 24 * time.Hour
	ctx := context.Background()
	e := newEnv(t, func(c *config.Config) {
		proxyConfig(c)
		c.Auth.Proxy.TokenSignInWindow = config.Duration(window)
	})
	ada := e.addUser("ada", RoleAdmin, false)
	bob := e.addUser("bob", RoleDeveloper, false)
	ops, err := e.svc.CreateGroup(ctx, GroupInput{Name: ptr("platform"), ProxyGroup: ptr("platform")})
	if err != nil {
		t.Fatal(err)
	}
	local, err := e.svc.CreateGroup(ctx, GroupInput{Name: ptr("local")})
	if err != nil {
		t.Fatal(err)
	}
	if err := e.svc.SetMember(ctx, local.ID, ada.ID, true); err != nil {
		t.Fatal(err)
	}
	oldKey := e.addKey(ada)
	// A token from before the link, from a password session.
	before, _, err := e.svc.CreateToken(ctx, &Principal{User: ada, Role: RoleAdmin, Method: MethodSession}, ada.ID,
		NewToken{Name: "before", Scope: ScopeRead, ExpiresAt: start.Add(60 * 24 * time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	e.clock.Advance(time.Hour)
	if status, _, _ := e.proxied("ada.l").acceptWith(e.mustLinkInvite(ada, ada.ID, "ada.l"), testPassword); status != http.StatusCreated {
		t.Fatalf("link = %d", status)
	}
	if keys, err := e.svc.KeysAddedWhileLinked(ctx, ada.ID); err != nil || len(keys) != 0 {
		t.Errorf("keys while linked = %v, %v", keys, err)
	}
	p := e.proxied("ada.l")
	p.header.Set("X-Forwarded-Groups", "platform")
	if me := p.me(); me["username"] != "ada" {
		t.Fatalf("proxy sign-in = %v", me)
	}
	linked := e.user("ada")
	// Bob's admin right is the proxy group's, and ends with his link.
	if status, _, _ := e.proxied("bob.l").acceptWith(e.mustLinkInvite(ada, bob.ID, "bob.l"), testPassword); status != http.StatusCreated {
		t.Fatalf("link = %d", status)
	}
	pb := e.proxied("bob.l")
	pb.header.Set("X-Forwarded-Groups", "ops")
	if me := pb.me(); me["username"] != "bob" || !e.svc.StillAdmin(e.user("bob")) {
		t.Fatalf("bob through the admin group = %v", me)
	}
	if _, err := e.svc.UnlinkProxy(ctx, bob.ID); err != nil {
		t.Fatal(err)
	}
	if d := e.lastDetails("user.proxy_unlink", "success"); !strings.Contains(d, `"admin_lost":true`) {
		t.Errorf("unlinking a group admin = %s", d)
	}
	if e.svc.StillAdmin(e.user("bob")) || len(e.svc.groupAdmins.at) != 0 {
		t.Error("the group's admin right outlives the link")
	}
	// Nor does a request that was under way bring it back.
	e.svc.groupAdmins.seen(bob.ID, true, e.clock.Now())
	if e.svc.StillAdmin(e.user("bob")) {
		t.Error("a request from before the unlink counts after it")
	}
	viaProxy := &Principal{User: linked, Role: RoleAdmin, Method: MethodProxy}
	proxyValue, proxyToken, err := e.svc.CreateToken(ctx, viaProxy, ada.ID,
		NewToken{Name: "proxy", Scope: ScopeRead, ExpiresAt: start.Add(60 * 24 * time.Hour)})
	if err != nil || proxyToken.CreatedVia != TokenViaProxy {
		t.Fatalf("proxy token = %+v, %v", proxyToken, err)
	}
	// One made through the proxy for another user follows its maker's
	// proxy sign-ins, and goes with the unlink, as does an invite made
	// through the proxy.
	_, forBob, err := e.svc.CreateToken(ctx, viaProxy, bob.ID, NewToken{Name: "for bob", Scope: ScopeRead, ExpiresAt: start.Add(60 * 24 * time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	sessionValue, sessionToken, err := e.svc.CreateToken(ctx, &Principal{User: linked, Role: RoleAdmin, Method: MethodSession}, ada.ID,
		NewToken{Name: "session", Scope: ScopeRead, ExpiresAt: start.Add(60 * 24 * time.Hour)})
	if err != nil || sessionToken.CreatedVia != TokenViaSession {
		t.Fatalf("session token = %+v, %v", sessionToken, err)
	}
	if list, _ := e.svc.ListTokens(ctx, ada.ID); len(list) != 3 {
		t.Errorf("tokens = %+v", list)
	}
	newKey := e.addKey(ada)
	// A key added signed in through the proxy goes with the unlink.
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	proxyKey, err := e.svc.AddKey(WithPrincipal(ctx, viaProxy), ada.ID, authorizedKey(t, pub, ""), "proxy")
	if err != nil || proxyKey.CreatedVia != TokenViaProxy || newKey.CreatedVia != TokenViaSession {
		t.Fatalf("keys = %+v %+v, %v", proxyKey, newKey, err)
	}
	var deleted []string
	e.svc.OnKeyDeleted(func(userID, keyID string) { deleted = append(deleted, userID+"/"+keyID) })

	bearer := func(value string) int {
		b := e.browser()
		b.header.Set("Authorization", "Bearer "+value)
		return b.do(http.MethodGet, "/api/me", "").Code
	}
	// Tokens made through the proxy follow the sign-in window, even on a
	// built-in account; the others don't.
	e.clock.Advance(window)
	if bearer(proxyValue) != http.StatusUnauthorized || bearer(sessionValue) != http.StatusOK || bearer(before) != http.StatusOK {
		t.Errorf("past the window = %d %d %d", bearer(proxyValue), bearer(sessionValue), bearer(before))
	}
	if live, err := tokenLive(ctx, e.st.ReadDB(), proxyToken.ID, e.clock.Now(), window); err != nil || live {
		t.Errorf("proxy token live = %v, %v", live, err)
	}
	if live, err := tokenLive(ctx, e.st.ReadDB(), forBob.ID, e.clock.Now(), window); err != nil || live {
		t.Errorf("bob's token live = %v, %v", live, err)
	}
	p.me()
	if bearer(proxyValue) != http.StatusOK {
		t.Error("a proxy sign-in didn't bring the token back")
	}
	if live, err := tokenLive(ctx, e.st.ReadDB(), forBob.ID, e.clock.Now(), window); err != nil || !live {
		t.Errorf("bob's token live after the sign-in = %v, %v", live, err)
	}
	r := httptest.NewRequest(http.MethodPost, "/", nil)
	proxyInvite, _, err := e.svc.CreateInvite(r.WithContext(WithPrincipal(ctx, viaProxy)), RoleDeveloper, 0)
	if err != nil {
		t.Fatal(err)
	}
	sessionInvite, _ := e.inviteAs(ada, RoleDeveloper, 0)
	if g, _ := e.svc.GetGroup(ctx, ops.ID); len(g.Members) != 1 {
		t.Fatalf("proxy members = %+v", g.Members)
	}

	u, err := e.svc.UnlinkProxy(ctx, ada.ID)
	if err != nil {
		t.Fatal(err)
	}
	if bearer(proxyValue) != http.StatusUnauthorized || bearer(sessionValue) != http.StatusOK || bearer(before) != http.StatusOK {
		t.Errorf("after unlinking = %d %d %d", bearer(proxyValue), bearer(sessionValue), bearer(before))
	}
	if list, _ := e.svc.ListTokens(ctx, bob.ID); len(list) != 0 {
		t.Errorf("bob's tokens = %+v", list)
	}
	if e.count("token.revoke", "success") != 2 || !strings.Contains(e.lastDetails("token.revoke", "success"), "proxy_unlink") {
		t.Errorf("revokes = %v", e.actions())
	}
	if _, err := e.svc.InviteInfo(ctx, proxyInvite); !errors.Is(err, ErrInviteInvalid) {
		t.Errorf("invite made through the proxy = %v", err)
	}
	if _, err := e.svc.InviteInfo(ctx, sessionInvite); err != nil {
		t.Errorf("invite made in a password session = %v", err)
	}
	if !strings.Contains(e.lastDetails("invite.revoke", "success"), `"reason":"proxy_unlink"`) {
		t.Errorf("invite revoke = %s", e.lastDetails("invite.revoke", "success"))
	}
	if g, _ := e.svc.GetGroup(ctx, ops.ID); len(g.Members) != 0 {
		t.Errorf("proxy members after unlinking = %+v", g.Members)
	}
	if g, _ := e.svc.GetGroup(ctx, local.ID); len(g.Members) != 1 {
		t.Errorf("local members after unlinking = %+v", g.Members)
	}
	if d := e.lastDetails("user.proxy_unlink", "success"); !strings.Contains(d, `"groups_removed":["platform"]`) ||
		!strings.Contains(d, `"tokens_revoked":2`) || !strings.Contains(d, `"keys_deleted":1`) {
		t.Errorf("unlink details = %s", d)
	}
	if len(deleted) != 1 || deleted[0] != ada.ID+"/"+proxyKey.ID ||
		!strings.Contains(e.lastDetails("ssh_key.delete", "success"), `"reason":"proxy_unlink"`) {
		t.Errorf("deleted keys = %v, %s", deleted, e.lastDetails("ssh_key.delete", "success"))
	}
	// The keys added since the link are listed for review, not the
	// older ones.
	keys, err := e.svc.KeysAddedWhileLinked(ctx, u.ID)
	if err != nil || len(keys) != 1 || keys[0].ID != newKey.ID || keys[0].ID == oldKey.ID {
		t.Errorf("keys since the link = %+v, %v", keys, err)
	}
	if keys, err := e.svc.KeysAddedWhileLinked(ctx, bob.ID); err != nil || len(keys) != 0 {
		t.Errorf("never linked = %v, %v", keys, err)
	}
	if _, err := e.svc.KeysAddedWhileLinked(ctx, "nobody"); !errors.Is(err, ErrNotFound) {
		t.Errorf("nobody = %v", err)
	}
}

func TestCreateLinkInviteRefusals(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	e := newEnv(t, proxyConfig)
	ada := e.addUser("ada", RoleAdmin, false)
	dev := e.addUser("dev", RoleDeveloper, false)
	off := e.addUser("off", RoleDeveloper, false)
	temp := e.addUser("temp", RoleDeveloper, true)
	if _, err := e.svc.SetDisabled(ctx, &Principal{User: ada, Role: RoleAdmin}, off.ID, true); err != nil {
		t.Fatal(err)
	}
	if e.proxied("carol").me() == nil {
		t.Fatal("proxy sign-in failed")
	}
	carol := e.user("carol")
	admin := &Principal{User: ada, Role: RoleAdmin}
	for name, tc := range map[string]struct {
		by   *Principal
		id   string
		pn   string
		ttl  time.Duration
		want func(error) bool
	}{
		"group admin": {&Principal{User: dev, Role: RoleAdmin, GroupAdmin: true}, dev.ID, "d", 0,
			func(err error) bool { return errors.Is(err, ErrForbidden) }},
		"no principal": {nil, dev.ID, "d", 0, func(err error) bool { return errors.Is(err, ErrForbidden) }},
		"ttl":          {admin, dev.ID, "d", time.Minute, isInput("expires_in_hours")},
		"no name":      {admin, dev.ID, " ", 0, isInput("proxy_name")},
		"bad name":     {admin, dev.ID, "not a name", 0, isInput("proxy_name")},
		"unknown":      {admin, "nobody", "d", 0, isInput("user_id")},
		"proxy user":   {admin, carol.ID, "d", 0, isInput("user_id")},
		"disabled":     {admin, off.ID, "d", 0, isInput("user_id")},
		"temporary":    {admin, temp.ID, "d", 0, func(err error) bool { return errors.Is(err, ErrMustChangePassword) }},
		"taken":        {admin, dev.ID, "Carol", 0, func(err error) bool { return errors.Is(err, ErrProxyNameTaken) }},
		"username":     {admin, dev.ID, "ada", 0, func(err error) bool { return errors.Is(err, ErrProxyNameTaken) }},
	} {
		r := httptest.NewRequest(http.MethodPost, "/", nil)
		if tc.by != nil {
			r = r.WithContext(WithPrincipal(r.Context(), tc.by))
		}
		if _, _, err := e.svc.CreateLinkInvite(r, tc.id, tc.pn, tc.ttl); !tc.want(err) {
			t.Errorf("%s: %v", name, err)
		}
	}

	// An account has one pending link invite: a new one revokes the one
	// before.
	first := e.mustLinkInvite(ada, dev.ID, "d1")
	second := e.mustLinkInvite(ada, dev.ID, "d2")
	if _, err := e.svc.InviteInfo(ctx, first); !errors.Is(err, ErrInviteInvalid) {
		t.Errorf("replaced invite = %v", err)
	}
	if info, err := e.svc.InviteInfo(ctx, second); err != nil || info.ProxyName != "d2" {
		t.Errorf("new invite = %+v, %v", info, err)
	}
	if d := e.lastDetails("invite.revoke", "success"); !strings.Contains(d, `"reason":"replaced"`) {
		t.Errorf("revoke details = %s", d)
	}
	if list, _ := e.svc.ListInvites(ctx); len(list) != 1 || list[0].ProxyName != "d2" || !list[0].Usable {
		t.Errorf("list = %+v", list)
	}
}

func isInput(field string) func(error) bool {
	return func(err error) bool {
		ie, ok := errors.AsType[*InputError](err)
		return ok && ie.Field == field
	}
}

func TestLinkNameTaken(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	e := newEnv(t, proxyConfig)
	ada := e.addUser("ada", RoleAdmin, false)
	jose := e.addUser("jose", RoleDeveloper, false)
	alice := e.addUser("alice", RoleDeveloper, false)
	if status, _, _ := e.proxied("al").acceptWith(e.mustLinkInvite(ada, alice.ID, "al"), testPassword); status != http.StatusCreated {
		t.Fatalf("link alice = %d", status)
	}
	if _, _, err := e.linkInviteAs(&Principal{User: ada, Role: RoleAdmin}, jose.ID, "AL", 0); !errors.Is(err, ErrProxyNameTaken) {
		t.Errorf("a linked name = %v", err)
	}

	// The name gets an account after the invite is made: the invite
	// says so, and accepting it is refused.
	token := e.mustLinkInvite(ada, jose.ID, "newname")
	if e.proxied("newname").me() == nil {
		t.Fatal("proxy sign-in failed")
	}
	if list, _ := e.svc.ListInvites(ctx); len(list) != 1 || list[0].Usable || list[0].Problem != InviteProxyNameTaken {
		t.Errorf("list = %+v", list)
	}
	if status, page := e.proxied("newname").invitePage(token); status != http.StatusOK || page["problem"] != InviteProxyNameTaken {
		t.Errorf("invite page = %d %v", status, page)
	}
	if status, code, _ := e.proxied("NewName").acceptWith(token, testPassword); status != http.StatusConflict || code != "proxy_name_taken" {
		t.Errorf("taken = %d %s", status, code)
	}
	if !e.hasDetails("user.proxy_link", "failure", `"reason":"proxy_name_taken"`) {
		t.Errorf("actions = %v", e.actions())
	}

	// The account's own username can be its proxy name.
	own := e.mustLinkInvite(ada, jose.ID, "Jose")
	if status, page := e.proxied("jose").invitePage(own); status != http.StatusOK || page["problem"] != "" || page["builtin"] != true {
		t.Errorf("own name page = %d %v", status, page)
	}
	if status, _, body := e.proxied("jose").acceptWith(own, testPassword); status != http.StatusCreated || body["proxy_name"] != "jose" {
		t.Fatalf("own name = %d %v", status, body)
	}
	if me := e.proxied("JOSE").me(); me["username"] != "jose" {
		t.Errorf("proxy sign-in = %v", me)
	}
}

func TestLinkInviteAccountChanged(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	e := newEnv(t, proxyConfig)
	ada := e.addUser("ada", RoleAdmin, false)
	jose := e.addUser("jose", RoleDeveloper, false)
	set := func(q string, args ...any) {
		t.Helper()
		if _, err := e.st.DB().Exec(q, args...); err != nil {
			t.Fatal(err)
		}
	}
	problem := func() string {
		t.Helper()
		list, err := e.svc.ListInvites(ctx)
		if err != nil || len(list) != 1 {
			t.Fatalf("list = %+v, %v", list, err)
		}
		return list[0].Problem
	}
	token := e.mustLinkInvite(ada, jose.ID, "jd")

	// Given a temporary password after the invite was made.
	set(`UPDATE users SET must_change_password = 1 WHERE id = ?`, jose.ID)
	if p := problem(); p != InviteAccountMustChange {
		t.Errorf("problem = %s", p)
	}
	if status, code, _ := e.proxied("jd").acceptWith(token, testPassword); status != http.StatusConflict || code != "must_change_password" {
		t.Errorf("temporary password = %d %s", status, code)
	}
	// The account's state is checked before the password: a wrong one
	// gets the same answer and costs no failed sign-in.
	if status, code, _ := e.proxied("jd").acceptWith(token, "not the password"); status != http.StatusConflict || code != "must_change_password" {
		t.Errorf("temporary password, wrong password = %d %s", status, code)
	}
	if e.hasDetails("user.proxy_link", "failure", "wrong_password") {
		t.Error("the password was checked")
	}
	set(`UPDATE users SET must_change_password = 0 WHERE id = ?`, jose.ID)

	// Linked another way since.
	set(`UPDATE users SET proxy_name = 'other' WHERE id = ?`, jose.ID)
	if p := problem(); p != InviteAccountLinked {
		t.Errorf("problem = %s", p)
	}
	if status, code, _ := e.proxied("jd").acceptWith(token, testPassword); status != http.StatusConflict || code != "proxy_linked" {
		t.Errorf("linked since = %d %s", status, code)
	}
	set(`UPDATE users SET proxy_name = 'jd' WHERE id = ?`, jose.ID)
	if status, page := e.proxied("jd").invitePage(token); status != http.StatusOK || page["problem"] != InviteAccountLinked {
		t.Errorf("as the linked name = %d %v", status, page)
	}
	if status, code, _ := e.proxied("jd").acceptWith(token, testPassword); status != http.StatusConflict || code != "proxy_linked" {
		t.Errorf("as the linked name = %d %s", status, code)
	}
	set(`UPDATE users SET proxy_name = NULL WHERE id = ?`, jose.ID)

	// Disabled behind the service's back.
	set(`UPDATE users SET disabled_at = ? WHERE id = ?`, start, jose.ID)
	if p := problem(); p != InviteAccountDisabled {
		t.Errorf("problem = %s", p)
	}
	if status, _, _ := e.proxied("jd").acceptWith(token, testPassword); status != http.StatusNotFound {
		t.Errorf("disabled = %d", status)
	}
	if _, err := e.svc.InviteInfo(ctx, token); err != nil {
		t.Errorf("info = %v", err)
	}
	set(`UPDATE users SET disabled_at = NULL WHERE id = ?`, jose.ID)

	// Signed into another account through the proxy.
	if e.proxied("carol").me() == nil {
		t.Fatal("proxy sign-in failed")
	}
	if status, code, _ := e.proxied("carol").acceptWith(token, testPassword); status != http.StatusForbidden || code != "proxy_name_mismatch" {
		t.Errorf("another account = %d %s", status, code)
	}
	if p := problem(); p != "" {
		t.Errorf("problem = %s", p)
	}
}

func TestLinkInviteRevoked(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	e := newEnv(t, proxyConfig)
	ada := e.addUser("ada", RoleAdmin, false)
	bea := e.addUser("bea", RoleAdmin, false)
	jose := e.addUser("jose", RoleDeveloper, false)
	admin := &Principal{User: ada, Role: RoleAdmin}
	gone := func(token, why string) {
		t.Helper()
		if _, err := e.svc.InviteInfo(ctx, token); !errors.Is(err, ErrInviteInvalid) {
			t.Errorf("%s: info = %v", why, err)
		}
		if d := e.lastDetails("invite.revoke", "success"); !strings.Contains(d, `"reason":"`+why+`"`) {
			t.Errorf("%s: details = %s", why, d)
		}
	}

	// Disabling revokes it, so enabling doesn't bring it back.
	token := e.mustLinkInvite(ada, jose.ID, "jd")
	if _, err := e.svc.SetDisabled(ctx, admin, jose.ID, true); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.SetDisabled(ctx, admin, jose.ID, false); err != nil {
		t.Fatal(err)
	}
	gone(token, "disabled")

	// So does a role change.
	token = e.mustLinkInvite(ada, jose.ID, "jd")
	role := RoleAdmin
	if _, err := e.svc.UpdateUser(ctx, admin, jose.ID, UserChange{Role: &role}); err != nil {
		t.Fatal(err)
	}
	gone(token, "role_changed")

	// An inviter demoted or disabled leaves it unusable.
	demoted := e.mustLinkInvite(bea, jose.ID, "jd")
	dev := RoleDeveloper
	if _, err := e.svc.UpdateUser(ctx, admin, bea.ID, UserChange{Role: &dev}); err != nil {
		t.Fatal(err)
	}
	if list, _ := e.svc.ListInvites(ctx); len(list) != 1 || list[0].Usable || list[0].Problem != InviteInviterNotAdmin {
		t.Errorf("list = %+v", list)
	}
	if status, _, _ := e.proxied("jd").acceptWith(demoted, testPassword); status != http.StatusNotFound {
		t.Errorf("demoted inviter = %d", status)
	}
	if _, err := e.svc.SetDisabled(ctx, admin, bea.ID, true); err != nil {
		t.Fatal(err)
	}
	if list, _ := e.svc.ListInvites(ctx); len(list) != 1 || list[0].Problem != InviteInviterDisabled {
		t.Errorf("list = %+v", list)
	}
}

func TestRoleInviteThroughProxy(t *testing.T) {
	t.Parallel()
	e := newEnv(t, proxyConfig)
	ada := e.addUser("ada", RoleAdmin, false)
	e.addUser("bob", RoleDeveloper, false)
	token, _ := e.inviteAs(ada, RoleAdmin, 0)
	// A built-in account's name is told up front, refused, and the
	// invite stays.
	if status, page := e.proxied("bob").invitePage(token); status != http.StatusOK || page["problem"] != InviteProxyNameBuiltin {
		t.Errorf("built-in name page = %d %v", status, page)
	}
	if status, code, _ := e.proxied("bob").accept(token); status != http.StatusForbidden || code != "forbidden" {
		t.Errorf("built-in name = %d %s", status, code)
	}
	if status, page := e.proxied("newbie").invitePage(token); status != http.StatusOK || page["problem"] != "" {
		t.Errorf("new name page = %d %v", status, page)
	}
	// A new name gets its proxy account with the invite's role.
	status, _, body := e.proxied("newbie").accept(token)
	if status != http.StatusCreated || body["username"] != "newbie" || body["role"] != RoleAdmin {
		t.Fatalf("accept = %d %v", status, body)
	}
	if u := e.user("newbie"); u.Source != SourceProxy || u.Role != RoleAdmin {
		t.Errorf("newbie = %+v", u)
	}
	if !contains(e.actions(), "user.proxy_create success user") || !contains(e.actions(), "invite.accept success user") {
		t.Errorf("actions = %v", e.actions())
	}
	if status, _ := e.proxied("x").invitePage("tpi_nope"); status != http.StatusNotFound {
		t.Errorf("bad token page = %d", status)
	}
}

func TestBootstrapUnlinks(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	e := newEnv(t, func(c *config.Config) {
		proxyConfig(c)
		c.Auth.BootstrapAdmin = config.BootstrapAdmin{Name: "jose"}
	})
	jose := e.addUser("jose", RoleDeveloper, false)
	bob := e.addUser("bob", RoleDeveloper, false)
	g, err := e.svc.CreateGroup(ctx, GroupInput{Name: ptr("platform"), ProxyGroup: ptr("platform")})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.st.DB().Exec(`INSERT INTO group_members (group_id, user_id, source, added_at) VALUES (?, ?, ?, ?)`,
		g.ID, jose.ID, MemberProxy, start); err != nil {
		t.Fatal(err)
	}
	pending := e.mustLinkInvite(e.addUser("old", RoleAdmin, false), jose.ID, "jose.new")
	if _, err := e.st.DB().Exec(`UPDATE users SET proxy_name = 'jd', proxy_linked_at = ?, role = 'admin' WHERE id = ?`, start, jose.ID); err != nil {
		t.Fatal(err)
	}
	linked := e.user("jose")
	if _, _, err := e.svc.CreateToken(ctx, &Principal{User: linked, Role: RoleAdmin, Method: MethodProxy}, bob.ID,
		NewToken{Name: "for bob", Scope: ScopeRead, ExpiresAt: start.Add(24 * time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.st.DB().Exec(`UPDATE users SET disabled_at = ?, volumes_delete_after = ?, offboard_hold_reason = 'legal'
		WHERE username IN ('old', 'jose')`, start, start); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.Bootstrap(ctx); err != nil {
		t.Fatal(err)
	}
	if u := e.user("jose"); u.Linked() || u.Role != RoleAdmin || u.UnlinkedProxyName != "jd" {
		t.Errorf("recovered = %+v", u)
	}
	if list, _ := e.svc.ListTokens(ctx, bob.ID); len(list) != 0 {
		t.Errorf("bob's tokens = %+v", list)
	}
	if detail, _ := e.svc.GetGroup(ctx, g.ID); len(detail.Members) != 0 {
		t.Errorf("members = %+v", detail.Members)
	}
	var revoked bool
	if err := e.st.ReadDB().QueryRow(`SELECT revoked_at IS NOT NULL FROM invites WHERE token_hash = ?`, hashToken(pending)).Scan(&revoked); err != nil || !revoked {
		t.Errorf("pending link invite revoked = %v, %v", revoked, err)
	}
	if d := e.lastDetails("auth.bootstrap", "success"); !strings.Contains(d, `"groups_removed":["platform"]`) ||
		!strings.Contains(d, `"offboarding_cleared"`) || !strings.Contains(d, `"hold_reason":"legal"`) {
		t.Errorf("details = %s", d)
	}
}

func TestLinkingRoutesKeepProxyNames(t *testing.T) {
	t.Parallel()
	e := newEnv(t, proxyConfig)
	e.addUser("bob", RoleDeveloper, false)
	// Static files, the sign-in page and paths no route matches neither
	// create the proxy account nor refuse a built-in account's name.
	for _, name := range []string{"newbie", "bob"} {
		if w := e.proxied(name).do(http.MethodGet, "/static/app.css", ""); w.Code != http.StatusOK {
			t.Errorf("%s on a static file = %d", name, w.Code)
		}
		if w := e.proxied(name).do(http.MethodGet, "/favicon.ico", ""); w.Code != http.StatusNotFound {
			t.Errorf("%s on an unrouted path = %d", name, w.Code)
		}
		if w := e.proxied(name).do(http.MethodGet, LoginPage, ""); w.Code != http.StatusOK {
			t.Errorf("%s on the sign-in page = %d", name, w.Code)
		}
	}
	if e.exists("newbie") {
		t.Error("a static file or unrouted path created a proxy account")
	}
	// Without a proxy name, an unmatched page still goes to sign in.
	if w := e.browser().do(http.MethodGet, "/favicon.ico", ""); w.Code != http.StatusSeeOther {
		t.Errorf("unrouted path without the proxy = %d", w.Code)
	}
	// Other public routes keep the proxy's behaviour:
	// a new name gets its account, a built-in account's name is refused.
	if w := e.proxied("newbie").do(http.MethodGet, "/open", ""); w.Code != http.StatusOK || !e.exists("newbie") {
		t.Errorf("newbie on a public route = %d", w.Code)
	}
	if w := e.proxied("bob").do(http.MethodGet, "/open", ""); w.Code != http.StatusForbidden {
		t.Errorf("bob on a public route = %d", w.Code)
	}
	// An existing proxy account still signs in on a static file.
	if w := e.proxied("newbie").do(http.MethodGet, "/static/app.css", ""); w.Code != http.StatusOK {
		t.Errorf("newbie on a static file = %d", w.Code)
	}
}
