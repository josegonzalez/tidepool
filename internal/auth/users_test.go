package auth

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/josegonzalez/tidepool/internal/config"
)

func ptr[T any](v T) *T { return &v }

func TestCreateAndListUsers(t *testing.T) {
	t.Parallel()
	e := newEnv(t, func(c *config.Config) { c.Users.UIDBase = 20000 })
	ctx := context.Background()
	u, err := e.svc.CreateUser(ctx, NewUser{Username: "vera", Role: RoleDeveloper, Password: testPassword,
		Profile: Profile{DisplayName: ptr("Vera R"), Email: ptr("vera@example.com")}})
	if err != nil || u.UID != 20000 || !u.MustChangePassword || u.DisplayName != "Vera R" {
		t.Fatalf("CreateUser = %+v, %v", u, err)
	}
	u2, err := e.svc.CreateUser(ctx, NewUser{Username: "ada", Role: RoleAdmin, Password: testPassword})
	if err != nil || u2.UID != 20001 || u2.GID != 20001 {
		t.Fatalf("second user = %+v, %v", u2, err)
	}
	for _, in := range []NewUser{
		{Username: "VERA", Role: RoleDeveloper, Password: testPassword},
		{Username: "", Role: RoleDeveloper, Password: testPassword},
		{Username: "bob", Role: "root", Password: testPassword},
		{Username: "bob", Role: RoleDeveloper, Password: "short"},
		{Username: "bob", Role: RoleDeveloper, Password: testPassword, Profile: Profile{Email: ptr("not an email")}},
	} {
		if _, err := e.svc.CreateUser(ctx, in); err == nil {
			t.Errorf("CreateUser(%+v) succeeded", in)
		}
	}
	if _, err := e.svc.CreateUser(ctx, NewUser{Username: "VERA", Role: RoleDeveloper, Password: testPassword}); !errors.Is(err, ErrUsernameTaken) {
		t.Errorf("taken name: %v", err)
	}
	// A larger base applies to later users only.
	e.cfg.Users.UIDBase = 30000
	u3, _ := e.svc.CreateUser(ctx, NewUser{Username: "cy", Role: RoleDeveloper, Password: testPassword})
	if u3.UID != 30000 {
		t.Errorf("uid after raising the base = %d", u3.UID)
	}
	users, err := e.svc.ListUsers(ctx, "", 2)
	if err != nil || len(users) != 2 || users[0].Username != "ada" || users[1].Username != "cy" {
		t.Fatalf("ListUsers = %+v, %v", users, err)
	}
	if rest, _ := e.svc.ListUsers(ctx, "cy", 10); len(rest) != 1 || rest[0].Username != "vera" {
		t.Errorf("second page = %+v", rest)
	}
	if got, err := e.svc.GetUser(ctx, u.ID); err != nil || got.Email != "vera@example.com" {
		t.Errorf("GetUser = %+v, %v", got, err)
	}
	if _, err := e.svc.GetUser(ctx, "nope"); !errors.Is(err, ErrNotFound) {
		t.Errorf("GetUser(nope) = %v", err)
	}
	if !contains(e.actions(), "user.create success anonymous") {
		t.Errorf("actions = %v", e.actions())
	}
}

func TestUpdateUserAndProfile(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	ctx := context.Background()
	admin := e.addUser("ada", RoleAdmin, false)
	dev := e.addUser("vera", RoleDeveloper, false)
	by := &Principal{User: admin, Role: RoleAdmin}

	if _, err := e.svc.UpdateUser(ctx, by, admin.ID, UserChange{Role: ptr(RoleDeveloper)}); !errors.Is(err, ErrSelf) {
		t.Errorf("demote self: %v", err)
	}
	u, err := e.svc.UpdateUser(ctx, by, dev.ID, UserChange{Role: ptr(RoleAdmin), Profile: Profile{DisplayName: ptr("Vera")}})
	if err != nil || u.Role != RoleAdmin || u.DisplayName != "Vera" {
		t.Fatalf("promote = %+v, %v", u, err)
	}
	// With two admins one can be demoted; the last one can't.
	if _, err := e.svc.UpdateUser(ctx, &Principal{User: dev}, admin.ID, UserChange{Role: ptr(RoleDeveloper)}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.UpdateUser(ctx, by, dev.ID, UserChange{Role: ptr(RoleDeveloper)}); !errors.Is(err, ErrLastAdmin) {
		t.Errorf("demote the last admin: %v", err)
	}
	if _, err := e.svc.UpdateUser(ctx, by, dev.ID, UserChange{Role: ptr("root")}); err == nil {
		t.Error("invalid role accepted")
	}
	if _, err := e.svc.UpdateUser(ctx, by, dev.ID, UserChange{Profile: Profile{DisplayName: ptr(" padded ")}}); err == nil {
		t.Error("padded display name accepted")
	}
	if _, err := e.svc.UpdateUser(ctx, by, "nope", UserChange{}); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown user: %v", err)
	}
	p, err := e.svc.UpdateProfile(ctx, dev.ID, Profile{DisplayName: ptr(""), Email: ptr("v@example.com")})
	if err != nil || p.DisplayName != "" || p.Email != "v@example.com" || len(p.HomeExcludes) != 0 {
		t.Errorf("UpdateProfile = %+v, %v", p, err)
	}
	p, err = e.svc.UpdateProfile(ctx, dev.ID, Profile{HomeExcludes: &[]string{"node_modules/", "~/.cache/"}})
	if got, gerr := e.svc.GetUser(ctx, dev.ID); err != nil || gerr != nil || len(p.HomeExcludes) != 2 || len(got.HomeExcludes) != 2 ||
		got.HomeExcludes[1] != "~/.cache/" {
		t.Errorf("excludes = %+v, %+v, %v %v", p.HomeExcludes, got.HomeExcludes, err, gerr)
	}
	// The login shell (§7.9.2): a name users.login_shells offers, or ""
	// for the default.
	if p, err = e.svc.UpdateProfile(ctx, dev.ID, Profile{LoginShell: ptr("zsh")}); err != nil || p.LoginShell != "zsh" {
		t.Errorf("login shell = %q, %v", p.LoginShell, err)
	}
	if got, _ := e.svc.GetUser(ctx, dev.ID); got.LoginShell != "zsh" {
		t.Errorf("stored login shell = %q", got.LoginShell)
	}
	for _, bad := range []string{"/bin/zsh", "tcsh", "ZSH"} {
		var in *InputError
		if _, err := e.svc.UpdateProfile(ctx, dev.ID, Profile{LoginShell: ptr(bad)}); !errors.As(err, &in) || in.Field != "login_shell" ||
			in.Msg != "must be empty or one of bash, zsh, fish" {
			t.Errorf("login shell %q: %v", bad, err)
		}
	}
	// A shell the configuration stopped offering stays while the user
	// changes other fields, and can't be chosen again once left.
	e.cfg.Users.LoginShells = []string{"bash"}
	if p, err = e.svc.UpdateProfile(ctx, dev.ID, Profile{DisplayName: ptr("Vera"), LoginShell: ptr("zsh")}); err != nil ||
		p.LoginShell != "zsh" || p.DisplayName != "Vera" {
		t.Errorf("kept login shell = %+v, %v", p, err)
	}
	if p, err = e.svc.UpdateProfile(ctx, dev.ID, Profile{LoginShell: ptr("")}); err != nil || p.LoginShell != "" {
		t.Errorf("default login shell = %q, %v", p.LoginShell, err)
	}
	if _, err := e.svc.UpdateProfile(ctx, dev.ID, Profile{LoginShell: ptr("zsh")}); err == nil {
		t.Error("chose a shell no longer offered")
	}
	e.cfg.Users.LoginShells = nil
	var in *InputError
	if _, err := e.svc.UpdateProfile(ctx, dev.ID, Profile{LoginShell: ptr("bash")}); !errors.As(err, &in) ||
		in.Msg != "must be empty: no login shell is offered" {
		t.Errorf("none offered: %v", err)
	}
	for _, bad := range []Profile{
		{Email: ptr("Vera <v@example.com>")},
		{Email: ptr(strings.Repeat("a", 250) + "@example.com")},
		{DisplayName: ptr(strings.Repeat("x", 129))},
		{DisplayName: ptr("tab\there")},
		{HomeExcludes: &[]string{"/etc"}},
		{HomeExcludes: &[]string{"ok/", "a/../b"}},
		{HomeExcludes: ptr(make([]string, 101))},
	} {
		if _, err := e.svc.UpdateProfile(ctx, dev.ID, bad); err == nil {
			t.Errorf("UpdateProfile(%+v) accepted", bad)
		}
	}
}

func TestSetDisabled(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	ctx := context.Background()
	b, admin := e.signedIn("ada", RoleAdmin)
	vb, dev := e.signedIn("vera", RoleDeveloper)
	by := &Principal{User: admin, Role: RoleAdmin}
	if _, err := e.svc.SetDisabled(ctx, by, admin.ID, true); !errors.Is(err, ErrSelf) {
		t.Errorf("disable self: %v", err)
	}
	u, err := e.svc.SetDisabled(ctx, by, dev.ID, true)
	if err != nil || !u.Disabled() || !u.VolumesDeleteAfter.Equal(start.Add(30*24*time.Hour)) {
		t.Fatalf("disable = %+v, %v", u, err)
	}
	if vb.me() != nil || e.sessions(dev.ID) != 0 {
		t.Error("a disabled user is still signed in")
	}
	if w := e.browser().signIn("vera", testPassword); w.Code != http.StatusUnauthorized {
		t.Errorf("disabled sign in: %d", w.Code)
	}
	if _, err := e.svc.SetDisabled(ctx, by, dev.ID, true); err != nil {
		t.Errorf("disabling twice: %v", err)
	}
	u, err = e.svc.SetDisabled(ctx, by, dev.ID, false)
	if err != nil || u.Disabled() || !u.VolumesDeleteAfter.IsZero() {
		t.Errorf("enable = %+v, %v", u, err)
	}
	if d := e.lastDetails("user.disable", "success"); strings.Contains(d, AuditAdminLost) {
		t.Errorf("disabling a developer = %s", d)
	}
	_, second := e.signedIn("abe", RoleAdmin)
	if _, err := e.svc.SetDisabled(ctx, by, second.ID, true); err != nil {
		t.Fatal(err)
	}
	if d := e.lastDetails("user.disable", "success"); !strings.Contains(d, `"admin_lost":true`) {
		t.Errorf("disabling an admin = %s", d)
	}
	// The last enabled admin can't be disabled, even by another account.
	if _, err := e.svc.SetDisabled(ctx, &Principal{User: dev}, admin.ID, true); !errors.Is(err, ErrLastAdmin) {
		t.Errorf("disable the last admin: %v", err)
	}
	if b.me() == nil {
		t.Error("the admin was signed out")
	}
	acts := e.actions()
	if !contains(acts, "user.disable success anonymous") || !contains(acts, "user.enable success anonymous") {
		t.Errorf("actions = %v", acts)
	}
}

func TestInvites(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	admin, _ := e.signedIn("ada", RoleAdmin)
	dev, _ := e.signedIn("dev", RoleDeveloper)
	if w := dev.do(http.MethodPost, "/api/invites?role=developer", ""); w.Code != http.StatusForbidden {
		t.Errorf("developer invite: %d", w.Code)
	}
	if w := admin.do(http.MethodPost, "/api/invites?role=root", ""); w.Code != http.StatusBadRequest {
		t.Errorf("bad role: %d", w.Code)
	}
	w := admin.do(http.MethodPost, "/api/invites?role=admin", "")
	token := w.Body.String()
	if w.Code != http.StatusOK || !strings.HasPrefix(token, InvitePrefix) {
		t.Fatalf("invite: %d %s", w.Code, token)
	}
	b := e.browser()
	accept := func(b *browser, token, name, pw string) int {
		return b.do(http.MethodPost, "/api/invites/accept", jsonBody(map[string]string{"token": token, "username": name, "password": pw})).Code
	}
	if c := accept(b, token, "new", "short"); c != http.StatusBadRequest {
		t.Errorf("short password: %d", c)
	}
	if c := accept(b, "nope", "new", testPassword); c != http.StatusNotFound {
		t.Errorf("malformed token: %d", c)
	}
	if c := accept(b, InvitePrefix+"unknown", "new", testPassword); c != http.StatusNotFound {
		t.Errorf("unknown token: %d", c)
	}
	if c := accept(b, token, "ADA", testPassword); c != http.StatusConflict {
		t.Errorf("taken name: %d", c)
	}
	if c := accept(b, token, "newbie", testPassword); c != http.StatusCreated {
		t.Fatalf("accept: %d", c)
	}
	if me := b.me(); me["username"] != "newbie" || me["role"] != RoleAdmin {
		t.Errorf("me after accepting = %v", me)
	}
	if u := e.user("newbie"); u.UID != 10002 || u.MustChangePassword {
		t.Errorf("new user = %+v", u)
	}
	if c := accept(e.browser(), token, "again", testPassword); c != http.StatusNotFound {
		t.Errorf("used invite: %d", c)
	}
	// Invites expire.
	w = admin.do(http.MethodPost, "/api/invites?role=developer", "")
	e.clock.Advance(DefaultInviteTTL)
	if c := accept(e.browser(), w.Body.String(), "late", testPassword); c != http.StatusNotFound {
		t.Errorf("expired invite: %d", c)
	}
	acts := e.actions()
	if !contains(acts, "invite.create success user") || !contains(acts, "invite.accept success user") {
		t.Errorf("actions = %v", acts)
	}
}

func TestInviteTTLAndProxy(t *testing.T) {
	t.Parallel()
	e := newEnv(t, proxyConfig)
	admin := e.addUser("ada", RoleAdmin, false)
	r, _ := http.NewRequest(http.MethodPost, "/", nil)
	r = r.WithContext(WithPrincipal(r.Context(), &Principal{User: admin, Role: RoleAdmin}))
	for _, ttl := range []time.Duration{time.Minute, MaxInviteTTL + time.Hour} {
		if _, _, err := e.svc.CreateInvite(r, RoleDeveloper, ttl); err == nil {
			t.Errorf("ttl %s accepted", ttl)
		}
	}
	token, inv, err := e.svc.CreateInvite(r, RoleAdmin, MaxInviteTTL)
	if err != nil || !inv.ExpiresAt.Equal(start.Add(MaxInviteTTL)) {
		t.Fatalf("CreateInvite = %+v, %v", inv, err)
	}
	p := e.browser()
	p.remote = "10.0.0.1:1"
	p.header.Set("X-Forwarded-User", "carol")
	w := p.do(http.MethodPost, "/api/invites/accept", jsonBody(map[string]string{"token": token}))
	if w.Code != http.StatusCreated || !strings.Contains(w.Body.String(), `"role":"admin"`) {
		t.Fatalf("proxy accept: %d %s", w.Code, w.Body)
	}
	if u := e.user("carol"); u.Role != RoleAdmin || u.Source != SourceProxy {
		t.Errorf("carol = %+v", u)
	}
	// A developer invite never takes admin away.
	token, _, _ = e.svc.CreateInvite(r, RoleDeveloper, 0)
	if w := p.do(http.MethodPost, "/api/invites/accept", jsonBody(map[string]string{"token": token})); w.Code != http.StatusCreated ||
		e.user("carol").Role != RoleAdmin {
		t.Errorf("developer invite for an admin: %d %s", w.Code, w.Body)
	}
}

func authorizedKey(t *testing.T, pub any, comment string) string {
	t.Helper()
	k, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k)))
	if comment != "" {
		line += " " + comment
	}
	return line
}

func TestSSHKeys(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	ctx := context.Background()
	vera := e.addUser("vera", RoleDeveloper, false)
	ada := e.addUser("ada", RoleDeveloper, false)
	edPub, _, _ := ed25519.GenerateKey(rand.Reader)
	ed := authorizedKey(t, edPub, "vera@laptop")
	k, err := e.svc.AddKey(ctx, vera.ID, "  "+ed+"\n", "")
	if err != nil || k.Name != "vera@laptop" || k.Type != "ssh-ed25519" || !strings.HasPrefix(k.Fingerprint, "SHA256:") ||
		strings.Contains(k.PublicKey, "laptop") {
		t.Fatalf("AddKey = %+v, %v", k, err)
	}
	if _, err := e.svc.AddKey(ctx, vera.ID, ed, "again"); !errors.Is(err, ErrKeyExists) {
		t.Errorf("duplicate: %v", err)
	}
	if _, err := e.svc.AddKey(ctx, ada.ID, ed, ""); !errors.Is(err, ErrKeyExists) {
		t.Errorf("another user's key: %v", err)
	}
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	k2, err := e.svc.AddKey(ctx, vera.ID, authorizedKey(t, &ec.PublicKey, ""), "work")
	if err != nil || k2.Name != "work" || k2.Type != "ecdsa-sha2-nistp256" {
		t.Fatalf("ecdsa = %+v, %v", k2, err)
	}
	small, _ := rsa.GenerateKey(rand.Reader, 1024)
	signer, _ := ssh.NewSignerFromKey(ed25519.NewKeyFromSeed(make([]byte, 32)))
	cert := &ssh.Certificate{Key: signer.PublicKey(), CertType: ssh.UserCert, ValidPrincipals: []string{"vera"}, ValidBefore: ssh.CertTimeInfinity}
	if err := cert.SignCert(rand.Reader, signer); err != nil {
		t.Fatal(err)
	}
	for name, text := range map[string]string{
		"garbage":   "not a key",
		"options":   `command="ls" ` + ed,
		"two keys":  ed + "\n" + authorizedKey(t, &ec.PublicKey, ""),
		"small rsa": authorizedKey(t, &small.PublicKey, ""),
		"too long":  ed + " " + strings.Repeat("x", MaxPublicKeyBytes),
		"cert":      strings.TrimSpace(string(ssh.MarshalAuthorizedKey(cert))),
	} {
		if _, err := e.svc.AddKey(ctx, vera.ID, text, ""); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if _, err := e.svc.AddKey(ctx, vera.ID, authorizedKey(t, &ec.PublicKey, ""), "bad\x00name"); err == nil {
		t.Error("control characters in the name accepted")
	}
	keys, err := e.svc.ListKeys(ctx, vera.ID)
	if err != nil || len(keys) != 2 || keys[0].ID != k.ID {
		t.Fatalf("ListKeys = %+v, %v", keys, err)
	}
	if err := e.svc.DeleteKey(ctx, ada.ID, k.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("deleting another user's key: %v", err)
	}
	if err := e.svc.DeleteKey(ctx, vera.ID, k.ID); err != nil {
		t.Fatal(err)
	}
	if keys, _ := e.svc.ListKeys(ctx, vera.ID); len(keys) != 1 {
		t.Errorf("%d keys after delete", len(keys))
	}
	acts := e.actions()
	if !contains(acts, "ssh_key.create success anonymous") || !contains(acts, "ssh_key.delete success anonymous") {
		t.Errorf("actions = %v", acts)
	}
}

func TestTooManyKeys(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	u := e.addUser("vera", RoleDeveloper, false)
	for range MaxKeysPerUser {
		pub, _, _ := ed25519.GenerateKey(rand.Reader)
		if _, err := e.svc.AddKey(context.Background(), u.ID, authorizedKey(t, pub, ""), ""); err != nil {
			t.Fatal(err)
		}
	}
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	if _, err := e.svc.AddKey(context.Background(), u.ID, authorizedKey(t, pub, ""), ""); !errors.Is(err, ErrTooManyKeys) {
		t.Errorf("101st key: %v", err)
	}
}
