package authapi

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/prometheus/client_golang/prometheus"
	"golang.org/x/crypto/ssh"

	"github.com/josegonzalez/tidepool/internal/api/apitest"
	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/audit/auditapi"
	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/server"
	"github.com/josegonzalez/tidepool/internal/store"
	"github.com/josegonzalez/tidepool/internal/store/storetest"
)

var start = time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)

const password = "correct horse battery"

// testTemplates are the templates permission sets may name: go in the
// database and rust declared in the configuration file.
func testTemplates(context.Context) ([]auth.TemplateRef, error) {
	return []auth.TemplateRef{{ID: "config:rust", Name: "rust"}, {ID: "TPLGO", Name: "go"}}, nil
}

type harness struct {
	t     *testing.T
	cfg   *config.Config
	st    *store.Store
	clock *clock.Fake
	svc   *auth.Service
	h     http.Handler
	v     *apitest.Validator
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	h := &harness{t: t, cfg: config.Default(), st: storetest.New(t), clock: clock.NewFake(start), v: apitest.New(t)}
	h.cfg.Auth.BootstrapAdmin = config.BootstrapAdmin{Name: "admin", Password: config.Secret(password)}
	cfgFn := func() *config.Config { return h.cfg }
	logger := slog.New(slog.DiscardHandler)
	rec := audit.New(audit.Options{Store: h.st, Clock: h.clock, Logger: logger})
	svc, err := auth.New(context.Background(), auth.Options{Store: h.st, Recorder: rec, Config: cfgFn, Clock: h.clock,
		Logger: logger, HashParams: auth.HashParams{Memory: 64, Time: 1, Threads: 1}, Templates: testTemplates})
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.Bootstrap(context.Background()); err != nil {
		t.Fatal(err)
	}
	h.svc = svc
	srv := server.New(server.Options{
		Config:     cfgFn,
		Logger:     logger,
		Clock:      h.clock,
		Registry:   prometheus.NewRegistry(),
		Middleware: []func(http.Handler) http.Handler{auditapi.RecordWrites(rec, cfgFn), svc.Middleware},
		Mount: func(r chi.Router) {
			Mount(Options{Service: svc, Config: cfgFn})(r)
			auditapi.Mount(auditapi.Options{Recorder: rec, Clock: h.clock,
				Authorize: auth.AdminCheck(auditapi.ErrUnauthenticated, auditapi.ErrForbidden)})(r)
		},
	})
	h.h = srv.Handler()
	return h
}

// client keeps cookies like a browser.
type client struct {
	h       *harness
	cookies map[string]*http.Cookie
	// bearer, when set, is sent as an API token.
	bearer string
}

func (h *harness) client() *client { return &client{h: h, cookies: map[string]*http.Cookie{}} }

func (c *client) do(method, target, body string) apitest.Response {
	c.h.t.Helper()
	var r io.Reader = http.NoBody
	if body != "" {
		r = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, target, r)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	for _, ck := range c.cookies {
		req.AddCookie(ck)
	}
	if c.bearer != "" {
		req.Header.Set("Authorization", "Bearer "+c.bearer)
	}
	resp := c.h.v.Serve(c.h.t, c.h.h, req)
	for _, ck := range resp.Cookies() {
		if ck.MaxAge < 0 {
			delete(c.cookies, ck.Name)
		} else {
			c.cookies[ck.Name] = ck
		}
	}
	return resp
}

func (c *client) expect(method, target, body string, status int) apitest.Response {
	c.h.t.Helper()
	resp := c.do(method, target, body)
	if resp.StatusCode != status {
		c.h.t.Fatalf("%s %s = %d, want %d: %s", method, target, resp.StatusCode, status, resp.Body)
	}
	return resp
}

func code(t *testing.T, resp apitest.Response) string {
	t.Helper()
	var e gen.Error
	resp.JSON(t, &e)
	return e.Error.Code
}

// admin returns a client signed in as the bootstrap admin, password
// changed.
func (h *harness) admin() *client {
	h.t.Helper()
	c := h.client()
	resp := c.expect(http.MethodPost, "/api/session", `{"username":"admin","password":"`+password+`"}`, http.StatusOK)
	var u gen.User
	resp.JSON(h.t, &u)
	if !u.MustChangePassword || u.Role != gen.RoleAdmin {
		h.t.Fatalf("bootstrap admin = %+v", u)
	}
	if got := code(h.t, c.expect(http.MethodGet, "/api/me/keys", "", http.StatusForbidden)); got != "password_change_required" {
		h.t.Fatalf("code = %s", got)
	}
	c.expect(http.MethodPost, "/api/me/password", `{"new_password":"the admin's own password"}`, http.StatusNoContent)
	return c
}

func TestSignInFlow(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	anon := h.client()
	anon.expect(http.MethodGet, "/api/me", "", http.StatusUnauthorized)
	anon.expect(http.MethodGet, "/api/admin/audit", "", http.StatusUnauthorized)
	resp := anon.expect(http.MethodPost, "/api/session", `{"username":"admin","password":"wrong password"}`, http.StatusUnauthorized)
	if code(t, resp) != "bad_credentials" {
		t.Errorf("code = %s", code(t, resp))
	}
	anon.expect(http.MethodPost, "/api/session", `{"username":"admin"`, http.StatusBadRequest)
	req := httptest.NewRequest(http.MethodPost, "/api/session", strings.NewReader(`{}`))
	req.Header.Set("Content-Type", "text/plain")
	if r := h.v.Serve(t, h.h, req); r.StatusCode != http.StatusUnsupportedMediaType {
		t.Errorf("text/plain body: %d", r.StatusCode)
	}
	anon.expect(http.MethodPost, "/api/session", `{"username":"`+strings.Repeat("a", MaxBody)+`"}`, http.StatusRequestEntityTooLarge)
	for range 4 {
		anon.do(http.MethodPost, "/api/session", `{"username":"admin","password":"wrong password"}`)
	}
	resp = anon.expect(http.MethodPost, "/api/session", `{"username":"admin","password":"`+password+`"}`, http.StatusTooManyRequests)
	if resp.Header.Get("Retry-After") != "60" {
		t.Errorf("Retry-After = %q", resp.Header.Get("Retry-After"))
	}
	h.clock.Advance(time.Minute)

	a := h.admin()
	var me gen.User
	a.expect(http.MethodGet, "/api/me", "", http.StatusOK).JSON(t, &me)
	if me.Username != "admin" || me.MustChangePassword || me.Uid != 10000 {
		t.Errorf("me = %+v", me)
	}
	a.expect(http.MethodGet, "/api/admin/audit", "", http.StatusOK)
	a.expect(http.MethodPost, "/api/me/password", `{"current_password":"wrong","new_password":"yet another password"}`, http.StatusBadRequest)
	a.expect(http.MethodPost, "/api/me/password", `{"new_password":"short"}`, http.StatusBadRequest)
	a.expect(http.MethodDelete, "/api/session", "", http.StatusNoContent)
	a.expect(http.MethodGet, "/api/me", "", http.StatusUnauthorized)
}

func TestProfileAndKeys(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	a := h.admin()
	var u gen.User
	a.expect(http.MethodPatch, "/api/me", `{"display_name":"Ada","email":"ada@example.com"}`, http.StatusOK).JSON(t, &u)
	if u.DisplayName == nil || *u.DisplayName != "Ada" || *u.Email != "ada@example.com" {
		t.Errorf("profile = %+v", u)
	}
	resp := a.expect(http.MethodPatch, "/api/me", `{"email":"nope"}`, http.StatusBadRequest)
	if !strings.Contains(string(resp.Body), `"field":"email"`) {
		t.Errorf("body = %s", resp.Body)
	}
	a.expect(http.MethodPatch, "/api/me", `{"nope":1}`, http.StatusBadRequest)
	a.expect(http.MethodPatch, "/api/me", `{"home_excludes":["node_modules/"]}`, http.StatusOK).JSON(t, &u)
	if len(u.HomeExcludes) != 1 || u.HomeExcludes[0] != "node_modules/" {
		t.Errorf("excludes = %+v", u.HomeExcludes)
	}
	if resp := a.expect(http.MethodPatch, "/api/me", `{"home_excludes":["/etc"]}`, http.StatusBadRequest); !strings.Contains(string(resp.Body), `"field":"home_excludes"`) {
		t.Errorf("body = %s", resp.Body)
	}
	if u.LoginShell != "" {
		t.Errorf("login shell = %q", u.LoginShell)
	}
	a.expect(http.MethodPatch, "/api/me", `{"login_shell":"fish"}`, http.StatusOK).JSON(t, &u)
	if u.LoginShell != "fish" {
		t.Errorf("login shell = %q", u.LoginShell)
	}
	if resp := a.expect(http.MethodPatch, "/api/me", `{"login_shell":"/bin/sh"}`, http.StatusBadRequest); !strings.Contains(string(resp.Body), `"field":"login_shell"`) {
		t.Errorf("body = %s", resp.Body)
	}

	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	k, _ := ssh.NewPublicKey(pub)
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k))) + " ada@laptop"
	var key gen.SSHKey
	a.expect(http.MethodPost, "/api/me/keys", `{"public_key":"`+line+`"}`, http.StatusCreated).JSON(t, &key)
	if key.Name == nil || *key.Name != "ada@laptop" || key.Type != "ssh-ed25519" {
		t.Errorf("key = %+v", key)
	}
	if code(t, a.expect(http.MethodPost, "/api/me/keys", `{"public_key":"`+line+`","name":"again"}`, http.StatusConflict)) != "key_exists" {
		t.Error("duplicate key code")
	}
	a.expect(http.MethodPost, "/api/me/keys", `{"public_key":"ssh-dss AAAA"}`, http.StatusBadRequest)
	a.expect(http.MethodPost, "/api/me/keys", `[]`, http.StatusBadRequest)
	var list gen.SSHKeyList
	a.expect(http.MethodGet, "/api/me/keys", "", http.StatusOK).JSON(t, &list)
	if len(list.Items) != 1 {
		t.Fatalf("keys = %+v", list)
	}
	// Admins read anyone's keys.
	var me gen.User
	a.expect(http.MethodGet, "/api/me", "", http.StatusOK).JSON(t, &me)
	var theirs gen.SSHKeyList
	a.expect(http.MethodGet, "/api/users/"+me.Id+"/keys", "", http.StatusOK).JSON(t, &theirs)
	if len(theirs.Items) != 1 || theirs.Items[0].Id != key.Id {
		t.Errorf("user keys = %+v", theirs)
	}
	a.expect(http.MethodGet, "/api/users/nope/keys", "", http.StatusNotFound)
	a.expect(http.MethodDelete, "/api/me/keys/"+key.Id, "", http.StatusNoContent)
	a.expect(http.MethodDelete, "/api/me/keys/"+key.Id, "", http.StatusNotFound)
}

func TestUsersAndInvites(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	a := h.admin()
	var me gen.User
	a.expect(http.MethodGet, "/api/me", "", http.StatusOK).JSON(t, &me)

	var dev gen.User
	a.expect(http.MethodPost, "/api/users", `{"username":"vera","role":"developer","password":"`+password+`"}`, http.StatusCreated).JSON(t, &dev)
	if dev.Uid != 10001 || !dev.MustChangePassword {
		t.Errorf("created = %+v", dev)
	}
	if code(t, a.expect(http.MethodPost, "/api/users", `{"username":"VERA","role":"developer","password":"`+password+`"}`, http.StatusConflict)) != "username_taken" {
		t.Error("taken code")
	}
	a.expect(http.MethodPost, "/api/users", `{"username":"x","role":"developer","password":"short"}`, http.StatusBadRequest)
	for i := range 3 {
		a.expect(http.MethodPost, "/api/users", `{"username":"u`+string(rune('a'+i))+`","role":"developer","password":"`+password+`"}`, http.StatusCreated)
	}
	var page gen.UserPage
	a.expect(http.MethodGet, "/api/users?limit=2", "", http.StatusOK).JSON(t, &page)
	if len(page.Items) != 2 || page.NextCursor == nil || page.Items[0].Username != "admin" {
		t.Fatalf("page = %+v", page)
	}
	var page2 gen.UserPage
	a.expect(http.MethodGet, "/api/users?limit=2&cursor="+*page.NextCursor, "", http.StatusOK).JSON(t, &page2)
	if len(page2.Items) != 2 || page2.Items[0].Username != "ub" {
		t.Errorf("page 2 = %+v", page2)
	}
	a.expect(http.MethodGet, "/api/users?limit=0", "", http.StatusBadRequest)
	a.expect(http.MethodGet, "/api/users?cursor=!!!", "", http.StatusBadRequest)
	a.expect(http.MethodGet, "/api/users/"+dev.Id, "", http.StatusOK)
	a.expect(http.MethodGet, "/api/users/nope", "", http.StatusNotFound)

	var promoted gen.User
	a.expect(http.MethodPatch, "/api/users/"+dev.Id, `{"role":"admin","display_name":"Vera"}`, http.StatusOK).JSON(t, &promoted)
	if promoted.Role != gen.RoleAdmin {
		t.Errorf("promoted = %+v", promoted)
	}
	a.expect(http.MethodPatch, "/api/users/"+me.Id, `{"role":"developer"}`, http.StatusConflict)
	a.expect(http.MethodPatch, "/api/users/"+dev.Id, `{"role":"root"}`, http.StatusBadRequest)
	var disabled gen.User
	a.expect(http.MethodPost, "/api/users/"+dev.Id+"/disable", "", http.StatusOK).JSON(t, &disabled)
	if !disabled.Disabled || disabled.VolumesDeleteAfter == nil {
		t.Errorf("disabled = %+v", disabled)
	}
	a.expect(http.MethodPost, "/api/users/"+me.Id+"/disable", "", http.StatusConflict)

	// Offboarding: the date, the hold and its release.
	users := "/api/users/" + dev.Id + "/offboarding"
	var moved gen.User
	a.expect(http.MethodPut, users, `{"delete_after":"2027-03-01T00:00:00Z"}`, http.StatusOK).JSON(t, &moved)
	if moved.VolumesDeleteAfter == nil || moved.VolumesDeleteAfter.Year() != 2027 {
		t.Errorf("moved = %+v", moved)
	}
	a.expect(http.MethodPut, users, `{`, http.StatusBadRequest)
	var held gen.User
	a.expect(http.MethodPut, users+"/hold", `{"reason":"legal hold"}`, http.StatusOK).JSON(t, &held)
	if held.OffboardHold == nil || held.OffboardHold.Reason != "legal hold" || held.OffboardHold.By == nil {
		t.Errorf("held = %+v", held)
	}
	a.expect(http.MethodPut, users+"/hold", `{"reason":""}`, http.StatusBadRequest)
	a.expect(http.MethodPut, users+"/hold", `{`, http.StatusBadRequest)
	var released gen.User
	a.expect(http.MethodDelete, users+"/hold", "", http.StatusOK).JSON(t, &released)
	if released.OffboardHold != nil {
		t.Errorf("released = %+v", released)
	}
	if code(t, a.expect(http.MethodDelete, users+"/hold", "", http.StatusConflict)) != "not_held" {
		t.Error("not held code")
	}
	if code(t, a.expect(http.MethodPut, "/api/users/"+me.Id+"/offboarding/hold", `{"reason":"x"}`, http.StatusConflict)) != "not_disabled" {
		t.Error("not disabled code")
	}
	a.expect(http.MethodDelete, "/api/users/nope/offboarding/hold", "", http.StatusNotFound)
	a.expect(http.MethodPost, "/api/users/"+dev.Id+"/enable", "", http.StatusOK)

	// Developers can't manage users or read the audit log.
	d := h.client()
	d.expect(http.MethodPost, "/api/session", `{"username":"ua","password":"`+password+`"}`, http.StatusOK)
	d.expect(http.MethodPost, "/api/me/password", `{"new_password":"ua's own password!"}`, http.StatusNoContent)
	d.expect(http.MethodGet, "/api/users", "", http.StatusForbidden)
	d.expect(http.MethodPost, "/api/invites", `{"role":"admin"}`, http.StatusForbidden)
	d.expect(http.MethodGet, "/api/admin/audit", "", http.StatusForbidden)

	var inv gen.InviteCreated
	a.expect(http.MethodPost, "/api/invites", `{"role":"developer","expires_in_hours":24}`, http.StatusCreated).JSON(t, &inv)
	if !strings.HasPrefix(inv.Url, "http://example.com/invite?token=tpi_") || !inv.ExpiresAt.Equal(start.Add(24*time.Hour)) {
		t.Errorf("invite = %+v", inv)
	}
	a.expect(http.MethodPost, "/api/invites", `{"role":"developer","expires_in_hours":0}`, http.StatusBadRequest)
	h.cfg.Server.PublicURL = "https://tidepool.example.com/"
	var inv2 gen.InviteCreated
	a.expect(http.MethodPost, "/api/invites", `{"role":"admin"}`, http.StatusCreated).JSON(t, &inv2)
	if !strings.HasPrefix(inv2.Url, "https://tidepool.example.com/invite?token=") {
		t.Errorf("url = %s", inv2.Url)
	}

	n := h.client()
	n.expect(http.MethodPost, "/api/invites/accept", `{"token":"`+inv.Token+`","username":"newbie","password":"short"}`, http.StatusBadRequest)
	var nu gen.User
	n.expect(http.MethodPost, "/api/invites/accept", `{"token":"`+inv.Token+`","username":"newbie","password":"`+password+`"}`, http.StatusCreated).JSON(t, &nu)
	if nu.Role != gen.RoleDeveloper || nu.MustChangePassword {
		t.Errorf("new user = %+v", nu)
	}
	n.expect(http.MethodGet, "/api/me", "", http.StatusOK)
	if code(t, h.client().expect(http.MethodPost, "/api/invites/accept", `{"token":"`+inv.Token+`","username":"again","password":"`+password+`"}`, http.StatusNotFound)) != "invite_invalid" {
		t.Error("used invite code")
	}
	// The token is checked first: without one there is no invite.
	h.client().expect(http.MethodPost, "/api/invites/accept", `{}`, http.StatusNotFound)
	h.client().expect(http.MethodPost, "/api/invites/accept", `{"token":1}`, http.StatusBadRequest)

	// Listing the pending invites: the used one is gone.
	var pending gen.InviteList
	a.expect(http.MethodGet, "/api/invites", "", http.StatusOK).JSON(t, &pending)
	if len(pending.Items) != 1 || pending.Items[0].Id != inv2.Id || pending.Items[0].CreatedByName != "admin" || !pending.Items[0].Usable {
		t.Errorf("pending = %+v", pending)
	}
	d.expect(http.MethodGet, "/api/invites", "", http.StatusForbidden)

	// Revoking an invite.
	d.expect(http.MethodDelete, "/api/invites/"+inv2.Id, "", http.StatusForbidden)
	a.expect(http.MethodDelete, "/api/invites/"+inv2.Id, "", http.StatusNoContent)
	a.expect(http.MethodDelete, "/api/invites/"+inv2.Id, "", http.StatusNotFound)
	a.expect(http.MethodDelete, "/api/invites/"+inv.Id, "", http.StatusNotFound) // used
	h.client().expect(http.MethodPost, "/api/invites/accept", `{"token":"`+inv2.Token+`","username":"late","password":"`+password+`"}`, http.StatusNotFound)
}

func TestWriteErrFallback(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		err    error
		status int
	}{
		{auth.ErrNoPassword, http.StatusForbidden},
		{auth.ErrTooManyKeys, http.StatusConflict},
		{auth.ErrLastAdmin, http.StatusConflict},
		{io.ErrUnexpectedEOF, http.StatusInternalServerError},
	} {
		w := httptest.NewRecorder()
		writeErr(w, tt.err)
		if w.Code != tt.status {
			t.Errorf("writeErr(%v) = %d, want %d", tt.err, w.Code, tt.status)
		}
	}
	// A busy hashing slot keeps the rate_limited code but says the server
	// is busy.
	w := httptest.NewRecorder()
	writeErr(w, &auth.RateLimitedError{Wait: auth.BusyWait, Busy: true})
	if w.Code != http.StatusTooManyRequests || w.Header().Get("Retry-After") != "5" ||
		!strings.Contains(w.Body.String(), `"code":"rate_limited","message":"The server is busy; try again in a moment."`) {
		t.Errorf("busy = %d %s", w.Code, w.Body)
	}
}
