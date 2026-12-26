package auth

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

// principalOf returns the principal of the browser's session.
func (e *env) principalOf(b *browser) *Principal {
	e.t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	for _, c := range b.cookies {
		req.AddCookie(c)
	}
	p, err := e.svc.resolveSession(req)
	if err != nil || p == nil {
		e.t.Fatalf("the browser has no session: %v", err)
	}
	return p
}

func TestPreviewGrant(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	e := newEnv(t, nil)
	b, vera := e.signedIn("vera", RoleDeveloper)
	p := e.principalOf(b)

	g, ok := PreviewGrantFor(p)
	if !ok || g.UserID != vera.ID || g.Session == "" || g.GroupAdmin || g.Absolute.IsZero() {
		t.Fatalf("grant = %+v, %v", g, ok)
	}
	for name, p := range map[string]*Principal{
		"nobody":               nil,
		"an API token":         {User: vera, Method: MethodToken},
		"a temporary password": {User: User{ID: "x", MustChangePassword: true}, Method: MethodSession},
	} {
		if _, ok := PreviewGrantFor(p); ok {
			t.Errorf("%s got a grant", name)
		}
	}
	proxy, ok := PreviewGrantFor(&Principal{User: vera, Method: MethodProxy, GroupAdmin: true})
	if !ok || proxy.Session != "" || !proxy.GroupAdmin {
		t.Fatalf("the proxy's grant = %+v, %v", proxy, ok)
	}

	if u, live, err := e.svc.PreviewGrantLive(ctx, g); err != nil || !live || u.ID != vera.ID {
		t.Errorf("a live grant = %+v, %v, %v", u, live, err)
	}
	if u, live, err := e.svc.PreviewGrantLive(ctx, proxy); err != nil || !live || u.ID != vera.ID {
		t.Errorf("the proxy's grant = %+v, %v, %v", u, live, err)
	}
	// A grant naming another user than its session's holds for no one.
	stolen := g
	stolen.UserID = "someone"
	if _, live, err := e.svc.PreviewGrantLive(ctx, stolen); err != nil || live {
		t.Errorf("a grant with another user = %v, %v", live, err)
	}
	if _, live, err := e.svc.PreviewGrantLive(ctx, PreviewGrant{UserID: "nobody"}); err != nil || live {
		t.Errorf("an unknown user's grant = %v, %v", live, err)
	}

	// A preview's connections end with the session, and the grant with
	// it; the proxy's end when the user is disabled.
	sessionCtx, done := e.svc.TrackPreviewGrant(ctx, g)
	proxyCtx, doneProxy := e.svc.TrackPreviewGrant(ctx, proxy)
	if n := e.svc.StreamCount(); n != 2 {
		t.Fatalf("StreamCount = %d", n)
	}
	if w := b.do(http.MethodDelete, "/api/session", ""); w.Code != http.StatusNoContent {
		t.Fatalf("sign out = %d", w.Code)
	}
	<-sessionCtx.Done()
	if proxyCtx.Err() != nil {
		t.Error("signing out ended the proxy's connection")
	}
	if _, live, err := e.svc.PreviewGrantLive(ctx, g); err != nil || live {
		t.Errorf("a signed-out grant = %v, %v", live, err)
	}
	_, admin := e.signedIn("ada", RoleAdmin)
	if _, err := e.svc.SetDisabled(ctx, &Principal{User: admin, Role: RoleAdmin}, vera.ID, true); err != nil {
		t.Fatal(err)
	}
	<-proxyCtx.Done()
	done()
	doneProxy()
	if _, live, err := e.svc.PreviewGrantLive(ctx, proxy); err != nil || live {
		t.Errorf("a disabled user's grant = %v, %v", live, err)
	}

	// A session's connection is checked again, as event streams are.
	b2, _ := e.signedIn("otto", RoleDeveloper)
	g2, _ := PreviewGrantFor(e.principalOf(b2))
	checked := make(chan bool, 1)
	e.svc.streams.rechecked = func(_ streamEntry, kept bool) { checked <- kept }
	_, done2 := e.svc.TrackPreviewGrant(ctx, g2)
	defer done2()
	// The absolute-expiry timer and the recheck ticker.
	if err := e.clock.BlockUntil(ctx, 2); err != nil {
		t.Fatal(err)
	}
	e.clock.Advance(StreamRecheck)
	if !<-checked {
		t.Error("a live session's connection wasn't kept")
	}

	key := e.svc.PreviewKey()
	if len(key) != 32 || bytes.Equal(key, e.svc.sessionSecret()) || !bytes.Equal(key, e.svc.PreviewKey()) {
		t.Error("the preview key isn't a stable key of its own")
	}
	if form := e.svc.FormKey(); len(form) != 32 || bytes.Equal(form, key) {
		t.Error("the form key isn't a key of its own")
	}
	if e.svc.SecureCookies(httptest.NewRequest(http.MethodGet, "http://x/", nil)) {
		t.Error("a plain request's cookies are Secure")
	}

	_ = e.st.Close()
	if _, _, err := e.svc.PreviewGrantLive(ctx, g2); err == nil {
		t.Error("a closed store checked a grant")
	}
}
