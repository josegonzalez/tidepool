package auth

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// principal resolves the browser's session as a request would.
func (b *browser) principal() *Principal {
	b.e.t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	for _, c := range b.cookies {
		req.AddCookie(c)
	}
	p, err := b.e.svc.resolveSession(req)
	if err != nil {
		b.e.t.Fatal(err)
	}
	return p
}

// TestKeepAlive checks activity on a long-lived request slides the
// session's idle expiry at most once a minute, up to its absolute
// expiry, and never brings back a session that expired.
func TestKeepAlive(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	b, _ := e.signedIn("vera", RoleDeveloper)
	p := b.principal()
	if p == nil {
		t.Fatal("no session")
	}
	ctx := context.Background()
	alive := e.svc.KeepAlive(p)
	expiry := func() time.Time {
		s, _, err := lookupSession(ctx, e.st.ReadDB(), p.sessionHash)
		if err != nil {
			t.Fatal(err)
		}
		return s.ExpiresAt
	}
	idle := e.cfg.Auth.Session.IdleTimeout.Std()
	first := expiry()

	// Within a minute of the last write nothing is written.
	e.clock.Advance(30 * time.Second)
	alive(ctx)
	if got := expiry(); !got.Equal(first) {
		t.Errorf("expiry moved within a minute: %v", got)
	}
	// After a minute the expiry slides.
	e.clock.Advance(time.Minute)
	alive(ctx)
	if got, want := expiry(), e.clock.Now().Add(idle); !got.Equal(want.UTC()) {
		t.Errorf("expiry %v, want %v", got, want)
	}
	// Activity keeps the session past what idle_timeout alone allowed.
	for range 3 {
		e.clock.Advance(idle / 2)
		alive(ctx)
	}
	if b.principal() == nil {
		t.Error("an active session expired")
	}
	// A session that expired stays expired.
	e.clock.Advance(idle + time.Minute)
	alive(ctx)
	if b.principal() != nil {
		t.Error("an expired session came back")
	}

	// Other principals have nothing to slide.
	e.svc.KeepAlive(nil)(ctx)
	e.svc.KeepAlive(&Principal{Method: MethodToken})(ctx)
}
