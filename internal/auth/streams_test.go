package auth

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/josegonzalez/tidepool/internal/audit"
)

// openStream starts a tracked stream request as b in the background and
// returns once it is open. The returned channel closes when it ends.
func (e *env) openStream(b *browser) <-chan struct{} {
	e.t.Helper()
	started, done := make(chan struct{}), make(chan struct{})
	mux := chi.NewRouter()
	mux.Use(e.rec.Middleware(audit.MiddlewareOptions{}), e.svc.Middleware)
	mux.With(e.svc.TrackStreams).Get("/stream", func(_ http.ResponseWriter, r *http.Request) {
		close(started)
		<-r.Context().Done()
	})
	req := httptest.NewRequest(http.MethodGet, "/stream", nil)
	req.RemoteAddr = b.remote
	req.Header.Set("Accept", "text/event-stream")
	for k, v := range b.header {
		req.Header[k] = v
	}
	for _, c := range b.cookies {
		req.AddCookie(c)
	}
	go func() {
		defer close(done)
		mux.ServeHTTP(httptest.NewRecorder(), req)
	}()
	select {
	case <-started:
	case <-done:
		e.t.Fatal("the stream was refused")
	}
	return done
}

func TestStreamsEnd(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	for _, tc := range []struct {
		name string
		end  func(e *env, b *browser, u User, admin *Principal)
	}{
		{"sign-out", func(_ *env, b *browser, _ User, _ *Principal) {
			if w := b.do(http.MethodDelete, "/api/session", ""); w.Code != http.StatusNoContent {
				t.Errorf("sign out = %d", w.Code)
			}
		}},
		{"disable", func(e *env, _ *browser, u User, admin *Principal) {
			if _, err := e.svc.SetDisabled(ctx, admin, u.ID, true); err != nil {
				t.Error(err)
			}
		}},
		{"role change", func(e *env, _ *browser, u User, admin *Principal) {
			role := RoleAdmin
			if _, err := e.svc.UpdateUser(ctx, admin, u.ID, UserChange{Role: &role}); err != nil {
				t.Error(err)
			}
		}},
		{"password change", func(_ *env, b *browser, _ User, _ *Principal) {
			body := jsonBody(map[string]string{"current": testPassword, "new": "a different long password"})
			if w := b.do(http.MethodPost, "/api/me/password", body); w.Code != http.StatusNoContent {
				t.Errorf("password change = %d %s", w.Code, w.Body)
			}
		}},
		{"eviction", func(e *env, _ *browser, _ User, _ *Principal) {
			for range MaxSessionsPerUser {
				e.browser().signIn("vera", testPassword)
			}
		}},
		{"absolute expiry", func(e *env, _ *browser, _ User, _ *Principal) {
			e.clock.Advance(e.cfg.Auth.Session.MaxLifetime.Std())
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t, nil)
			_, admin := e.signedIn("ada", RoleAdmin)
			b, u := e.signedIn("vera", RoleDeveloper)
			other, _ := e.signedIn("otto", RoleDeveloper)
			done := e.openStream(b)
			untouched := e.openStream(other)
			if n := e.svc.StreamCount(); n != 2 {
				t.Fatalf("StreamCount = %d", n)
			}
			tc.end(e, b, u, &Principal{User: admin, Role: RoleAdmin})
			<-done
			select {
			case <-untouched:
				if tc.name != "absolute expiry" {
					t.Error("another user's stream ended")
				}
			default:
			}
		})
	}
}

func TestStreamRecheck(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	b, u := e.signedIn("vera", RoleDeveloper)
	done := e.openStream(b)
	// The absolute-expiry timer and the recheck ticker.
	if err := e.clock.BlockUntil(t.Context(), 2); err != nil {
		t.Fatal(err)
	}
	e.clock.Advance(StreamRecheck)
	select {
	case <-done:
		t.Fatal("a live session's stream ended at the recheck")
	default:
	}
	// The session goes away without the service knowing, as when it
	// idles out; the next recheck ends the stream.
	if _, err := e.st.DB().Exec(`DELETE FROM web_sessions WHERE user_id = ?`, u.ID); err != nil {
		t.Fatal(err)
	}
	e.clock.Advance(StreamRecheck)
	<-done
	if n := e.svc.StreamCount(); n != 0 {
		t.Errorf("StreamCount = %d after the stream ended", n)
	}
}

func TestTrackStreamsWithoutPrincipal(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	called := false
	h := e.svc.TrackStreams(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called = true }))
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil))
	if !called || e.svc.StreamCount() != 0 {
		t.Errorf("called = %v, %d streams", called, e.svc.StreamCount())
	}
}

func TestTrackStreamsToken(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	u := e.addUser("vera", RoleDeveloper, false)
	p := &Principal{User: u, Role: RoleDeveloper, Method: MethodToken, TokenID: "t1"}
	ctx, done := e.svc.trackStream(context.Background(), p)
	e.clock.Advance(365 * 24 * time.Hour)
	if ctx.Err() != nil {
		t.Error("a token's stream has a session deadline")
	}
	e.svc.endUserStreams(u.ID)
	if ctx.Err() == nil {
		t.Error("the user's token stream didn't end")
	}
	done()
	if e.svc.StreamCount() != 0 {
		t.Error("the stream stayed registered")
	}
}
