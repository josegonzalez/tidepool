package auth

import (
	"context"
	"net/http"
	"net/http/httptest"
	"runtime"
	"sync/atomic"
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
			if tc.name == "absolute expiry" {
				// Both sessions share the lifetime, so the other stream
				// ends too. Waiting for it keeps its recheck from reading
				// the database after the test closes it.
				<-untouched
				return
			}
			select {
			case <-untouched:
				t.Error("another user's stream ended")
			default:
			}
		})
	}
}

func TestStreamRecheck(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	b, u := e.signedIn("vera", RoleDeveloper)
	rechecks := e.watchRechecks()
	done := e.openStream(b)
	// The absolute-expiry timer and the recheck ticker.
	if err := e.clock.BlockUntil(t.Context(), 2); err != nil {
		t.Fatal(err)
	}
	e.clock.Advance(StreamRecheck)
	if r := <-rechecks; !r.kept {
		t.Fatal("a live session's stream ended at the recheck")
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

// TestStreamEndWaitsForRecheck ends a stream while its recheck is still
// running: ending returns only after the recheck has, as on shutdown,
// when the database closes right after the last stream ends.
func TestStreamEndWaitsForRecheck(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	entered, release := make(chan struct{}), make(chan struct{})
	var finished atomic.Bool
	_, end := e.svc.track(context.Background(), streamEntry{userID: "u"}, e.clock.Now().Add(time.Hour),
		func(context.Context, time.Time) (bool, error) {
			close(entered)
			<-release
			finished.Store(true)
			return true, nil
		})
	// The deadline timer and the recheck ticker.
	if err := e.clock.BlockUntil(t.Context(), 2); err != nil {
		t.Fatal(err)
	}
	e.clock.Advance(StreamRecheck)
	<-entered

	ended := make(chan struct{})
	go func() {
		end()
		close(ended)
	}()
	// Ending unregisters the stream only after the recheck returns, and
	// the recheck is held until release, so the stream must stay
	// registered while ending gets every chance to run ahead.
	for range 10000 {
		if e.svc.StreamCount() == 0 {
			t.Fatal("the stream ended while its recheck was still running")
		}
		runtime.Gosched()
	}
	close(release)
	<-ended
	if !finished.Load() {
		t.Error("the stream ended before its recheck returned")
	}
	if n := e.svc.StreamCount(); n != 0 {
		t.Errorf("StreamCount = %d after the stream ended", n)
	}
}

// TestStreamEndCancelsRecheck ends a stream while its recheck waits on
// the database, as when every read connection is busy: ending cancels
// the check instead of waiting it out, and the cancelled check doesn't
// count as a revocation.
func TestStreamEndCancelsRecheck(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	rechecks := e.watchRechecks()
	entered := make(chan struct{})
	_, end := e.svc.track(context.Background(), streamEntry{userID: "u"}, e.clock.Now().Add(time.Hour),
		func(ctx context.Context, _ time.Time) (bool, error) {
			close(entered)
			<-ctx.Done()
			return false, ctx.Err()
		})
	// The deadline timer and the recheck ticker.
	if err := e.clock.BlockUntil(t.Context(), 2); err != nil {
		t.Fatal(err)
	}
	e.clock.Advance(StreamRecheck)
	<-entered

	ended := make(chan struct{})
	go func() {
		end()
		close(ended)
	}()
	select {
	case <-ended:
	case <-wait(t).Done():
		t.Fatal("ending the stream waited on a recheck it should have cancelled")
	}
	if r := <-rechecks; !r.kept {
		t.Error("a cancelled recheck counted as a revocation")
	}
	if n := e.svc.StreamCount(); n != 0 {
		t.Errorf("StreamCount = %d after the stream ended", n)
	}
}

// recheck is one stream recheck's result.
type recheck struct {
	entry streamEntry
	kept  bool
}

// watchRechecks reports each stream recheck's result from now on. Call
// it before opening streams. Results past the buffer are dropped rather
// than holding up a recheck.
func (e *env) watchRechecks() <-chan recheck {
	ch := make(chan recheck, 16)
	e.svc.streams.rechecked = func(se streamEntry, kept bool) {
		select {
		case ch <- recheck{entry: se, kept: kept}:
		default:
		}
	}
	return ch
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
