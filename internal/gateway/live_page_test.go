package gateway_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/go-chi/chi/v5"

	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/gateway"
	"github.com/josegonzalez/tidepool/internal/terminal"
)

// pageWatcher tells when its sends begin and return, and leaves only once let.
type pageWatcher struct {
	*gateway.Watcher
	sends       chan struct{}
	sent        chan error
	leaves, let chan struct{}
	// release closes let.
	release func()
}

func (w pageWatcher) Send(ctx context.Context, p []byte) error {
	w.sends <- struct{}{}
	err := w.Watcher.Send(ctx, p)
	w.sent <- err
	return err
}

func (w pageWatcher) Close() {
	close(w.leaves)
	<-w.let
	w.Watcher.Close()
}

// joinedPage is the live page of a joiner of b, whose input has room for three
// keys. typed gets one for each message that was taken.
func joinedPage(ctx context.Context, t *testing.T, b *gateway.BlockedInput) (c *websocket.Conn, w pageWatcher, typed <-chan struct{}) {
	t.Helper()
	w = pageWatcher{sends: make(chan struct{}, 8), sent: make(chan error, 8), leaves: make(chan struct{}), let: make(chan struct{})}
	w.release = sync.OnceFunc(func() { close(w.let) })
	took := make(chan struct{}, 8)
	r := chi.NewRouter()
	r.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			p := &auth.Principal{User: b.User(), Role: b.User().Role, Method: auth.MethodSession}
			next.ServeHTTP(w, r.WithContext(auth.WithPrincipal(r.Context(), p)))
		})
	})
	terminal.Mount(terminal.Options{
		// A message counts 64 bytes besides its own.
		InputRate: 1e9, InputBurst: 3*65 + 1,
		ClientIP: func(*http.Request) string { return "192.0.2.1" },
		KeepAlive: func(*auth.Principal) func(context.Context) {
			return func(context.Context) { took <- struct{}{} }
		},
		Join: func(ctx context.Context, jr gateway.JoinRequest) (terminal.Watcher, error) {
			joined, err := b.Gateway().Join(ctx, jr)
			return pageWatcher{joined, w.sends, w.sent, w.leaves, w.let, w.release}, err
		},
	})(r)
	srv := httptest.NewServer(r)
	t.Cleanup(srv.Close)
	t.Cleanup(w.release)
	c, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(srv.URL, "http")+"/api/sessions/"+b.Session()+"/live?mode=write",
		&websocket.DialOptions{HTTPClient: srv.Client(), HTTPHeader: http.Header{"Origin": {srv.URL}, "Sec-Fetch-Site": {"same-origin"}}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.CloseNow() })
	return c, w, took
}

// within waits for ch.
func within[T any](t *testing.T, what string, ch <-chan T) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(30 * time.Second):
		t.Fatalf("timed out waiting for %s", what)
	}
	panic("unreachable")
}

// A joiner's page that closes, or sends more than may wait, while another's
// input holds the turn has all it typed given up, though its watch is slow to
// end: the turn that comes meanwhile isn't taken. What waits for its turn
// counts for what may wait.
func TestThePageIsGoneWhileItsKeysWait(t *testing.T) {
	t.Parallel()
	for name, tooMuch := range map[string]bool{"it closes": false, "it sends too much": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b := gateway.NewBlockedInput(t)
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()
			c, w, typed := joinedPage(ctx, t, b)
			key := func() {
				if err := c.Write(ctx, websocket.MessageBinary, []byte("k")); err != nil {
					t.Error(err)
				}
			}
			for range 3 {
				key()
				within(t, "a key to be taken", typed)
			}
			within(t, "the first key to wait for its turn", w.sends)
			if tooMuch {
				key()
				for {
					_, _, err := c.Read(ctx)
					if err != nil {
						if st := websocket.CloseStatus(err); st != websocket.StatusPolicyViolation {
							t.Errorf("closed with %v: %v", st, err)
						}
						break
					}
				}
			} else {
				_ = c.CloseNow()
			}
			within(t, "the watch to end", w.leaves)
			if err := within(t, "the first key to be given up", w.sent); err == nil {
				t.Error("the first key was sent")
			}
			b.WantOnlyFull()
			w.release()
			if n := len(w.sends); n != 0 {
				t.Errorf("%d more keys were handed on", n)
			}
		})
	}
}
