package server

import (
	"context"
	"errors"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
)

func listen(t *testing.T) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	return ln
}

func newRequest(t *testing.T, url string) *http.Request {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	return req
}

func TestServeAndShutdown(t *testing.T) {
	t.Parallel()
	h := newHarness(t, nil)
	ls := Listeners{HTTP: listen(t), Metrics: listen(t)}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- h.srv.Serve(ctx, ls, time.Second) }()

	client := &http.Client{}
	resp := h.api.Send(t, client, newRequest(t, "http://"+ls.HTTP.Addr().String()+"/healthz"))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /healthz = %d", resp.StatusCode)
	}
	resp = h.api.Send(t, client, newRequest(t, "http://"+ls.Metrics.Addr().String()+"/metrics"))
	if !strings.Contains(string(resp.Body), `route="/healthz"`) {
		t.Errorf("metrics don't count the /healthz request:\n%s", resp.Body)
	}

	cancel()
	if err := <-done; err != nil {
		t.Fatalf("Serve after cancel = %v, want nil", err)
	}
	if _, err := client.Do(newRequest(t, "http://"+ls.HTTP.Addr().String()+"/healthz")); err == nil {
		t.Error("the server still answers after shutdown")
	}
	for _, want := range []string{`"msg":"listening","listener":"http"`, `"listener":"metrics"`, `"msg":"shutting down"`, `"msg":"stopped"`} {
		if !strings.Contains(h.logs.String(), want) {
			t.Errorf("the log lacks %s:\n%s", want, h.logs)
		}
	}
}

func TestServeShutdownDeadline(t *testing.T) {
	t.Parallel()
	started := make(chan struct{})
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	h := newHarness(t, func(o *Options) {
		o.Mount = func(r chi.Router) {
			r.Get("/block", func(http.ResponseWriter, *http.Request) {
				close(started)
				<-release
			})
		}
	})
	ls := Listeners{HTTP: listen(t)}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- h.srv.Serve(ctx, ls, 8*time.Second) }()

	clientErr := make(chan error, 1)
	go func() {
		resp, err := http.DefaultClient.Do(newRequest(t, "http://"+ls.HTTP.Addr().String()+"/block"))
		if err == nil {
			_ = resp.Body.Close()
		}
		clientErr <- err
	}()
	<-started
	cancel()
	// Shutdown waits for /block until the deadline on the fake clock.
	if err := h.clock.BlockUntil(t.Context(), 1); err != nil {
		t.Fatal(err)
	}
	h.clock.Advance(8 * time.Second)
	if err := <-done; err != nil {
		t.Fatalf("Serve = %v, want nil", err)
	}
	if err := <-clientErr; err == nil {
		t.Error("the blocked request finished instead of being cut off")
	}
	if !strings.Contains(h.logs.String(), "shutdown deadline passed") {
		t.Errorf("the log doesn't say the deadline passed:\n%s", h.logs)
	}
}

func TestServeListenerFails(t *testing.T) {
	t.Parallel()
	h := newHarness(t, nil)
	ln := listen(t)
	_ = ln.Close()
	err := h.srv.Serve(t.Context(), Listeners{HTTP: ln, Metrics: listen(t)}, time.Second)
	if err == nil || errors.Is(err, http.ErrServerClosed) {
		t.Fatalf("Serve on a closed listener = %v, want its error", err)
	}
}
