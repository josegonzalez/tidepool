package server

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/josegonzalez/tidepool/internal/api/apitest"
	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/logtest"
	"github.com/josegonzalez/tidepool/internal/metrics"
	"github.com/josegonzalez/tidepool/internal/store/storetest"
)

var start = time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)

type harness struct {
	srv   *Server
	logs  *logtest.Buffer
	clock *clock.Fake
	api   *apitest.Validator
	cfg   *config.Config
}

// newHarness returns a Server on a fresh registry, a fake clock and the
// default configuration, logging into a buffer. change edits the options
// before New.
func newHarness(t *testing.T, change func(o *Options)) *harness {
	t.Helper()
	h := &harness{logs: &logtest.Buffer{}, clock: clock.NewFake(start), api: apitest.New(t), cfg: config.Default()}
	o := Options{
		Config:   func() *config.Config { return h.cfg },
		Logger:   slog.New(slog.NewJSONHandler(h.logs, nil)),
		Clock:    h.clock,
		Registry: metrics.NewRegistry("test"),
	}
	if change != nil {
		change(&o)
	}
	h.srv = New(o)
	return h
}

func get(path string) *http.Request { return httptest.NewRequest(http.MethodGet, path, nil) }

func TestHealthz(t *testing.T) {
	t.Parallel()
	failing := errors.New("disk on fire at /data/tidepool.db")
	tests := []struct {
		name   string
		checks map[string]Check
		status int
		want   gen.Health
	}{
		{"no checks", nil, http.StatusOK, gen.Health{Status: gen.CheckStatusOk, Checks: map[string]gen.CheckStatus{}}},
		{"database", map[string]Check{"database": StoreCheck(storetest.New(t))}, http.StatusOK,
			gen.Health{Status: gen.CheckStatusOk, Checks: map[string]gen.CheckStatus{"database": gen.CheckStatusOk}}},
		{"one failing", map[string]Check{
			"database": func(context.Context) error { return nil },
			"gateway":  func(context.Context) error { return failing },
		}, http.StatusServiceUnavailable,
			gen.Health{Status: gen.CheckStatusFailing, Checks: map[string]gen.CheckStatus{"database": gen.CheckStatusOk, "gateway": gen.CheckStatusFailing}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			h := newHarness(t, func(o *Options) { o.Checks = tt.checks })
			resp := h.api.Serve(t, h.srv.Handler(), get("/healthz"))
			if resp.StatusCode != tt.status {
				t.Fatalf("status = %d, want %d", resp.StatusCode, tt.status)
			}
			var got gen.Health
			resp.JSON(t, &got)
			if got.Status != tt.want.Status || len(got.Checks) != len(tt.want.Checks) {
				t.Fatalf("health = %+v, want %+v", got, tt.want)
			}
			for k, v := range tt.want.Checks {
				if got.Checks[k] != v {
					t.Errorf("check %s = %s, want %s", k, got.Checks[k], v)
				}
			}
			if cc := resp.Header.Get("Cache-Control"); cc != "no-store" {
				t.Errorf("Cache-Control = %q", cc)
			}
			if strings.Contains(string(resp.Body), "disk on fire") {
				t.Error("the body names a check's error")
			}
			if tt.status != http.StatusOK && !strings.Contains(h.logs.String(), "disk on fire") {
				t.Errorf("the log doesn't name the failing check's error:\n%s", h.logs)
			}
		})
	}
}

func TestStoreCheckFailsOnClosedStore(t *testing.T) {
	t.Parallel()
	st := storetest.New(t)
	check := StoreCheck(st)
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	if err := check(t.Context()); err == nil {
		t.Fatal("check of a closed store passed")
	}
}

func TestNotFoundAndMethodNotAllowed(t *testing.T) {
	t.Parallel()
	h := newHarness(t, nil)
	for _, tt := range []struct {
		req    *http.Request
		status int
		code   string
	}{
		{get("/nope"), http.StatusNotFound, "not_found"},
		{httptest.NewRequest(http.MethodPost, "/healthz", nil), http.StatusMethodNotAllowed, "method_not_allowed"},
	} {
		rec := httptest.NewRecorder()
		h.srv.Handler().ServeHTTP(rec, tt.req)
		if rec.Code != tt.status {
			t.Errorf("%s %s: status = %d, want %d", tt.req.Method, tt.req.URL.Path, rec.Code, tt.status)
		}
		h.api.CheckSchema(t, "Error", rec.Body.Bytes())
		if !strings.Contains(rec.Body.String(), `"code":"`+tt.code+`"`) {
			t.Errorf("%s %s: body = %s, want code %s", tt.req.Method, tt.req.URL.Path, rec.Body, tt.code)
		}
		if ct := rec.Header().Get("Content-Type"); ct != "application/json" {
			t.Errorf("Content-Type = %q", ct)
		}
	}
}

func TestMiddlewareOption(t *testing.T) {
	t.Parallel()
	var seen []string
	h := newHarness(t, func(o *Options) {
		o.Middleware = []func(http.Handler) http.Handler{func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				seen = append(seen, RequestID(r.Context()))
				next.ServeHTTP(w, r)
			})
		}}
		o.Mount = func(r chi.Router) {
			r.Post("/things", func(w http.ResponseWriter, _ *http.Request) {
				WriteError(w, http.StatusConflict, "conflict", "taken")
			})
			r.Get("/things", func(w http.ResponseWriter, _ *http.Request) { WriteJSON(w, http.StatusOK, map[string]int{"n": 1}) })
		}
	})
	rec := httptest.NewRecorder()
	h.srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/things", nil))
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), `"code":"conflict"`) {
		t.Errorf("POST /things = %d %s", rec.Code, rec.Body)
	}
	rec = httptest.NewRecorder()
	h.srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/things", nil))
	if rec.Code != http.StatusOK || rec.Body.String() != "{\"n\":1}\n" {
		t.Errorf("GET /things = %d %s", rec.Code, rec.Body)
	}
	if len(seen) != 2 || seen[0] == "" {
		t.Errorf("the middleware saw %q, want two requests with IDs", seen)
	}
}

func TestAllowHeader(t *testing.T) {
	t.Parallel()
	h := newHarness(t, func(o *Options) {
		o.Mount = func(r chi.Router) {
			r.Post("/things", func(http.ResponseWriter, *http.Request) {})
			r.Delete("/things", func(http.ResponseWriter, *http.Request) {})
			r.Head("/probe", func(http.ResponseWriter, *http.Request) {})
			r.Get("/probe", func(http.ResponseWriter, *http.Request) {})
		}
	})
	for path, want := range map[string]string{
		"/healthz": "GET, HEAD",
		"/things":  "POST, DELETE",
		"/probe":   "GET, HEAD",
	} {
		rec := httptest.NewRecorder()
		h.srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodPut, path, nil))
		if rec.Code != http.StatusMethodNotAllowed || rec.Header().Get("Allow") != want {
			t.Errorf("PUT %s: %d, Allow %q; want 405, %q", path, rec.Code, rec.Header().Get("Allow"), want)
		}
	}
	rec := httptest.NewRecorder()
	h.srv.MetricsHandler().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/metrics", nil))
	if rec.Header().Get("Allow") != "GET, HEAD" {
		t.Errorf("POST /metrics: Allow %q", rec.Header().Get("Allow"))
	}
	rec = httptest.NewRecorder()
	methodNotAllowed(rec, get("/outside-a-router"))
	if rec.Code != http.StatusMethodNotAllowed || rec.Header().Get("Allow") != "" {
		t.Errorf("405 outside a router: %d, Allow %q", rec.Code, rec.Header().Get("Allow"))
	}
}

func TestHeadHealthz(t *testing.T) {
	t.Parallel()
	h := newHarness(t, nil)
	resp := h.api.Serve(t, h.srv.Handler(), httptest.NewRequest(http.MethodHead, "/healthz", nil))
	if resp.StatusCode != http.StatusOK || len(resp.Body) != 0 || resp.Header.Get(RequestIDHeader) == "" {
		t.Errorf("HEAD /healthz = %d, %d bytes", resp.StatusCode, len(resp.Body))
	}
}

func TestRequestID(t *testing.T) {
	t.Parallel()
	h := newHarness(t, nil)
	var seen string
	handler := requestID(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { seen = RequestID(r.Context()) }))

	req := get("/")
	req.Header.Set(RequestIDHeader, "client-id/1.2:3_4")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if seen != "client-id/1.2:3_4" || rec.Header().Get(RequestIDHeader) != seen {
		t.Errorf("a valid client ID was not kept: context %q, header %q", seen, rec.Header().Get(RequestIDHeader))
	}

	for _, bad := range []string{"", "has space", "new\nline", strings.Repeat("a", 129)} {
		req := get("/")
		req.Header.Set(RequestIDHeader, bad)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if seen == bad || len(seen) != 26 || rec.Header().Get(RequestIDHeader) != seen {
			t.Errorf("client ID %q: got %q, header %q, want a new 26-character ID", bad, seen, rec.Header().Get(RequestIDHeader))
		}
	}

	resp := h.api.Serve(t, h.srv.Handler(), get("/healthz"))
	if id := resp.Header.Get(RequestIDHeader); id == "" || !strings.Contains(h.logs.String(), `"request_id":"`+id+`"`) {
		t.Errorf("response ID %q is not in the log:\n%s", id, h.logs)
	}
	if RequestID(context.Background()) != "" {
		t.Error("RequestID of a context without one is not empty")
	}
}

func TestRequestLogNeverHasSecrets(t *testing.T) {
	t.Parallel()
	h := newHarness(t, nil)
	req := get("/healthz?token=tp_query_secret")
	req.Header.Set("Authorization", "Bearer tp_header_secret")
	req.AddCookie(&http.Cookie{Name: "tidepool_session", Value: "cookie_secret"})
	req.RemoteAddr = "192.0.2.7:4321"
	h.api.Serve(t, h.srv.Handler(), req)
	logs := h.logs.String()
	for _, secret := range []string{"tp_query_secret", "tp_header_secret", "cookie_secret"} {
		if strings.Contains(logs, secret) {
			t.Errorf("the log holds %s:\n%s", secret, logs)
		}
	}
	for _, want := range []string{`"msg":"request"`, `"method":"GET"`, `"path":"/healthz"`, `"route":"/healthz"`, `"status":200`, `"client_ip":"192.0.2.7"`, `"duration_ms":`, `"bytes":`} {
		if !strings.Contains(logs, want) {
			t.Errorf("the log lacks %s:\n%s", want, logs)
		}
	}
}

func TestRecoverPanics(t *testing.T) {
	t.Parallel()
	h := newHarness(t, func(o *Options) {
		o.Mount = func(r chi.Router) {
			r.Get("/panic", func(http.ResponseWriter, *http.Request) { panic("boom") })
			r.Get("/panic-after-write", func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusAccepted)
				panic("late boom")
			})
			r.Get("/abort", func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) })
		}
	})

	rec := httptest.NewRecorder()
	h.srv.Handler().ServeHTTP(rec, get("/panic"))
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500", rec.Code)
	}
	h.api.CheckSchema(t, "Error", rec.Body.Bytes())
	logs := h.logs.String()
	if !strings.Contains(logs, `"panic":"boom"`) || !strings.Contains(logs, `"stack":`) || !strings.Contains(logs, `"status":500`) {
		t.Errorf("the panic or its 500 is not logged:\n%s", logs)
	}

	// After the status is sent, the panic is logged and the response is
	// aborted rather than ended cleanly.
	rec = httptest.NewRecorder()
	if v := serveRecovering(h.srv.Handler(), rec, get("/panic-after-write")); v != http.ErrAbortHandler {
		t.Errorf("after a write: recovered %v, want http.ErrAbortHandler", v)
	}
	if rec.Code != http.StatusAccepted || rec.Body.Len() != 0 {
		t.Errorf("after a write: status %d body %q, want the handler's 202 alone", rec.Code, rec.Body)
	}
	if !strings.Contains(h.logs.String(), `"panic":"late boom"`) {
		t.Errorf("the late panic is not logged:\n%s", h.logs)
	}

	if v := serveRecovering(h.srv.Handler(), httptest.NewRecorder(), get("/abort")); v != http.ErrAbortHandler {
		t.Errorf("recovered %v, want http.ErrAbortHandler to continue", v)
	}
	if strings.Contains(h.logs.String(), `"panic":"net/http: abort Handler"`) {
		t.Error("an ErrAbortHandler panic was logged")
	}
}

// serveRecovering serves req and returns what the handler panicked with,
// or nil.
func serveRecovering(h http.Handler, w http.ResponseWriter, req *http.Request) (v any) {
	defer func() { v = recover() }()
	h.ServeHTTP(w, req)
	return nil
}

// TestRecoverPanicsUnwrappedWriter covers a writer the request logger
// didn't wrap: nothing tells whether it started, so it gets the 500.
func TestRecoverPanicsUnwrappedWriter(t *testing.T) {
	t.Parallel()
	h := newHarness(t, nil)
	rec := httptest.NewRecorder()
	h.srv.recoverPanics(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { panic("bare") })).ServeHTTP(rec, get("/"))
	if rec.Code != http.StatusInternalServerError {
		t.Errorf("status = %d, want 500", rec.Code)
	}
}

func TestLoggedPathIsCapped(t *testing.T) {
	t.Parallel()
	h := newHarness(t, nil)
	long := "/" + strings.Repeat("a", 5000)
	h.srv.Handler().ServeHTTP(httptest.NewRecorder(), get(long))
	logs := h.logs.String()
	if strings.Contains(logs, strings.Repeat("a", maxLoggedPath)) || !strings.Contains(logs, strings.Repeat("a", maxLoggedPath-1)+`...(truncated)"`) {
		t.Errorf("the logged path is not cut to %d bytes", maxLoggedPath)
	}
	if got := logPath("/short"); got != "/short" {
		t.Errorf("logPath(/short) = %q", got)
	}
	// A cut through a multi-byte character drops the partial character.
	if got := logPath(strings.Repeat("a", maxLoggedPath-1) + "é"); got != strings.Repeat("a", maxLoggedPath-1)+"...(truncated)" {
		t.Errorf("logPath through a rune = %q", got)
	}
}

func TestRequestTimeout(t *testing.T) {
	t.Parallel()
	var deadline time.Time
	var ok, streamHasDeadline bool
	var streamWrote bool
	h := newHarness(t, func(o *Options) {
		o.RequestTimeout = time.Minute
		o.Mount = func(r chi.Router) {
			r.Get("/deadline", func(_ http.ResponseWriter, r *http.Request) { deadline, ok = r.Context().Deadline() })
		}
		o.MountStreams = func(r chi.Router) {
			r.Get("/stream", func(w http.ResponseWriter, r *http.Request) {
				_, streamHasDeadline = r.Context().Deadline()
				w.Header().Set("Content-Type", "text/event-stream")
				_, _ = w.Write([]byte("data: hi\n\n"))
				streamWrote = true
			})
		}
	})
	before := time.Now()
	h.srv.Handler().ServeHTTP(httptest.NewRecorder(), get("/deadline"))
	if !ok || deadline.Before(before.Add(time.Minute)) || deadline.After(time.Now().Add(time.Minute)) {
		t.Errorf("deadline = %v (set %v), want a minute after the request", deadline, ok)
	}
	rec := httptest.NewRecorder()
	h.srv.Handler().ServeHTTP(rec, get("/stream"))
	if !streamWrote || streamHasDeadline {
		t.Errorf("stream route: ran %v, has a deadline %v; want it to run without one", streamWrote, streamHasDeadline)
	}
	if rec.Header().Get(RequestIDHeader) == "" || !strings.Contains(h.logs.String(), `"route":"/stream"`) {
		t.Error("the stream route skipped the request ID or the request log")
	}
	if def := newHarness(t, nil); def.srv.timeout != DefaultRequestTimeout {
		t.Errorf("default timeout = %v", def.srv.timeout)
	}
}

func TestMetrics(t *testing.T) {
	t.Parallel()
	var h *harness
	h = newHarness(t, func(o *Options) {
		o.Mount = func(r chi.Router) {
			r.Get("/slow", func(http.ResponseWriter, *http.Request) { h.clock.Advance(1500 * time.Millisecond) })
		}
	})
	h.api.Serve(t, h.srv.Handler(), get("/healthz"))
	h.srv.Handler().ServeHTTP(httptest.NewRecorder(), get("/no/such/path/42"))
	h.srv.Handler().ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("BREW", "/healthz", nil))
	h.srv.Handler().ServeHTTP(httptest.NewRecorder(), get("/slow"))

	resp := h.api.Serve(t, h.srv.MetricsHandler(), get("/metrics"))
	body := string(resp.Body)
	for _, want := range []string{
		`tidepool_http_requests_total{code="200",method="GET",route="/healthz"} 1`,
		`tidepool_http_requests_total{code="404",method="GET",route="unmatched"} 1`,
		`tidepool_http_requests_total{code="405",method="other",route="unmatched"} 1`,
		`tidepool_http_request_duration_seconds_sum{method="GET",route="/slow"} 1.5`,
		`tidepool_build_info{goversion="`,
		`go_goroutines `,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("metrics lack %s", want)
		}
	}
	if strings.Contains(body, "/no/such/path") {
		t.Error("metrics name an unmatched path")
	}

	rec := httptest.NewRecorder()
	h.srv.MetricsHandler().ServeHTTP(rec, get("/healthz"))
	if rec.Code != http.StatusNotFound {
		t.Errorf("the metrics listener answers /healthz with %d, want 404", rec.Code)
	}
	h.api.CheckSchema(t, "Error", rec.Body.Bytes())
	rec = httptest.NewRecorder()
	h.srv.MetricsHandler().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/metrics", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST /metrics = %d, want 405", rec.Code)
	}
	rec = httptest.NewRecorder()
	h.srv.Handler().ServeHTTP(rec, get("/metrics"))
	if rec.Code != http.StatusNotFound {
		t.Errorf("the main router answers /metrics with %d, want 404", rec.Code)
	}
}

func TestNewRegistersOnRegistry(t *testing.T) {
	t.Parallel()
	reg := prometheus.NewRegistry()
	newHarness(t, func(o *Options) { o.Registry = reg })
	defer func() {
		if recover() == nil {
			t.Error("a second Server on one registry did not panic")
		}
	}()
	newHarness(t, func(o *Options) { o.Registry = reg })
}

func TestNewDefaultsClock(t *testing.T) {
	t.Parallel()
	h := newHarness(t, func(o *Options) { o.Clock = nil })
	if _, ok := h.srv.clock.(*clock.Fake); ok {
		t.Error("a nil clock was not replaced by the system clock")
	}
}

func TestClientIP(t *testing.T) {
	t.Parallel()
	explicit := config.AuthProxy{TrustedProxies: []string{"10.0.0.0/8", "192.0.2.1"}, TrustedProxiesExplicit: true}
	defaults := config.AuthProxy{TrustedProxies: config.DefaultTrustedProxies}
	tests := []struct {
		name   string
		remote string
		xff    []string
		proxy  config.AuthProxy
		want   string
	}{
		{"direct", "203.0.113.5:1234", nil, explicit, "203.0.113.5"},
		{"untrusted peer's header is ignored", "203.0.113.5:1234", []string{"1.2.3.4"}, explicit, "203.0.113.5"},
		{"default list trusts no header", "10.1.1.1:1234", []string{"1.2.3.4"}, defaults, "10.1.1.1"},
		{"trusted proxy", "10.1.1.1:1234", []string{"198.51.100.9"}, explicit, "198.51.100.9"},
		{"trusted single address", "192.0.2.1:1234", []string{"198.51.100.9"}, explicit, "198.51.100.9"},
		{"rightmost untrusted hop", "10.1.1.1:1234", []string{"6.6.6.6, 198.51.100.9", "10.2.2.2"}, explicit, "198.51.100.9"},
		{"every hop trusted", "10.1.1.1:1234", []string{"10.3.3.3, 10.2.2.2"}, explicit, "10.3.3.3"},
		{"malformed hop stops the walk", "10.1.1.1:1234", []string{"6.6.6.6, junk, 10.2.2.2"}, explicit, "10.2.2.2"},
		{"no header", "10.1.1.1:1234", nil, explicit, "10.1.1.1"},
		{"mapped v4 peer", "[::ffff:203.0.113.5]:1234", nil, explicit, "203.0.113.5"},
		{"no port", "203.0.113.5", nil, explicit, "203.0.113.5"},
		{"unparseable peer", "pipe", nil, explicit, "pipe"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			r := get("/")
			r.RemoteAddr = tt.remote
			for _, v := range tt.xff {
				r.Header.Add("X-Forwarded-For", v)
			}
			if got := ClientIP(r, tt.proxy); got != tt.want {
				t.Errorf("ClientIP = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestHosts(t *testing.T) {
	t.Parallel()
	var ui int
	h := newHarness(t, func(o *Options) {
		o.Middleware = []func(http.Handler) http.Handler{func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { ui++; next.ServeHTTP(w, r) })
		}}
		o.Hosts = []Host{{Label: "preview", Match: func(r *http.Request) bool { return r.Host == "app.preview.example.com" },
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/boom" {
					panic("boom")
				}
				_, _ = io.WriteString(w, r.Method+" "+RequestID(r.Context()))
			})}}
	})
	// The site's handler gets the request as it came, with none of the
	// router's middleware or routes: /healthz and HEAD are its own.
	for _, method := range []string{http.MethodGet, http.MethodHead, http.MethodPost} {
		rec := httptest.NewRecorder()
		h.srv.Handler().ServeHTTP(rec, httptest.NewRequest(method, "http://app.preview.example.com/healthz", nil))
		if rec.Code != http.StatusOK || !strings.HasPrefix(rec.Body.String(), method+" ") || rec.Body.String() == method+" " {
			t.Errorf("%s on the site = %d %q", method, rec.Code, rec.Body)
		}
	}
	if ui != 0 {
		t.Errorf("the router's middleware saw %d of the site's requests", ui)
	}
	rec := httptest.NewRecorder()
	h.srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://app.preview.example.com/boom", nil))
	if rec.Code != http.StatusInternalServerError {
		t.Errorf("a panic on the site = %d", rec.Code)
	}
	h.api.Serve(t, h.srv.Handler(), get("/healthz"))
	if ui != 1 {
		t.Errorf("the router saw %d requests for its own host", ui)
	}
	// The site's requests are counted under its label, whatever their
	// path.
	body := string(h.api.Serve(t, h.srv.MetricsHandler(), get("/metrics")).Body)
	if want := `tidepool_http_requests_total{code="200",method="GET",route="preview"} 1`; !strings.Contains(body, want) {
		t.Errorf("metrics lack %s", want)
	}
	if strings.Contains(body, "/boom") {
		t.Error("metrics name the site's path")
	}
}
