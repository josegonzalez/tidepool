package apitest

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"testing"
)

// fakeTB records a fatal failure instead of failing the real test.
type fakeTB struct {
	testing.TB
	fatal string
}

func (f *fakeTB) Helper() {}
func (f *fakeTB) Fatalf(format string, args ...any) {
	f.fatal = fmt.Sprintf(format, args...)
	runtime.Goexit()
}

// fatal runs fn with a fakeTB and returns its fatal message, or "".
func fatal(t *testing.T, fn func(tb testing.TB)) string {
	tb := &fakeTB{TB: t}
	done := make(chan struct{})
	go func() {
		defer close(done)
		fn(tb)
	}()
	<-done
	return tb.fatal
}

// respond answers with a fixed status, content type and body, and a
// request ID.
func respond(status int, contentType, body string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("X-Request-Id", "req-1")
		w.Header().Set("Content-Type", contentType)
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	})
}

const healthy = `{"status":"ok","checks":{"database":"ok"}}`

func get(path string) *http.Request { return httptest.NewRequest(http.MethodGet, path, nil) }

func TestServeValid(t *testing.T) {
	t.Parallel()
	v := New(t)
	if v.Doc().Paths.Find("/healthz") == nil {
		t.Fatal("Doc lacks /healthz")
	}
	resp := v.Serve(t, respond(http.StatusOK, "application/json", healthy), get("/healthz"))
	var body struct{ Status string }
	resp.JSON(t, &body)
	if resp.StatusCode != http.StatusOK || body.Status != "ok" {
		t.Errorf("response = %d %+v", resp.StatusCode, body)
	}
	v.Serve(t, respond(http.StatusOK, "text/plain; version=0.0.4; charset=utf-8", "up 1\n"), get("/metrics"))
}

func TestServeInvalid(t *testing.T) {
	t.Parallel()
	v := New(t)
	tests := []struct {
		name string
		h    http.Handler
		path string
		want string
	}{
		{"undocumented path", respond(http.StatusOK, "application/json", healthy), "/nope", "not in the OpenAPI document"},
		{"undocumented status", respond(http.StatusTeapot, "application/json", healthy), "/healthz", "does not match"},
		{"wrong body", respond(http.StatusOK, "application/json", `{"status":"great"}`), "/healthz", "does not match"},
		{"wrong content type", respond(http.StatusOK, "text/html", healthy), "/healthz", "does not match"},
		{"no request id", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(healthy))
		}), "/healthz", "X-Request-Id"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			msg := fatal(t, func(tb testing.TB) { v.Serve(tb, tt.h, get(tt.path)) })
			if !strings.Contains(msg, tt.want) {
				t.Errorf("failure = %q, want it to contain %q", msg, tt.want)
			}
		})
	}
}

func TestHeadHasNoBody(t *testing.T) {
	t.Parallel()
	v := New(t)
	head := httptest.NewRequest(http.MethodHead, "/healthz", nil)
	v.Serve(t, respond(http.StatusOK, "application/json", ""), head)
}

// noContentSpec documents a 204 with no content and a default with none.
const noContentSpec = `openapi: 3.0.3
info: {title: x, version: "1"}
paths:
  /x:
    get:
      responses:
        "204": {description: none}
        default: {description: none}
`

func TestBodyWithoutDeclaredContent(t *testing.T) {
	t.Parallel()
	v, err := newValidator([]byte(noContentSpec))
	if err != nil {
		t.Fatal(err)
	}
	v.Serve(t, respond(http.StatusNoContent, "", ""), get("/x"))
	for _, status := range []int{http.StatusNoContent, http.StatusTeapot} {
		msg := fatal(t, func(tb testing.TB) { v.Serve(tb, respond(status, "text/plain", "surprise"), get("/x")) })
		if !strings.Contains(msg, "declares no content") {
			t.Errorf("%d with a body: failure = %q", status, msg)
		}
	}
}

func TestSend(t *testing.T) {
	t.Parallel()
	v := New(t)
	srv := httptest.NewServer(respond(http.StatusServiceUnavailable, "application/json", `{"status":"failing","checks":{"database":"failing"}}`))
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL+"/healthz", nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp := v.Send(t, srv.Client(), req); resp.StatusCode != http.StatusServiceUnavailable {
		t.Errorf("status = %d", resp.StatusCode)
	}
	srv.Close()
	msg := fatal(t, func(tb testing.TB) { v.Send(tb, srv.Client(), req) })
	if !strings.Contains(msg, "GET /healthz") {
		t.Errorf("failure on a closed server = %q", msg)
	}
}

func TestJSONFails(t *testing.T) {
	t.Parallel()
	msg := fatal(t, func(tb testing.TB) { Response{Body: []byte("nope")}.JSON(tb, &struct{}{}) })
	if !strings.Contains(msg, "decoding nope") {
		t.Errorf("failure = %q", msg)
	}
}

func TestCheckSchema(t *testing.T) {
	t.Parallel()
	v := New(t)
	v.CheckSchema(t, "Error", []byte(`{"error":{"code":"not_found","message":"no"}}`))
	for _, tt := range []struct{ name, schema, body, want string }{
		{"mismatch", "Error", `{"code":"not_found"}`, "does not match schema Error"},
		{"not json", "Error", `<html>`, "body is not JSON"},
		{"unknown schema", "Nope", `{}`, `no schema "Nope"`},
	} {
		msg := fatal(t, func(tb testing.TB) { v.CheckSchema(tb, tt.schema, []byte(tt.body)) })
		if !strings.Contains(msg, tt.want) {
			t.Errorf("%s: failure = %q, want %q", tt.name, msg, tt.want)
		}
	}
}

func TestNewValidatorFails(t *testing.T) {
	t.Parallel()
	if _, err := newValidator([]byte("not: [yaml")); err == nil || !strings.Contains(err.Error(), "loading") {
		t.Errorf("bad YAML: %v", err)
	}
	invalid := []byte("openapi: 3.0.3\ninfo: {title: x, version: '1'}\npaths:\n  /x:\n    get:\n      responses: {}\n")
	if _, err := newValidator(invalid); err == nil || !strings.Contains(err.Error(), "routing") {
		t.Errorf("invalid document: %v", err)
	}
}

// TestNewFails replaces the package's loader, so it doesn't run in
// parallel.
func TestNewFails(t *testing.T) {
	saved := load
	t.Cleanup(func() { load = saved })
	load = func() (*Validator, error) { return nil, errors.New("broken spec") }
	if msg := fatal(t, func(tb testing.TB) { New(tb) }); !strings.Contains(msg, "broken spec") {
		t.Errorf("failure = %q", msg)
	}
}
