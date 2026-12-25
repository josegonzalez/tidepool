package dotfilesapi_test

import (
	"bytes"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/josegonzalez/tidepool/internal/api/apitest"
	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/dotfiles"
	"github.com/josegonzalez/tidepool/internal/dotfiles/dotfilesapi"
	"github.com/josegonzalez/tidepool/internal/server"
	"github.com/josegonzalez/tidepool/internal/store"
	"github.com/josegonzalez/tidepool/internal/store/storetest"
)

type harness struct {
	t  *testing.T
	h  http.Handler
	v  *apitest.Validator
	st *store.Store
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	st := storetest.New(t)
	clk := clock.NewFake(time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC))
	rec := audit.New(audit.Options{Store: st, Clock: clk})
	svc := dotfiles.New(dotfiles.Options{Store: st, Recorder: rec, Clock: clk})
	signIn := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			p := &auth.Principal{User: auth.User{ID: "u-" + r.Header.Get("X-Test-User"), Username: r.Header.Get("X-Test-User")},
				Role: auth.RoleDeveloper, Method: auth.MethodSession}
			if s := r.Header.Get("X-Test-Scope"); s != "" {
				p.Method, p.Scope = auth.MethodToken, s
			}
			next.ServeHTTP(w, r.WithContext(auth.WithPrincipal(r.Context(), p)))
		})
	}
	cfg := config.Default()
	srv := server.New(server.Options{Config: func() *config.Config { return cfg }, Logger: slog.New(slog.DiscardHandler), Clock: clk,
		Registry: prometheus.NewRegistry(), Middleware: []func(http.Handler) http.Handler{signIn},
		Mount: func(r chi.Router) { dotfilesapi.Mount(dotfilesapi.Options{Service: svc})(r) }})
	return &harness{t: t, h: srv.Handler(), v: apitest.New(t), st: st}
}

func (h *harness) do(user, method, body string, status int, headers ...string) apitest.Response {
	h.t.Helper()
	var r io.Reader = http.NoBody
	if body != "" {
		r = bytes.NewReader([]byte(body))
	}
	req := httptest.NewRequest(method, "/api/me/dotfiles", r)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Test-User", user)
	for i := 0; i+1 < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	resp := h.v.Serve(h.t, h.h, req)
	if resp.StatusCode != status {
		h.t.Fatalf("%s = %d, want %d: %s", method, resp.StatusCode, status, resp.Body)
	}
	return resp
}

func TestDotfilesAPI(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	var d gen.Dotfiles
	h.do("ana", http.MethodGet, "", http.StatusOK).JSON(t, &d)
	if d.Repo != "" || d.Command != "" || d.Script != "" || d.UpdatedAt != nil {
		t.Errorf("none = %+v", d)
	}
	h.do("ana", http.MethodPut, `{"repo":"https://example.com/ana/dotfiles.git","command":"make","script":"echo <hi> & bye\n"}`,
		http.StatusOK).JSON(t, &d)
	if d.Repo != "https://example.com/ana/dotfiles.git" || d.Command != "make" || d.Script != "echo <hi> & bye\n" || d.UpdatedAt == nil {
		t.Errorf("set = %+v", d)
	}
	h.do("ana", http.MethodGet, "", http.StatusOK).JSON(t, &d)
	if d.Command != "make" {
		t.Errorf("get = %+v", d)
	}
	h.do("bob", http.MethodGet, "", http.StatusOK).JSON(t, &d)
	if d.Repo != "" {
		t.Errorf("bob sees ana's: %+v", d)
	}
	// A field left out is emptied.
	h.do("ana", http.MethodPut, `{"script":"true\n"}`, http.StatusOK).JSON(t, &d)
	if d.Repo != "" || d.Command != "" || d.Script != "true\n" {
		t.Errorf("replaced = %+v", d)
	}
	var e gen.Error
	h.do("ana", http.MethodPut, `{"repo":"https://ana:pw@example.com/x.git"}`, http.StatusBadRequest).JSON(t, &e)
	if e.Error.Code != "bad_request" || e.Error.Details == nil || (*e.Error.Details)["field"] != "repo" {
		t.Errorf("error = %+v", e)
	}
	h.do("ana", http.MethodPut, `{"command":"make"}`, http.StatusBadRequest)
	h.do("ana", http.MethodPut, `{"nope":1}`, http.StatusBadRequest)
	// A token reads the settings and can't change them.
	h.do("ana", http.MethodGet, "", http.StatusOK, "X-Test-Scope", auth.ScopeRead)
	h.do("ana", http.MethodPut, `{}`, http.StatusForbidden, "X-Test-Scope", auth.ScopeAdmin)

	// What the store fails is a 500.
	if _, err := h.st.DB().Exec(`DROP TABLE user_dotfiles`); err != nil {
		t.Fatal(err)
	}
	h.do("ana", http.MethodGet, "", http.StatusInternalServerError)
	h.do("ana", http.MethodPut, `{"script":"x"}`, http.StatusInternalServerError)
}
