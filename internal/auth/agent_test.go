package auth

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
)

func TestAgentGate(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	cert := &x509.Certificate{}
	var answer error
	authn := func(r *http.Request, c *x509.Certificate) (*http.Request, error) {
		if c != cert {
			t.Errorf("authn got another certificate")
		}
		if answer != nil {
			return nil, answer
		}
		return r.WithContext(r.Context()), nil
	}
	r := chi.NewRouter()
	r.Use(e.svc.AgentGate(authn))
	ok := func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok") }
	r.Post("/agent/join", ok)
	r.Post("/agent/renew", ok)
	r.Post("/agent/unruled", ok)
	r.Get("/page", ok)

	do := func(path string, withCert bool) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, path, nil)
		if path == "/page" {
			req.Method = http.MethodGet
		}
		if withCert {
			req.TLS = &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{cert}}}
		}
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		return w
	}
	for _, c := range []struct {
		path     string
		cert     bool
		answer   error
		code     int
		contains string
	}{
		{"/agent/join", false, nil, http.StatusOK, "ok"},
		{"/agent/renew", false, nil, http.StatusUnauthorized, "certificate_required"},
		{"/agent/renew", true, nil, http.StatusOK, "ok"},
		{"/agent/renew", true, ErrAgentRefused, http.StatusUnauthorized, "invalid_certificate"},
		{"/agent/renew", true, errors.New("db down"), http.StatusInternalServerError, "internal_error"},
		{"/agent/unruled", true, nil, http.StatusForbidden, "No access rule"},
		{"/page", true, nil, http.StatusForbidden, "No access rule"},
		{"/agent/missing", true, nil, http.StatusNotFound, ""},
	} {
		answer = c.answer
		w := do(c.path, c.cert)
		if w.Code != c.code || !strings.Contains(w.Body.String(), c.contains) {
			t.Errorf("%s (cert %v, %v) = %d %s", c.path, c.cert, c.answer, w.Code, w.Body)
		}
	}
}

func TestMainRouterRefusesAgentRoutes(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	b, _ := e.signedIn("admin", RoleAdmin)
	r := chi.NewRouter()
	r.Use(e.svc.Middleware)
	r.Post("/agent/join", func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok") })
	e.router = r
	w := b.do(http.MethodPost, "/agent/join", "")
	if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "No access rule") {
		t.Errorf("POST /agent/join on the main router = %d %s", w.Code, w.Body)
	}
}
