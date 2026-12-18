package pkiapi_test

import (
	"context"
	"errors"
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
	"github.com/josegonzalez/tidepool/internal/pki"
	"github.com/josegonzalez/tidepool/internal/pki/pkiapi"
	"github.com/josegonzalez/tidepool/internal/pki/pkitest"
	"github.com/josegonzalez/tidepool/internal/server"
	"github.com/josegonzalez/tidepool/internal/store/storetest"
)

var start = time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)

type harness struct {
	h   http.Handler
	v   *apitest.Validator
	clk *clock.Fake
	p   *pki.PKI
}

func newHarness(t *testing.T, keys pkiapi.Keys) *harness {
	t.Helper()
	h := &harness{v: apitest.New(t), clk: clock.NewFake(start)}
	if keys == nil {
		p, err := pki.Load(t.Context(), pki.Options{Source: pkitest.Keys(t), Store: storetest.New(t), Clock: h.clk,
			Generate: pkitest.Generate()})
		if err != nil {
			t.Fatal(err)
		}
		h.p, keys = p, p
	}
	logger := slog.New(slog.NewJSONHandler(&logtest.Buffer{}, nil))
	cfg := config.Default()
	srv := server.New(server.Options{Config: func() *config.Config { return cfg }, Logger: logger, Clock: h.clk,
		Registry: prometheus.NewRegistry(),
		Mount:    pkiapi.Mount(pkiapi.Options{PKI: keys, Logger: logger})})
	h.h = srv.Handler()
	return h
}

func (h *harness) do(t *testing.T, method, path, body string) apitest.Response {
	t.Helper()
	var req *http.Request
	if body == "" {
		req = httptest.NewRequest(method, path, nil)
	} else {
		req = httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
	}
	return h.v.Serve(t, h.h, req)
}

func TestKeysAPI(t *testing.T) {
	t.Parallel()
	h := newHarness(t, nil)
	var list gen.PKIKeyList
	r := h.do(t, http.MethodGet, "/api/admin/keys", "")
	r.JSON(t, &list)
	if r.StatusCode != http.StatusOK || len(list.Keys) != 3 || list.Keys[0].Name != gen.PKIKeySSHCA || list.Keys[0].State != gen.PKIKeyActive {
		t.Fatalf("list = %d %+v", r.StatusCode, list)
	}

	var k gen.PKIKey
	r = h.do(t, http.MethodPost, "/api/admin/keys/ssh-ca/rotate", "")
	k = gen.PKIKey{}
	r.JSON(t, &k)
	if r.StatusCode != http.StatusCreated || k.State != gen.PKIKeyNext || k.Generation != 2 || k.ActivateAt == nil ||
		!k.ActivateAt.Equal(start.Add(time.Hour)) || k.PublicKey == nil || !strings.HasPrefix(*k.PublicKey, "ssh-ed25519 ") ||
		k.Warning != nil {
		t.Fatalf("rotate = %d %+v", r.StatusCode, k)
	}
	// The list names the next SSH CA key's public key, for agentless
	// hosts; other keys have none.
	r = h.do(t, http.MethodGet, "/api/admin/keys", "")
	r.JSON(t, &list)
	for _, g := range list.Keys {
		if (g.Name == gen.PKIKeySSHCA) != (g.PublicKey != nil) {
			t.Errorf("listed %s generation %d has public key %v", g.Name, g.Generation, g.PublicKey)
		}
		if g.Name == gen.PKIKeySSHCA && g.State == gen.PKIKeyNext && *g.PublicKey != *k.PublicKey {
			t.Errorf("the next key's listed public key = %q", *g.PublicKey)
		}
	}
	if r := h.do(t, http.MethodPost, "/api/admin/keys/ssh-ca/rotate", "{}"); r.StatusCode != http.StatusConflict ||
		!strings.Contains(string(r.Body), "rotation_in_progress") {
		t.Errorf("a second rotate = %d %s", r.StatusCode, r.Body)
	}
	// The steps: activate once the publish period has passed, retire
	// once the retire delay has.
	if r := h.do(t, http.MethodPost, "/api/admin/keys/ssh-ca/retire", ""); r.StatusCode != http.StatusConflict ||
		!strings.Contains(string(r.Body), "no_retiring_key") {
		t.Errorf("retire before activation = %d %s", r.StatusCode, r.Body)
	}
	if r := h.do(t, http.MethodPost, "/api/admin/keys/ssh-ca/activate", ""); r.StatusCode != http.StatusConflict ||
		!strings.Contains(string(r.Body), `"allowed_at":"2026-12-18T13:00:00Z"`) || !strings.Contains(string(r.Body), "too_early") {
		t.Errorf("an early activate = %d %s", r.StatusCode, r.Body)
	}
	h.clk.Advance(time.Hour)
	r = h.do(t, http.MethodPost, "/api/admin/keys/ssh-ca/activate", "")
	k = gen.PKIKey{}
	r.JSON(t, &k)
	if r.StatusCode != http.StatusOK || k.State != gen.PKIKeyActive || k.Generation != 2 || k.Warning == nil ||
		!strings.Contains(*k.Warning, "Agentless hosts") {
		t.Errorf("activate = %d %+v", r.StatusCode, k)
	}
	if r := h.do(t, http.MethodPost, "/api/admin/keys/ssh-ca/activate", ""); r.StatusCode != http.StatusConflict ||
		!strings.Contains(string(r.Body), "no_next_key") {
		t.Errorf("a second activate = %d %s", r.StatusCode, r.Body)
	}
	if r := h.do(t, http.MethodPost, "/api/admin/keys/ssh-ca/retire", ""); r.StatusCode != http.StatusConflict ||
		!strings.Contains(string(r.Body), "too_early") {
		t.Errorf("an early retire = %d %s", r.StatusCode, r.Body)
	}
	h.clk.Advance(time.Hour + time.Minute)
	r = h.do(t, http.MethodPost, "/api/admin/keys/ssh-ca/retire", "")
	k = gen.PKIKey{}
	r.JSON(t, &k)
	if r.StatusCode != http.StatusOK || k.State != gen.PKIKeyRetired || k.Generation != 1 || k.Warning != nil || k.PublicKey != nil {
		t.Errorf("retire = %d %+v", r.StatusCode, k)
	}
	if r := h.do(t, http.MethodPost, "/api/admin/keys/gateway/activate", ""); r.StatusCode != http.StatusNotFound {
		t.Errorf("unknown key activate = %d", r.StatusCode)
	}

	// Cancel.
	if r := h.do(t, http.MethodPost, "/api/admin/keys/ssh-ca/rotate", ""); r.StatusCode != http.StatusCreated {
		t.Fatalf("rotate = %d", r.StatusCode)
	}
	r = h.do(t, http.MethodDelete, "/api/admin/keys/ssh-ca/next", "")
	k = gen.PKIKey{}
	r.JSON(t, &k)
	if r.StatusCode != http.StatusOK || k.Generation != 3 {
		t.Errorf("cancel = %d %+v", r.StatusCode, k)
	}
	if r := h.do(t, http.MethodDelete, "/api/admin/keys/ssh-ca/next", ""); r.StatusCode != http.StatusNotFound ||
		!strings.Contains(string(r.Body), "no_next_key") {
		t.Errorf("a second cancel = %d %s", r.StatusCode, r.Body)
	}

	// Immediate: the OIDC key is replaced at once; the TLS CA refuses.
	r = h.do(t, http.MethodPost, "/api/admin/keys/oidc/rotate", `{"immediate": true}`)
	k = gen.PKIKey{}
	r.JSON(t, &k)
	if r.StatusCode != http.StatusCreated || k.Name != gen.PKIKeyOIDC || k.Warning != nil {
		t.Errorf("immediate rotate = %d %+v", r.StatusCode, k)
	}
	r = h.do(t, http.MethodPost, "/api/admin/keys/ssh-ca/rotate", `{"immediate": true}`)
	k = gen.PKIKey{}
	r.JSON(t, &k)
	if r.StatusCode != http.StatusCreated || k.State != gen.PKIKeyActive || k.Warning == nil {
		t.Errorf("immediate SSH CA rotate = %d %+v", r.StatusCode, k)
	}
	r = h.do(t, http.MethodGet, "/api/admin/keys", "")
	r.JSON(t, &list)
	var oidc []string
	for _, k := range list.Keys {
		if k.Name == gen.PKIKeyOIDC {
			oidc = append(oidc, string(k.State))
			if k.State == gen.PKIKeyRetired && k.RetiredAt == nil {
				t.Error("a retired key has no retired_at")
			}
		}
	}
	if strings.Join(oidc, ",") != "retired,active" {
		t.Errorf("OIDC states = %v", oidc)
	}
	if r := h.do(t, http.MethodPost, "/api/admin/keys/tls-ca/rotate", `{"immediate": true}`); r.StatusCode != http.StatusBadRequest ||
		!strings.Contains(string(r.Body), "immediate_not_allowed") {
		t.Errorf("immediate TLS rotate = %d %s", r.StatusCode, r.Body)
	}
	// Refusals: an unknown key, a body that isn't JSON.
	if r := h.do(t, http.MethodPost, "/api/admin/keys/gateway/rotate", ""); r.StatusCode != http.StatusNotFound {
		t.Errorf("unknown key = %d", r.StatusCode)
	}
	if r := h.do(t, http.MethodDelete, "/api/admin/keys/gateway/next", ""); r.StatusCode != http.StatusNotFound {
		t.Errorf("unknown key cancel = %d", r.StatusCode)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/admin/keys/ssh-ca/rotate", strings.NewReader("x"))
	req.Header.Set("Content-Type", "text/plain")
	if r := h.v.Serve(t, h.h, req); r.StatusCode != http.StatusUnsupportedMediaType {
		t.Errorf("a text body = %d", r.StatusCode)
	}
}

// failing fails every call.
type failing struct{}

var errBroken = errors.New("broken")

func (failing) Keys(context.Context) ([]pki.Key, error) { return nil, errBroken }
func (failing) Rotate(context.Context, string, bool) (pki.Key, error) {
	return pki.Key{}, errBroken
}
func (failing) Cancel(context.Context, string) (pki.Key, error)   { return pki.Key{}, errBroken }
func (failing) Activate(context.Context, string) (pki.Key, error) { return pki.Key{}, errBroken }
func (failing) Retire(context.Context, string) (pki.Key, error)   { return pki.Key{}, errBroken }

func TestKeysAPIFailures(t *testing.T) {
	t.Parallel()
	h := newHarness(t, failing{})
	for _, c := range []struct{ method, path string }{
		{http.MethodGet, "/api/admin/keys"},
		{http.MethodPost, "/api/admin/keys/tls-ca/rotate"},
		{http.MethodDelete, "/api/admin/keys/tls-ca/next"},
		{http.MethodPost, "/api/admin/keys/tls-ca/activate"},
		{http.MethodPost, "/api/admin/keys/tls-ca/retire"},
	} {
		if r := h.do(t, c.method, c.path, ""); r.StatusCode != http.StatusInternalServerError {
			t.Errorf("%s %s = %d", c.method, c.path, r.StatusCode)
		}
	}
	// The default logger.
	pkiapi.Mount(pkiapi.Options{PKI: failing{}})(chi.NewRouter())
}

func TestKeyJSONOfAnUnknownName(t *testing.T) {
	t.Parallel()
	if k := pkiapi.KeyJSON(pki.Key{Name: "gateway-host.key"}); k.Name != "gateway-host.key" || k.ActivateAt != nil {
		t.Errorf("KeyJSON = %+v", k)
	}
}
