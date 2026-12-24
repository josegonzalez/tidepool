package homecredsapi

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/josegonzalez/tidepool/internal/api/apitest"
	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/homecreds"
	"github.com/josegonzalez/tidepool/internal/providers"
	"github.com/josegonzalez/tidepool/internal/server"
	"github.com/josegonzalez/tidepool/internal/store"
	"github.com/josegonzalez/tidepool/internal/store/storetest"
	"github.com/josegonzalez/tidepool/internal/templates"
)

var start = time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)

type harness struct {
	t      *testing.T
	st     *store.Store
	svc    *homecreds.Service
	h      http.Handler
	v      *apitest.Validator
	tplErr error
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	h := &harness{t: t, st: storetest.New(t), v: apitest.New(t)}
	clk := clock.NewFake(start)
	rec := audit.New(audit.Options{Store: h.st, Clock: clk, Logger: slog.New(slog.DiscardHandler)})
	h.svc = homecreds.New(homecreds.Options{Store: h.st, Recorder: rec, Key: bytes.Repeat([]byte{1}, providers.EnvKeySize), Clock: clk})
	if _, err := h.st.DB().Exec(`INSERT INTO users (id, username, role, source, uid, gid, created_at)
		VALUES ('U3', 'jose', 'developer', 'builtin', 10001, 10001, ?)`, start); err != nil {
		t.Fatal(err)
	}
	tpls := func(context.Context) ([]templates.Template, error) {
		var tpl templates.Template
		tpl.Name = "nfs"
		tpl.Settings.Home.Mode = "network"
		tpl.Settings.HomeNetwork.Credentials = []string{"keytab"}
		return []templates.Template{tpl}, h.tplErr
	}
	signIn := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			p := &auth.Principal{User: auth.User{ID: "U2", Username: "dev"}, Role: auth.RoleDeveloper}
			if r.Header.Get("X-Test-User") == "ada" {
				p = &auth.Principal{User: auth.User{ID: "U1", Username: "ada"}, Role: auth.RoleAdmin}
			}
			ctx := audit.WithActor(r.Context(), audit.Actor{Kind: audit.KindUser, ID: p.User.ID, Name: p.User.Username})
			next.ServeHTTP(w, r.WithContext(auth.WithPrincipal(ctx, p)))
		})
	}
	cfg := config.Default()
	srv := server.New(server.Options{Config: func() *config.Config { return cfg }, Logger: slog.New(slog.DiscardHandler), Clock: clk,
		Registry: prometheus.NewRegistry(), Middleware: []func(http.Handler) http.Handler{signIn},
		Mount: Mount(Options{Service: h.svc, Templates: tpls})})
	h.h = srv.Handler()
	return h
}

func (h *harness) send(user, method, target, body string, status int) apitest.Response {
	h.t.Helper()
	var r io.Reader = http.NoBody
	if body != "" {
		r = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, target, r)
	req.Header.Set("X-Test-User", user)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	resp := h.v.Serve(h.t, h.h, req)
	if resp.StatusCode != status {
		h.t.Fatalf("%s %s = %d, want %d: %s", method, target, resp.StatusCode, status, resp.Body)
	}
	return resp
}

func TestHomeCredentials(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	const base = "/api/users/U3/home-credentials"
	var list gen.HomeCredentialList
	h.send("ada", http.MethodGet, base, "", http.StatusOK).JSON(t, &list)
	if len(list.Items) != 1 || list.Items[0].Name != "keytab" || list.Items[0].Set || list.Items[0].SetAt != nil {
		t.Errorf("list = %+v", list)
	}
	h.send("ada", http.MethodPut, base+"/keytab", `{"value":"BQIAAQ=="}`, http.StatusNoContent)
	h.send("ada", http.MethodGet, base, "", http.StatusOK).JSON(t, &list)
	if len(list.Items) != 1 || !list.Items[0].Set || list.Items[0].SetAt == nil || list.Items[0].SetBy == nil ||
		*list.Items[0].SetBy != "ada" || list.Items[0].Templates[0] != "nfs" {
		t.Errorf("list = %+v", list)
	}
	// The value is never shown.
	if resp := h.send("ada", http.MethodGet, base, "", http.StatusOK); strings.Contains(string(resp.Body), "BQIAAQ") {
		t.Errorf("body = %s", resp.Body)
	}
	if v, _ := h.svc.Values(context.Background(), "U3", []string{"keytab"}); !bytes.Equal(v["keytab"], []byte{5, 2, 0, 1}) {
		t.Errorf("value = %v", v)
	}
	h.send("ada", http.MethodDelete, base+"/keytab", "", http.StatusNoContent)
	h.send("ada", http.MethodDelete, base+"/keytab", "", http.StatusNotFound)
	h.send("ada", http.MethodPut, base+"/Bad-Name", `{"value":"eA=="}`, http.StatusBadRequest)
	h.send("ada", http.MethodPut, base+"/keytab", `{"value":""}`, http.StatusBadRequest)
	h.send("ada", http.MethodPut, "/api/users/nobody/home-credentials/keytab", `{"value":"eA=="}`, http.StatusNotFound)
	h.send("ada", http.MethodGet, "/api/users/nobody/home-credentials", "", http.StatusNotFound)
	// Developers can't.
	h.send("dev", http.MethodGet, base, "", http.StatusForbidden)
	h.send("dev", http.MethodPut, base+"/keytab", `{"value":"eA=="}`, http.StatusForbidden)
	// Templates that can't be read fail the list.
	h.tplErr = errors.New("boom")
	h.send("ada", http.MethodGet, base, "", http.StatusInternalServerError)
	h.tplErr = nil
	_ = h.st.Close()
	h.send("ada", http.MethodGet, base, "", http.StatusInternalServerError)
}
