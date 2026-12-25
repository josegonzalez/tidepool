package secretstoresapi

import (
	"context"
	"database/sql"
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
	"github.com/josegonzalez/tidepool/internal/providers"
	"github.com/josegonzalez/tidepool/internal/secrets"
	"github.com/josegonzalez/tidepool/internal/secretstores"
	"github.com/josegonzalez/tidepool/internal/server"
	"github.com/josegonzalez/tidepool/internal/store"
	"github.com/josegonzalez/tidepool/internal/store/storetest"
)

type harness struct {
	t         *testing.T
	st        *store.Store
	h         http.Handler
	v         *apitest.Validator
	templates map[string][]string
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	h := &harness{t: t, st: storetest.New(t), v: apitest.New(t)}
	cfg := config.Default()
	cfg.SecretStores = config.SecretStores{{Name: "declared", Type: secrets.TypeAWS, Audience: "sts.amazonaws.com",
		Region: "us-east-1", Role: "arn:aws:iam::123456789012:role/tidepool"}}
	cfgFn := func() *config.Config { return cfg }
	clk := clock.NewFake(time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC))
	rec := audit.New(audit.Options{Store: h.st, Clock: clk, Logger: slog.New(slog.DiscardHandler)})
	svc := secretstores.New(secretstores.Options{Store: h.st, Recorder: rec, Config: cfgFn, Clock: clk, Key: make([]byte, providers.EnvKeySize),
		Templates: func(context.Context) (map[string][]string, error) { return h.templates, nil }})
	// ada is an admin at a browser, dev a developer at one, and bot a
	// developer's API token.
	signIn := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			p := &auth.Principal{User: auth.User{ID: "U2", Username: "dev"}, Role: auth.RoleDeveloper, Method: auth.MethodSession}
			switch r.Header.Get("X-Test-User") {
			case "ada":
				p = &auth.Principal{User: auth.User{ID: "U1", Username: "ada"}, Role: auth.RoleAdmin, Method: auth.MethodSession}
			case "bot":
				p.Method = auth.MethodToken
			}
			next.ServeHTTP(w, r.WithContext(auth.WithPrincipal(r.Context(), p)))
		})
	}
	srv := server.New(server.Options{Config: cfgFn, Logger: slog.New(slog.DiscardHandler), Clock: clk, Registry: prometheus.NewRegistry(),
		Middleware: []func(http.Handler) http.Handler{signIn}, Mount: Mount(Options{Service: svc, Logger: slog.New(slog.DiscardHandler)})})
	h.h = srv.Handler()
	return h
}

// send sends a request as user and checks its status and, for an
// error, its code.
func (h *harness) send(user, method, target, body string, status int, code string) apitest.Response {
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
	if resp.StatusCode != status || (code != "" && !strings.Contains(string(resp.Body), `"code":"`+code+`"`)) {
		h.t.Fatalf("%s %s = %d, want %d %s: %s", method, target, resp.StatusCode, status, code, resp.Body)
	}
	return resp
}

const vaultBody = `{"name":"vault","type":"vault","audience":"vault","address":"https://vault.example.com","role":"tidepool","user_refs":true}`

func TestSecretStores(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	const stores = "/api/admin/secret-stores"
	h.send("dev", http.MethodGet, stores, "", http.StatusForbidden, "")
	h.send("ada", http.MethodPost, stores, `{"name":"x","type":"vault","audience":"a"}`, http.StatusBadRequest, "bad_request")
	h.send("ada", http.MethodPost, stores, `{`, http.StatusBadRequest, "")
	var made gen.SecretStore
	h.send("ada", http.MethodPost, stores, vaultBody, http.StatusCreated, "").JSON(t, &made)
	if made.Name != "vault" || made.Source != gen.SecretStoreSourceDatabase || !made.UserRefs || made.CreatedAt == nil {
		t.Errorf("created = %+v", made)
	}
	h.send("ada", http.MethodPost, stores, vaultBody, http.StatusConflict, "name_taken")
	var list gen.SecretStoreList
	h.send("ada", http.MethodGet, stores, "", http.StatusOK, "").JSON(t, &list)
	if len(list.Items) != 2 || list.Items[0].Id != "config:declared" || list.Items[0].Source != gen.SecretStoreSourceConfig ||
		list.Items[0].CreatedAt != nil || list.Items[1].Id != made.Id {
		t.Errorf("list = %+v", list)
	}
	h.send("ada", http.MethodGet, stores+"/"+made.Id, "", http.StatusOK, "")
	h.send("ada", http.MethodGet, stores+"/nope", "", http.StatusNotFound, "not_found")
	var changed gen.SecretStore
	h.send("ada", http.MethodPatch, stores+"/"+made.Id, `{"role":"servers","mount":"oidc"}`, http.StatusOK, "").JSON(t, &changed)
	if changed.Role != "servers" || changed.Mount != "oidc" || changed.Audience != "vault" {
		t.Errorf("changed = %+v", changed)
	}
	h.send("ada", http.MethodPatch, stores+"/"+made.Id, `[]`, http.StatusBadRequest, "")
	h.send("ada", http.MethodPatch, stores+"/config:declared", `{"role":"x"}`, http.StatusConflict, "config_managed")
	h.send("ada", http.MethodDelete, stores+"/config:declared", "", http.StatusConflict, "config_managed")

	// Users see the stores open to their own refs, by name and type.
	var open gen.UserSecretStoreList
	h.send("bot", http.MethodGet, "/api/secret-stores", "", http.StatusOK, "").JSON(t, &open)
	if len(open.Items) != 1 || open.Items[0].Name != "vault" || open.Items[0].Type != gen.SecretStoreTypeVault {
		t.Errorf("the users' stores = %+v", open)
	}

	// A user's refs: read with a token, written from a browser.
	const refs = "/api/me/secret-refs"
	npm := `{"name":"npm","store":"vault","path":"users/{{user.username}}/npm","key":"token","env":"NPM_TOKEN"}`
	h.send("bot", http.MethodPost, refs, npm, http.StatusForbidden, "session_required")
	h.send("dev", http.MethodPost, refs, `{"name":"npm","store":"declared","path":"p"}`, http.StatusBadRequest, "bad_request")
	h.send("dev", http.MethodPost, refs, `{`, http.StatusBadRequest, "")
	var ref gen.SecretRef
	h.send("dev", http.MethodPost, refs, npm, http.StatusCreated, "").JSON(t, &ref)
	if ref.Name != "npm" || ref.Env != "NPM_TOKEN" || ref.Key != "token" || ref.File != "" {
		t.Errorf("ref = %+v", ref)
	}
	h.send("dev", http.MethodPost, refs, `{"name":"npm","store":"vault","path":"p"}`, http.StatusConflict, "name_taken")
	var mine gen.SecretRefList
	h.send("bot", http.MethodGet, refs, "", http.StatusOK, "").JSON(t, &mine)
	if len(mine.Items) != 1 || mine.Items[0].Id != ref.Id {
		t.Errorf("refs = %+v", mine)
	}
	h.send("ada", http.MethodGet, refs, "", http.StatusOK, "").JSON(t, &mine)
	if len(mine.Items) != 0 {
		t.Errorf("another user's refs = %+v", mine)
	}
	h.send("dev", http.MethodPut, refs+"/"+ref.Id, `{"store":"vault","path":"npm","file":".npmrc","mode":"0400"}`, http.StatusOK, "").
		JSON(t, &ref)
	if ref.File != ".npmrc" || ref.Env != "" || ref.Mode != "0400" || ref.Name != "npm" {
		t.Errorf("replaced = %+v", ref)
	}
	h.send("dev", http.MethodPut, refs+"/"+ref.Id, `{`, http.StatusBadRequest, "")
	h.send("ada", http.MethodPut, refs+"/"+ref.Id, `{"store":"vault","path":"npm"}`, http.StatusNotFound, "not_found")

	// What is in use stays.
	h.templates = map[string][]string{"vault": {"go-dev"}}
	resp := h.send("ada", http.MethodDelete, stores+"/"+made.Id, "", http.StatusConflict, "store_in_use")
	if body := string(resp.Body); !strings.Contains(body, `"templates":["go-dev"]`) || !strings.Contains(body, `"users":1`) {
		t.Errorf("store_in_use = %s", body)
	}
	if err := h.st.Tx(t.Context(), func(tx *sql.Tx) error {
		_, err := tx.ExecContext(t.Context(), `INSERT INTO home_files (id, user_id, path, mode, content, secret_ref, created_at,
			updated_at) VALUES ('F1', 'U2', '.config/npm', 384, '', 'npm', ?, ?)`, time.Now(), time.Now())
		return err
	}); err != nil {
		t.Fatal(err)
	}
	resp = h.send("dev", http.MethodDelete, refs+"/"+ref.Id, "", http.StatusConflict, "ref_in_use")
	if !strings.Contains(string(resp.Body), `"files":[".config/npm"]`) {
		t.Errorf("ref_in_use = %s", resp.Body)
	}
	if err := h.st.Tx(t.Context(), func(tx *sql.Tx) error {
		_, err := tx.ExecContext(t.Context(), `DELETE FROM home_files`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	h.send("dev", http.MethodDelete, refs+"/"+ref.Id, "", http.StatusNoContent, "")
	h.templates = nil
	h.send("ada", http.MethodDelete, stores+"/"+made.Id, "", http.StatusNoContent, "")
}

func TestTooManyRefsAndFailures(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.send("ada", http.MethodPost, "/api/admin/secret-stores", vaultBody, http.StatusCreated, "")
	if err := h.st.Tx(t.Context(), func(tx *sql.Tx) error {
		for i := range secrets.MaxRefs {
			if _, err := tx.ExecContext(t.Context(), `INSERT INTO secret_refs (id, owner_kind, owner_id, name, store, remote_path, key,
				target_kind, target, mode, created_at, updated_at) VALUES (?, 'user', 'U2', ?, 'vault', 'p', '', 'none', '', '', ?, ?)`,
				i, "r"+strings.Repeat("x", i), time.Now(), time.Now()); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	h.send("dev", http.MethodPost, "/api/me/secret-refs", `{"name":"more","store":"vault","path":"p"}`, http.StatusConflict, "too_many_refs")
	if err := h.st.Close(); err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{"/api/admin/secret-stores", "/api/admin/secret-stores/x", "/api/secret-stores", "/api/me/secret-refs"} {
		h.send("ada", http.MethodGet, target, "", http.StatusInternalServerError, "internal_error")
	}
	if Mount(Options{}) == nil {
		t.Error("Mount without a logger gave nothing")
	}
}
