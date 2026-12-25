package previewsapi_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/josegonzalez/tidepool/internal/api/apitest"
	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/permissions"
	"github.com/josegonzalez/tidepool/internal/previews"
	"github.com/josegonzalez/tidepool/internal/previews/previewsapi"
	"github.com/josegonzalez/tidepool/internal/server"
	"github.com/josegonzalez/tidepool/internal/templates"
	"github.com/josegonzalez/tidepool/internal/vms"
	"github.com/josegonzalez/tidepool/internal/vms/vmsapi"
	"github.com/josegonzalez/tidepool/internal/vms/vmstest"
)

// harness serves the routes with the principal X-Test-User names: ada
// is an admin, bob a developer and eve another developer. X-Test-Token
// makes it an API token.
type harness struct {
	*vmstest.Env
	t   *testing.T
	h   http.Handler
	v   *apitest.Validator
	svc *previews.Service
	// versionErr fails the template reads.
	versionErr error
	// shared is what eve may do on the servers shared with her, by
	// server, and sharedErr fails reading it.
	shared    map[string]auth.ServerAccess
	sharedErr error
}

// ServerAccess implements auth.GrantReader: only eve has grants.
func (h *harness) ServerAccess(_ context.Context, userID, vmID string) (auth.ServerAccess, error) {
	if userID != "u3" {
		return auth.ServerAccess{}, nil
	}
	return h.shared[vmID], h.sharedErr
}

// SharedServers implements auth.GrantReader.
func (h *harness) SharedServers(_ context.Context, userID string) (map[string]auth.ServerAccess, error) {
	if userID != "u3" {
		return nil, nil
	}
	return maps.Clone(h.shared), h.sharedErr
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	h := &harness{Env: vmstest.New(t, nil), t: t, v: apitest.New(t)}
	h.Config.Users.Preview.Domain = "preview.example.com"
	cfg := func() *config.Config { return h.Config }
	h.svc = previews.New(previews.Options{Store: h.Store, Recorder: h.Recorder, Feed: h.Feed, Servers: h.Service.Get,
		Versions: func(ctx context.Context, id string, version int) (templates.Version, error) {
			if h.versionErr != nil {
				return templates.Version{}, h.versionErr
			}
			return h.Templates.Version(ctx, id, version)
		}, Config: cfg, Clock: h.Clock, Key: func() []byte { return []byte("key") }})
	signIn := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			p := &auth.Principal{User: auth.User{ID: vmstest.Bob, Username: "bob"}, Role: auth.RoleDeveloper, Method: auth.MethodSession, Grants: h}
			switch r.Header.Get("X-Test-User") {
			case "ada":
				p.User, p.Role = auth.User{ID: vmstest.Ada, Username: "ada"}, auth.RoleAdmin
			case "eve":
				p.User = auth.User{ID: "u3", Username: "eve"}
			}
			if r.Header.Get("X-Test-Token") != "" {
				p.Method, p.Scope = auth.MethodToken, auth.ScopeAdmin
			}
			next.ServeHTTP(w, r.WithContext(auth.WithPrincipal(r.Context(), p)))
		})
	}
	perms := func(context.Context, string) (permissions.Permissions, error) {
		return permissions.Permissions{Templates: []string{permissions.Any}}, nil
	}
	srv := server.New(server.Options{Config: cfg, Logger: slog.New(slog.DiscardHandler), Clock: h.Clock,
		Registry: prometheus.NewRegistry(), Middleware: []func(http.Handler) http.Handler{signIn},
		Mount: func(r chi.Router) {
			vmsapi.Mount(vmsapi.Options{Service: h.Service, Permissions: perms, Previews: previewsapi.ListJSON(h.svc)})(r)
			previewsapi.Mount(previewsapi.Options{Service: h.svc, Servers: h.Service})(r)
		}})
	h.h = srv.Handler()
	return h
}

func (h *harness) request(user, method, target, body string, headers ...string) *http.Request {
	var r io.Reader = http.NoBody
	if body != "" {
		r = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, target, r)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("X-Test-User", user)
	for i := 0; i+1 < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	return req
}

func (h *harness) expect(user, method, target, body string, status int) apitest.Response {
	h.t.Helper()
	resp := h.v.Serve(h.t, h.h, h.request(user, method, target, body))
	if resp.StatusCode != status {
		h.t.Fatalf("%s %s as %s = %d, want %d: %s", method, target, user, resp.StatusCode, status, resp.Body)
	}
	return resp
}

func (h *harness) code(user, method, target, body string, status int) string {
	h.t.Helper()
	var e gen.Error
	h.expect(user, method, target, body, status).JSON(h.t, &e)
	return e.Error.Code
}

// running makes a running server for bob and returns its id.
func (h *harness) running() string {
	h.t.Helper()
	var out gen.VMAction
	h.expect("bob", http.MethodPost, "/api/vms", `{"template":"go-dev","name":"brave-otter"}`, http.StatusAccepted).JSON(h.t, &out)
	h.RunAll()
	if err := h.Bootstrap(out.Vm.Id); err != nil {
		h.t.Fatal(err)
	}
	return out.Vm.Id
}

func TestPreviewsAPI(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	id := h.running()
	base := "/api/vms/" + id + "/previews"

	var list gen.PreviewList
	h.expect("bob", http.MethodGet, base, "", http.StatusOK).JSON(t, &list)
	if len(list.Items) != 0 {
		t.Fatalf("a new server's previews = %+v", list)
	}
	var p gen.Preview
	h.expect("bob", http.MethodPost, base, `{"port":3000}`, http.StatusCreated).JSON(t, &p)
	if p.Subdomain != "3000-brave-otter-bob" || p.Custom || p.Access != "private" || p.EffectiveAccess != "private" ||
		p.Url != "https://3000-brave-otter-bob.preview.example.com" || p.VmId != id || p.Protocol != "http" {
		t.Fatalf("added %+v", p)
	}
	var custom gen.Preview
	h.expect("ada", http.MethodPost, base, `{"port":8080,"subdomain":"demo","access":"public"}`, http.StatusCreated).JSON(t, &custom)
	if !custom.Custom || custom.Access != "public" {
		t.Fatalf("custom %+v", custom)
	}
	h.expect("bob", http.MethodGet, base, "", http.StatusOK).JSON(t, &list)
	var detail gen.VM
	h.expect("bob", http.MethodGet, "/api/vms/"+id, "", http.StatusOK).JSON(t, &detail)
	if len(list.Items) != 2 || detail.Previews == nil || len(*detail.Previews) != 2 || (*detail.Previews)[1].Id != custom.Id {
		t.Fatalf("list = %+v, detail = %+v", list, detail.Previews)
	}

	for _, c := range []struct {
		body   string
		status int
		code   string
	}{
		{`{"port":3000}`, http.StatusConflict, "port_taken"},
		{`{"port":9000,"subdomain":"demo"}`, http.StatusConflict, "subdomain_taken"},
		{`{"port":0}`, http.StatusBadRequest, "bad_request"},
		{`{"port":9000,"access":"shared"}`, http.StatusBadRequest, "bad_request"},
		{`{"port":9000,"subdomain":"1-x"}`, http.StatusBadRequest, "bad_request"},
		{`{"port":9000,"extra":1}`, http.StatusBadRequest, "bad_request"},
	} {
		if got := h.code("bob", http.MethodPost, base, c.body, c.status); got != c.code {
			t.Errorf("POST %s = %s, want %s", c.body, got, c.code)
		}
	}
	if resp := h.v.Serve(t, h.h, httptest.NewRequest(http.MethodPost, base, strings.NewReader("port=1"))); resp.StatusCode != http.StatusUnsupportedMediaType {
		t.Errorf("a form body = %d", resp.StatusCode)
	}

	one := "/api/previews/" + p.Id
	h.expect("bob", http.MethodPatch, one, `{"access":"public","subdomain":"docs"}`, http.StatusOK).JSON(t, &p)
	if p.Access != "public" || p.Subdomain != "docs" || !p.Custom {
		t.Fatalf("patched %+v", p)
	}
	h.expect("bob", http.MethodPatch, one, `{"subdomain":""}`, http.StatusOK).JSON(t, &p)
	if p.Subdomain != "3000-brave-otter-bob" || p.Custom || p.Access != "public" {
		t.Fatalf("back to the default %+v", p)
	}
	if got := h.code("bob", http.MethodPatch, one, `{"subdomain":"demo"}`, http.StatusConflict); got != "subdomain_taken" {
		t.Errorf("a taken subdomain = %s", got)
	}
	if resp := h.v.Serve(t, h.h, h.request("bob", http.MethodPatch, one, "")); resp.StatusCode != http.StatusUnsupportedMediaType {
		t.Errorf("a PATCH without a body = %d", resp.StatusCode)
	}

	// Another developer sees neither the server nor its previews.
	for _, c := range [][2]string{{http.MethodGet, base}, {http.MethodPost, base}, {http.MethodPatch, one}, {http.MethodDelete, one}} {
		body := ""
		if c[0] != http.MethodGet && c[0] != http.MethodDelete {
			body = `{}`
		}
		if got := h.code("eve", c[0], c[1], body, http.StatusNotFound); got != "not_found" {
			t.Errorf("%s %s as eve = %s", c[0], c[1], got)
		}
	}
	h.code("bob", http.MethodPatch, "/api/previews/nope", `{}`, http.StatusNotFound)

	h.expect("bob", http.MethodDelete, one, "", http.StatusNoContent)
	h.code("bob", http.MethodDelete, one, "", http.StatusNotFound)

	// The rules' other refusals, and a failure.
	for i := range previews.MaxPerServer - 1 {
		h.expect("bob", http.MethodPost, base, fmt.Sprintf(`{"port":%d}`, 5000+i), http.StatusCreated)
	}
	if got := h.code("bob", http.MethodPost, base, `{"port":4}`, http.StatusConflict); got != "preview_limit" {
		t.Errorf("past the cap = %s", got)
	}
	h.versionErr = errors.New("boom")
	if got := h.code("bob", http.MethodGet, base, "", http.StatusInternalServerError); got != "internal_error" {
		t.Errorf("a failed list = %s", got)
	}
	if got := h.code("bob", http.MethodGet, "/api/vms/"+id, "", http.StatusInternalServerError); got != "internal_error" {
		t.Errorf("a failed detail = %s", got)
	}
	h.versionErr = nil
	h.Config.Users.Preview.Domain = ""
	if got := h.code("bob", http.MethodPost, base, `{"port":4}`, http.StatusConflict); got != "previews_disabled" {
		t.Errorf("without a domain = %s", got)
	}
	h.Config.Users.Preview.Domain = "preview.example.com"
	h.expect("bob", http.MethodDelete, "/api/vms/"+id, "", http.StatusAccepted)
	if got := h.code("bob", http.MethodPatch, "/api/previews/"+custom.Id, `{}`, http.StatusConflict); got != "conflict" {
		t.Errorf("a terminating server's preview = %s", got)
	}
}

func TestForcedAccess(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.CreateTemplate("locked", `{"provider": "fake", "image": "i", "size": "small", "regions": ["local"], "previews": {"access": "public"}}`)
	var out gen.VMAction
	h.expect("bob", http.MethodPost, "/api/vms", `{"template":"locked","name":"vault"}`, http.StatusAccepted).JSON(t, &out)
	base := "/api/vms/" + out.Vm.Id + "/previews"
	if got := h.code("bob", http.MethodPost, base, `{"port":1,"access":"private"}`, http.StatusConflict); got != "access_forced" {
		t.Errorf("the other access = %s", got)
	}
	var p gen.Preview
	h.expect("bob", http.MethodPost, base, `{"port":1}`, http.StatusCreated).JSON(t, &p)
	if p.Access != "public" || p.EffectiveAccess != "public" {
		t.Errorf("forced %+v", p)
	}
}

func TestAuthorize(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	id := h.running()
	var p gen.Preview
	h.expect("bob", http.MethodPost, "/api/vms/"+id+"/previews", `{"port":3000}`, http.StatusCreated).JSON(t, &p)
	get := func(user, query string, headers ...string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		h.h.ServeHTTP(rec, h.request(user, http.MethodGet, previews.AuthorizePath+"?"+query, "", headers...))
		return rec
	}
	q := url.Values{"preview": {p.Id}, "next": {"//evil.example/x"}}.Encode()
	for _, user := range []string{"bob", "ada"} {
		rec := get(user, q)
		to, err := url.Parse(rec.Header().Get("Location"))
		if rec.Code != http.StatusSeeOther || err != nil || to.Scheme != "https" || to.Host != "3000-brave-otter-bob.preview.example.com" ||
			to.Path != "/.tidepool/auth" || to.Query().Get("token") == "" || to.Query().Get("next") != "/" ||
			rec.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("%s is sent to %q (%d)", user, rec.Header().Get("Location"), rec.Code)
		}
	}
	// Whoever can't open the preview learns nothing of it, an API token
	// gets no ticket, and neither does a browser without a preview
	// domain to go to.
	if rec := get("eve", q); rec.Code != http.StatusNotFound || rec.Header().Get("Location") != "" {
		t.Errorf("eve = %d", rec.Code)
	}
	if rec := get("bob", "preview=nope"); rec.Code != http.StatusNotFound {
		t.Errorf("an unknown preview = %d", rec.Code)
	}
	// Nor does a frame: the viewer sees a preview open.
	if rec := get("bob", q, "Sec-Fetch-Dest", "iframe"); rec.Code != http.StatusForbidden || rec.Header().Get("Location") != "" {
		t.Errorf("a frame = %d", rec.Code)
	}
	if rec := get("bob", q, "Sec-Fetch-Dest", "document"); rec.Code != http.StatusSeeOther {
		t.Errorf("a page = %d", rec.Code)
	}
	if rec := get("bob", q, "X-Test-Token", "1"); rec.Code != http.StatusForbidden || rec.Header().Get("Location") != "" {
		t.Errorf("an API token = %d", rec.Code)
	}
	h.Config.Users.Preview.Domain = ""
	if rec := get("bob", q); rec.Code != http.StatusForbidden {
		t.Errorf("without a preview domain = %d", rec.Code)
	}
	h.Config.Users.Preview.Domain = "preview.example.com"
	var n int
	if err := h.Store.ReadDB().QueryRow(`SELECT count(*) FROM audit_events WHERE action = 'preview.authorize'`).Scan(&n); err != nil || n != 2 {
		t.Errorf("%d authorize entries, %v", n, err)
	}
	h.versionErr = errors.New("boom")
	if rec := get("bob", q); rec.Code != http.StatusInternalServerError {
		t.Errorf("a failed read = %d", rec.Code)
	}
	h.versionErr = nil
	_ = h.Store.Close()
	if rec := get("bob", q); rec.Code != http.StatusInternalServerError {
		t.Errorf("a closed store = %d", rec.Code)
	}
}

func TestSessions(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	svc, err := auth.New(t.Context(), auth.Options{Store: h.Store, Recorder: h.Recorder, Config: func() *config.Config { return h.Config }, Clock: h.Clock})
	if err != nil {
		t.Fatal(err)
	}
	s := previewsapi.Sessions{Auth: svc}
	v, live, err := s.PreviewViewer(t.Context(), previews.Grant{UserID: vmstest.Ada})
	if err != nil || !live || !v.Admin || v.UserID != vmstest.Ada {
		t.Errorf("ada = %+v, %v, %v", v, live, err)
	}
	if v, live, err := s.PreviewViewer(t.Context(), previews.Grant{UserID: vmstest.Bob}); err != nil || !live || v.Admin {
		t.Errorf("bob = %+v, %v, %v", v, live, err)
	}
	if _, live, err := s.PreviewViewer(t.Context(), previews.Grant{UserID: vmstest.Bob, Session: "gone"}); err != nil || live {
		t.Errorf("an unknown session = %v, %v", live, err)
	}
	ctx, done := s.TrackPreview(t.Context(), previews.Grant{UserID: vmstest.Bob})
	if svc.StreamCount() != 1 || ctx.Err() != nil {
		t.Errorf("%d streams tracked", svc.StreamCount())
	}
	done()
	if svc.StreamCount() != 0 || ctx.Err() == nil {
		t.Error("the stream is still tracked")
	}
	if _, _, err := previewsapi.Visible(t.Context(), h.svc, &auth.Principal{}, "nope"); !errors.Is(err, previews.ErrNotFound) {
		t.Errorf("Visible = %v", err)
	}
	var _ = vms.VM{}
}

// A user a server is shared with lists its previews, and changes them
// when their grants hold previews (§7.17.1).
func TestSharedServerPreviews(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	id := h.running()
	base := "/api/vms/" + id + "/previews"
	var p gen.Preview
	h.expect("bob", http.MethodPost, base, `{"port":3000}`, http.StatusCreated).JSON(t, &p)
	one := "/api/previews/" + p.Id

	h.shared = map[string]auth.ServerAccess{id: {Shared: true, Permissions: permissions.Permissions{Server: []string{permissions.ServerConnect}}}}
	var list gen.PreviewList
	h.expect("eve", http.MethodGet, base, "", http.StatusOK).JSON(t, &list)
	if len(list.Items) != 1 {
		t.Errorf("a guest's list = %+v", list)
	}
	for _, c := range []struct{ method, target, body string }{{http.MethodPost, base, `{"port":3001}`},
		{http.MethodPatch, one, `{"access":"private"}`}, {http.MethodDelete, one, ""}} {
		if code := h.code("eve", c.method, c.target, c.body, http.StatusForbidden); code != "forbidden" {
			t.Errorf("%s %s without previews = %s", c.method, c.target, code)
		}
	}
	h.sharedErr = errors.New("database is locked")
	for _, c := range []struct{ method, target, body string }{{http.MethodGet, base, ""}, {http.MethodPatch, one, `{"access":"private"}`}} {
		h.expect("eve", c.method, c.target, c.body, http.StatusInternalServerError)
	}
	h.sharedErr = nil

	h.shared[id] = auth.ServerAccess{Shared: true, Permissions: permissions.Permissions{Server: []string{permissions.ServerPreviews}}}
	var added gen.Preview
	h.expect("eve", http.MethodPost, base, `{"port":3001}`, http.StatusCreated).JSON(t, &added)
	h.expect("eve", http.MethodPatch, one, `{"subdomain":"shared-demo"}`, http.StatusOK)
	h.expect("eve", http.MethodDelete, "/api/previews/"+added.Id, "", http.StatusNoContent)

	// No longer shared, the server and its previews aren't there.
	h.shared = nil
	h.expect("eve", http.MethodGet, base, "", http.StatusNotFound)
	h.expect("eve", http.MethodDelete, one, "", http.StatusNotFound)
}
