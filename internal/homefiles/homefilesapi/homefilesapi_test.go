package homefilesapi_test

import (
	"archive/tar"
	"bytes"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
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
	"github.com/josegonzalez/tidepool/internal/homefiles"
	"github.com/josegonzalez/tidepool/internal/homefiles/homefilesapi"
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
	svc := homefiles.New(homefiles.Options{Store: st, Recorder: rec, Clock: clk})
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
		Mount: func(r chi.Router) { homefilesapi.Mount(homefilesapi.Options{Service: svc})(r) }})
	return &harness{t: t, h: srv.Handler(), v: apitest.New(t), st: st}
}

func (h *harness) do(user, method, target, contentType string, body []byte, status int, headers ...string) apitest.Response {
	h.t.Helper()
	var r io.Reader = http.NoBody
	if body != nil {
		r = bytes.NewReader(body)
	}
	req := httptest.NewRequest(method, target, r)
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	req.Header.Set("X-Test-User", user)
	for i := 0; i+1 < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	resp := h.v.Serve(h.t, h.h, req)
	if resp.StatusCode != status {
		h.t.Fatalf("%s %s = %d, want %d: %s", method, target, resp.StatusCode, status, resp.Body)
	}
	return resp
}

func (h *harness) json(user, method, target, body string, status int) apitest.Response {
	h.t.Helper()
	var b []byte
	if body != "" {
		b = []byte(body)
	}
	return h.do(user, method, target, "application/json", b, status)
}

func code(t *testing.T, resp apitest.Response) string {
	t.Helper()
	var e gen.Error
	resp.JSON(t, &e)
	return e.Error.Code
}

func TestHomeFilesAPI(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	var f gen.HomeFile
	h.json("ana", http.MethodPost, "/api/me/home-files", `{"path":".bashrc","content":"export X=1","mode":"0600"}`,
		http.StatusCreated).JSON(t, &f)
	if f.Path != ".bashrc" || f.Mode != "0600" || f.Content != "export X=1" {
		t.Errorf("file = %+v", f)
	}
	if c := code(t, h.json("ana", http.MethodPost, "/api/me/home-files", `{"path":".bashrc"}`, http.StatusConflict)); c != "path_taken" {
		t.Errorf("code = %s", c)
	}
	h.json("ana", http.MethodPost, "/api/me/home-files", `{"path":"../x"}`, http.StatusBadRequest)
	h.json("ana", http.MethodPost, "/api/me/home-files", `{"path":"x","secret":"vault/x"}`, http.StatusBadRequest)
	h.json("ana", http.MethodPost, "/api/me/home-files", `{"nope":1}`, http.StatusBadRequest)
	h.do("ana", http.MethodPost, "/api/me/home-files", "text/plain", []byte(`{}`), http.StatusUnsupportedMediaType)
	var list gen.HomeFileList
	h.json("ana", http.MethodGet, "/api/me/home-files", "", http.StatusOK).JSON(t, &list)
	if len(list.Items) != 1 {
		t.Errorf("list = %+v", list)
	}
	h.json("bob", http.MethodGet, "/api/me/home-files", "", http.StatusOK).JSON(t, &list)
	if len(list.Items) != 0 {
		t.Errorf("bob sees ana's files: %+v", list)
	}
	h.json("ana", http.MethodGet, "/api/me/home-files/"+f.Id, "", http.StatusOK)
	h.json("bob", http.MethodGet, "/api/me/home-files/"+f.Id, "", http.StatusNotFound)
	h.json("ana", http.MethodPatch, "/api/me/home-files/"+f.Id, `{"content":"export X=2"}`, http.StatusOK).JSON(t, &f)
	if f.Content != "export X=2" || f.Mode != "0600" {
		t.Errorf("patched = %+v", f)
	}
	h.json("ana", http.MethodPatch, "/api/me/home-files/"+f.Id, `{"mode":"4755"}`, http.StatusBadRequest)
	h.json("ana", http.MethodPatch, "/api/me/home-files/"+f.Id, `[]`, http.StatusBadRequest)
	h.json("bob", http.MethodPatch, "/api/me/home-files/"+f.Id, `{}`, http.StatusNotFound)
	// Writes need a browser session.
	h.do("ana", http.MethodDelete, "/api/me/home-files/"+f.Id, "", nil, http.StatusForbidden, "X-Test-Scope", "vm_control")
	h.json("ana", http.MethodDelete, "/api/me/home-files/"+f.Id, "", http.StatusNoContent)
	h.json("ana", http.MethodDelete, "/api/me/home-files/"+f.Id, "", http.StatusNotFound)
	big := strings.Repeat("x", 64<<10)
	for i := range 4 {
		h.json("ana", http.MethodPost, "/api/me/home-files", `{"path":"f`+strings.Repeat("x", i)+`","content":"`+big+`"}`, http.StatusCreated)
	}
	if c := code(t, h.json("ana", http.MethodPost, "/api/me/home-files", `{"path":"g","content":"y"}`, http.StatusConflict)); c != "too_many_files" {
		t.Errorf("code = %s", c)
	}
}

func makeTar(t *testing.T) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	_ = tw.WriteHeader(&tar.Header{Name: ".bashrc", Typeflag: tar.TypeReg, Mode: 0o644, Size: 1})
	_, _ = tw.Write([]byte("x"))
	_ = tw.Close()
	return buf.Bytes()
}

func TestHomeArchivesAPI(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	data := makeTar(t)
	var a gen.HomeArchive
	h.do("ana", http.MethodPost, "/api/me/home-archives?name=dots.tar", "application/x-tar", data, http.StatusCreated).JSON(t, &a)
	if a.Name != "dots.tar" || a.Format != gen.HomeArchiveFormatTar || a.SizeBytes != int64(len(data)) {
		t.Errorf("archive = %+v", a)
	}
	h.do("ana", http.MethodPost, "/api/me/home-archives?name=dots.tar", "text/plain", data, http.StatusUnsupportedMediaType)
	h.do("ana", http.MethodPost, "/api/me/home-archives", "application/octet-stream", data, http.StatusBadRequest)
	h.do("ana", http.MethodPost, "/api/me/home-archives?name=x", "application/octet-stream", []byte("nope"), http.StatusBadRequest)
	h.do("ana", http.MethodPost, "/api/me/home-archives?name=x", "application/octet-stream",
		bytes.Repeat([]byte{0}, 50<<20+1), http.StatusRequestEntityTooLarge)
	var list gen.HomeArchiveList
	h.json("ana", http.MethodGet, "/api/me/home-archives", "", http.StatusOK).JSON(t, &list)
	if len(list.Items) != 1 || list.UsedBytes != int64(len(data)) || list.LimitBytes != 200<<20 || list.ArchiveLimitBytes != 50<<20 {
		t.Errorf("list = %+v", list)
	}
	h.json("bob", http.MethodDelete, "/api/me/home-archives/"+a.Id, "", http.StatusNotFound)
	h.json("ana", http.MethodDelete, "/api/me/home-archives/"+a.Id, "", http.StatusNoContent)
}

// TestHomeFilesAPIFaults: a full user's archives are a conflict, and
// what the store fails is a 500.
func TestHomeFilesAPIFaults(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	// Fill ana's archives as far as the count goes.
	for i := range 100 {
		if _, err := h.st.DB().Exec(`INSERT INTO home_archives (id, user_id, name, format, size_bytes, sha256, uploaded_at)
			VALUES (?, 'u-ana', 'a.tar', 'tar', 1, 'x', ?)`, "a"+strconv.Itoa(i), time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	if c := code(t, h.do("ana", http.MethodPost, "/api/me/home-archives?name=b.tar", "application/x-tar", makeTar(t),
		http.StatusConflict)); c != "archives_full" {
		t.Errorf("full = %s", c)
	}
	if _, err := h.st.DB().Exec(`DROP TABLE home_files`); err != nil {
		t.Fatal(err)
	}
	if _, err := h.st.DB().Exec(`DROP TABLE home_archives`); err != nil {
		t.Fatal(err)
	}
	h.json("ana", http.MethodGet, "/api/me/home-files", "", http.StatusInternalServerError)
	h.json("ana", http.MethodGet, "/api/me/home-archives", "", http.StatusInternalServerError)
}
