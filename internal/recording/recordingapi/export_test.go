package recordingapi_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"golang.org/x/crypto/ssh"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/recording/bundle"
	"github.com/josegonzalez/tidepool/internal/recording/recordingapi"
)

// fixHash stores the real SHA-256 of a session's recording, which
// session leaves made up.
func (h *harness) fixHash(id string) []byte {
	h.t.Helper()
	body, err := os.ReadFile(filepath.Join(h.dir, "recordings", "r-"+id+".cast"))
	if err != nil {
		h.t.Fatal(err)
	}
	sum := sha256.Sum256(body)
	h.exec(`UPDATE recordings SET sha256 = ? WHERE id = ?`, hex.EncodeToString(sum[:]), "r-"+id)
	return body
}

// files reads a bundle's files.
func files(t *testing.T, data []byte) map[string][]byte {
	t.Helper()
	gz, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	tr := tar.NewReader(gz)
	out := map[string][]byte{}
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return out
		}
		if err != nil {
			t.Fatal(err)
		}
		out[hdr.Name], _ = io.ReadAll(tr)
	}
}

func TestExportBundle(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.session("s1", bob, "vm-b", "local")
	body := h.fixHash("s1")
	if _, _, err := h.svc.PlaceHold(context.Background(), "r-s1", "case 4411", ada); err != nil {
		t.Fatal(err)
	}
	resp := h.do(bob, "/api/recordings/r-s1/export")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("export = %d: %s", resp.StatusCode, resp.Body)
	}
	if cd := resp.Header.Get("Content-Disposition"); cd != `attachment; filename="r-s1.tidepool-export.tar.gz"` {
		t.Errorf("Content-Disposition = %q", cd)
	}
	v, err := bundle.Verify(bytes.NewReader(resp.Body))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(v.Key.Marshal(), h.signer.PublicKey().Marshal()) || v.Manifest.RecordingID != "r-s1" ||
		v.Manifest.SessionID != "s1" || v.Manifest.Installation != "https://tidepool.example.com" || !v.Manifest.CreatedAt.Equal(start) {
		t.Errorf("manifest = %+v", v.Manifest)
	}
	f := files(t, resp.Body)
	if !bytes.Equal(f[bundle.CastName], body) {
		t.Error("the bundle's recording isn't the recording")
	}
	var meta struct {
		Session    gen.Session `json:"session"`
		ExportedBy struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		} `json:"exported_by"`
		Truncated bool `json:"audit_truncated"`
	}
	if err := json.Unmarshal(f[bundle.SessionName], &meta); err != nil {
		t.Fatal(err)
	}
	// The session's user sees no hold, and only the session's own
	// entries, of which there are none.
	if meta.Session.Id != "s1" || meta.Session.Recording == nil || meta.Session.Recording.LegalHold != nil ||
		meta.ExportedBy.ID != bob || meta.ExportedBy.Name != "bob" || meta.Truncated {
		t.Errorf("session.json = %s", f[bundle.SessionName])
	}
	if len(f[bundle.AuditName]) != 0 {
		t.Errorf("audit.jsonl = %s", f[bundle.AuditName])
	}
	// The export is audited, and the next bundle lists it.
	var n int
	if err := h.st.ReadDB().QueryRow(`SELECT count(*) FROM audit_events WHERE action = 'recording.export' AND actor_id = ?
		AND json_extract(details, '$.manifest_sha256') = ?`, bob, sha(f[bundle.ManifestName])).Scan(&n); err != nil || n != 1 {
		t.Errorf("%d export entries, %v", n, err)
	}
	// An admin sees the hold, and every entry: the hold and the export.
	resp = h.do(ada, "/api/recordings/r-s1/export")
	f = files(t, resp.Body)
	if lines := strings.Split(strings.TrimSpace(string(f[bundle.AuditName])), "\n"); len(lines) != 2 ||
		!strings.Contains(lines[0], `"action":"recording.hold"`) {
		t.Errorf("the second bundle's audit = %v", lines)
	}
	if err := json.Unmarshal(f[bundle.SessionName], &meta); err != nil || meta.Session.Recording.LegalHold == nil {
		t.Errorf("the admin's session.json = %s, %v", f[bundle.SessionName], err)
	}

	// The key is published.
	var key gen.RecordingSigningKey
	h.do(cat, "/api/recordings/export-key").JSON(t, &key)
	if key.PublicKey != v.Manifest.Signer.PublicKey || key.Fingerprint != v.Manifest.Signer.Fingerprint ||
		key.Namespace != bundle.Namespace || !strings.HasPrefix(key.AllowedSigners, `tidepool namespaces="tidepool-recording-export" ssh-ed25519 `) {
		t.Errorf("export key = %+v", key)
	}
}

func sha(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func TestExportAccess(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.session("s1", bob, "vm-b", "local")
	h.fixHash("s1")
	h.session("s2", bob, "vm-b", "recording")
	h.session("s3", bob, "vm-b", "deleted")
	h.session("s4", bob, "vm-b", "archived")
	h.exec(`UPDATE recordings SET archive_ref = 'script:x/r-s4.cast', local_path = NULL WHERE id = 'r-s4'`)
	h.session("s5", bob, "vm-b", "local")

	for _, tc := range []struct {
		user, path string
		headers    []string
		status     int
		code       string
	}{
		{cat, "/api/recordings/r-s1/export", nil, http.StatusNotFound, "not_found"},
		{bob, "/api/recordings/nope/export", nil, http.StatusNotFound, "not_found"},
		{bob, "/api/recordings/r-s2/export", nil, http.StatusConflict, "conflict"},
		{bob, "/api/recordings/r-s3/export", nil, http.StatusConflict, "recording_deleted"},
		{bob, "/api/recordings/r-s4/export", nil, http.StatusConflict, "archive_unavailable"},
		{bob, "/api/recordings/r-s1/export", []string{"X-Test-Scope", "read"}, http.StatusOK, ""},
	} {
		resp := h.do(tc.user, tc.path, tc.headers...)
		if resp.StatusCode != tc.status || (tc.code != "" && errorCode(t, resp) != tc.code) {
			t.Errorf("%s %s = %d: %s", tc.user, tc.path, resp.StatusCode, resp.Body)
		}
	}
	// recordings.export all exports any recording, but not past a token
	// limited to other servers.
	h.exportAll[cat] = true
	if resp := h.do(cat, "/api/recordings/r-s1/export"); resp.StatusCode != http.StatusOK {
		t.Errorf("cat with recordings.export all = %d", resp.StatusCode)
	}
	if resp := h.do(cat, "/api/recordings/r-s1/export", "X-Test-Servers", "vm-c"); resp.StatusCode != http.StatusNotFound {
		t.Errorf("cat's token limited to vm-c = %d", resp.StatusCode)
	}
	h.permsErr = errors.New("broken")
	if resp := h.do(cat, "/api/recordings/r-s1/export"); resp.StatusCode != http.StatusInternalServerError {
		t.Errorf("a failing permissions read = %d", resp.StatusCode)
	}
}

func TestExportFromTheArchive(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.session("s1", bob, "vm-b", "local")
	body := h.fixHash("s1")
	ref := "recordings/r-s1.cast"
	h.s3.Put(ref, body)
	h.exec(`UPDATE recordings SET state = 'archived', archive_ref = ?, local_path = NULL WHERE id = 'r-s1'`, "s3:"+ref)
	resp := h.do(bob, "/api/recordings/r-s1/export")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("export = %d: %s", resp.StatusCode, resp.Body)
	}
	if _, err := bundle.Verify(bytes.NewReader(resp.Body)); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(files(t, resp.Body)[bundle.CastName], body) {
		t.Error("the bundle's recording isn't the archived copy")
	}
}

// TestExportMismatch serves an export whose recording doesn't match its
// SHA-256: the response ends early, and the failure is audited.
func TestExportMismatch(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.session("s1", bob, "vm-b", "local")
	srv := httptest.NewServer(h.h)
	t.Cleanup(srv.Close)
	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/api/recordings/r-s1/export", http.NoBody)
	req.Header.Set("X-Test-User", bob)
	// The response ends early: before or after its status, as the
	// bundle's start may not have reached the client.
	if resp, err := srv.Client().Do(req); err == nil {
		data, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if err == nil {
			if _, verr := bundle.Verify(bytes.NewReader(data)); verr == nil {
				t.Fatal("a mismatched recording made a valid bundle")
			}
		}
	}
	h.rec.Flush()
	var n int
	if err := h.st.ReadDB().QueryRow(`SELECT count(*) FROM audit_events WHERE action = 'recording.export' AND outcome = 'failure'
		AND error_code = 'export_failed'`).Scan(&n); err != nil || n != 1 {
		t.Errorf("%d failed export entries, %v", n, err)
	}
}

// TestExportDefaults mounts the routes with only what is required: a
// recording's bundle names no installation, and only those who see it
// export it.
func TestExportDefaults(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.session("s1", bob, "vm-b", "local")
	h.fixHash("s1")
	r := chi.NewRouter()
	r.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			p := &auth.Principal{User: auth.User{ID: req.Header.Get("X-Test-User")}, Role: auth.RoleDeveloper, Method: auth.MethodSession}
			next.ServeHTTP(w, req.WithContext(auth.WithPrincipal(req.Context(), p)))
		})
	})
	recordingapi.MountStreams(recordingapi.StreamOptions{Service: h.svc, Signer: func() ssh.Signer { return h.signer }})(r)
	for user, status := range map[string]int{bob: http.StatusOK, cat: http.StatusNotFound} {
		req := httptest.NewRequest(http.MethodGet, "/api/recordings/r-s1/export", http.NoBody)
		req.Header.Set("X-Test-User", user)
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		if w.Code != status {
			t.Fatalf("%s's export = %d: %s", user, w.Code, w.Body)
		}
		if status != http.StatusOK {
			continue
		}
		v, err := bundle.Verify(w.Body)
		if err != nil || v.Manifest.Installation != "" {
			t.Errorf("bundle = %+v, %v", v.Manifest, err)
		}
	}
}
