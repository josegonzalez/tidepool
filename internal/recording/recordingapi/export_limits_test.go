package recordingapi_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/recording/bundle"
	"github.com/josegonzalez/tidepool/internal/recording/recordingapi"
)

// blockedWriter is a response whose first body write waits until
// release is closed, after saying so on entered.
type blockedWriter struct {
	header  http.Header
	entered chan struct{}
	release chan struct{}
	once    sync.Once
	code    int
}

func newBlockedWriter() *blockedWriter {
	return &blockedWriter{header: http.Header{}, entered: make(chan struct{}), release: make(chan struct{})}
}

func (b *blockedWriter) Header() http.Header { return b.header }

func (b *blockedWriter) WriteHeader(code int) { b.code = code }

func (b *blockedWriter) Write(p []byte) (int, error) {
	b.once.Do(func() {
		close(b.entered)
		<-b.release
	})
	return len(p), nil
}

// startBlocked starts an export by user that blocks on its first write,
// and returns its writer, once it blocks, and a channel closed when it
// ends.
func startBlocked(t *testing.T, h *harness, ctx context.Context, user string) (*blockedWriter, chan struct{}) {
	t.Helper()
	w := newBlockedWriter()
	done := make(chan struct{})
	req := httptest.NewRequestWithContext(ctx, http.MethodGet, "/api/recordings/r-s1/export", http.NoBody)
	req.Header.Set("X-Test-User", user)
	go func() {
		defer close(done)
		// An export that fails aborts its response.
		defer func() { _ = recover() }()
		h.h.ServeHTTP(w, req)
	}()
	select {
	case <-w.entered:
	case <-done:
		t.Fatalf("%s's export ended with %d before writing", user, w.code)
	}
	return w, done
}

func TestExportLimits(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.session("s1", bob, "vm-b", "local")
	h.fixHash("s1")
	ctx := context.Background()
	var running []*blockedWriter
	var ended []chan struct{}
	start := func(user string) {
		w, done := startBlocked(t, h, ctx, user)
		running, ended = append(running, w), append(ended, done)
	}
	refused := func(user string) {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "/api/recordings/r-s1/export", http.NoBody)
		req.Header.Set("X-Test-User", user)
		w := httptest.NewRecorder()
		h.h.ServeHTTP(w, req)
		if w.Code != http.StatusTooManyRequests || w.Header().Get("Retry-After") == "" {
			t.Errorf("%s's export past the limit = %d %q", user, w.Code, w.Header().Get("Retry-After"))
		}
	}
	// Two at once for a user.
	start(bob)
	start(bob)
	refused(bob)
	// Eight at once in all.
	for i := range recordingapi.MaxExports - recordingapi.MaxUserExports {
		u := "u-x" + strconv.Itoa(i)
		h.exportAll[u] = true
		start(u)
	}
	h.exportAll["u-last"] = true
	refused("u-last")
	for _, w := range running {
		close(w.release)
	}
	for _, d := range ended {
		<-d
	}
	// Once they end there is room again.
	if resp := h.do(bob, "/api/recordings/r-s1/export"); resp.StatusCode != http.StatusOK {
		t.Errorf("an export after the others ended = %d", resp.StatusCode)
	}
}

// TestExportEndsWithItsRequest ends an export whose request ends (its
// user signed out, was disabled or its token revoked): it stops, and
// the failure is audited.
func TestExportEndsWithItsRequest(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.session("s1", bob, "vm-b", "local")
	h.fixHash("s1")
	ctx, cancel := context.WithCancel(context.Background())
	w, done := startBlocked(t, h, ctx, bob)
	cancel()
	close(w.release)
	<-done
	h.rec.Flush()
	var n int
	if err := h.st.ReadDB().QueryRow(`SELECT count(*) FROM audit_events WHERE action = 'recording.export' AND outcome = 'failure'`).
		Scan(&n); err != nil || n != 1 {
		t.Errorf("%d failed export entries, %v", n, err)
	}
}

func TestExportRefusals(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.session("s1", bob, "vm-b", "local")
	h.fixHash("s1")
	// HEAD reads nothing and is refused.
	req := httptest.NewRequest(http.MethodHead, "/api/recordings/r-s1/export", http.NoBody)
	req.Header.Set("X-Test-User", bob)
	w := httptest.NewRecorder()
	h.h.ServeHTTP(w, req)
	if w.Code != http.StatusMethodNotAllowed || w.Header().Get("Allow") != http.MethodGet {
		t.Errorf("HEAD = %d %q", w.Code, w.Header().Get("Allow"))
	}
	// A host's session: recordings.export all exports it, but never
	// through a token limited to servers.
	h.session("s2", bob, "host-1", "local")
	h.fixHash("s2")
	h.exec(`UPDATE sessions SET target_kind = 'host' WHERE id = 's2'`)
	h.exportAll[cat] = true
	if resp := h.do(cat, "/api/recordings/r-s2/export"); resp.StatusCode != http.StatusOK {
		t.Errorf("a host session's export = %d", resp.StatusCode)
	}
	for _, servers := range []string{"vm-b", "host-1"} {
		if resp := h.do(cat, "/api/recordings/r-s2/export", "X-Test-Servers", servers); resp.StatusCode != http.StatusNotFound {
			t.Errorf("a host session's export by a token limited to %s = %d", servers, resp.StatusCode)
		}
	}
}

// TestExportAuditView checks what a bundle's audit holds: the session's
// own entries, without who acted from where, for the session's user;
// every entry, whole, for admins.
func TestExportAuditView(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.session("s1", bob, "vm-b", "local")
	h.fixHash("s1")
	h.exec(`INSERT INTO audit_events (at, actor_kind, actor_id, actor_name, token_id, client_ip, request_id, action, outcome,
		target_type, target_id, details) VALUES
		(?, 'user', 'u-bob', 'bob', 'tok1', '192.0.2.9', 'req1', 'session.start', 'success', 'vm', 'vm-b', json_object('session', 's1')),
		(?, 'user', 'u-ana', 'ana', NULL, '192.0.2.8', 'req2', 'session.watch', 'success', 'vm', 'vm-b', json_object('session', 's1'))`,
		start, start)
	audit := func(user string) string {
		t.Helper()
		resp := h.do(user, "/api/recordings/r-s1/export")
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s's export = %d: %s", user, resp.StatusCode, resp.Body)
		}
		return string(files(t, resp.Body)[bundle.AuditName])
	}
	got := audit(bob)
	if strings.Count(got, "\n") != 1 || !strings.Contains(got, `"action":"session.start"`) ||
		strings.Contains(got, "192.0.2.9") || strings.Contains(got, "tok1") || strings.Contains(got, "req1") {
		t.Errorf("the session user's audit.jsonl = %s", got)
	}
	// Who exports all recordings sees every entry, whole, but silent
	// watches, which are for admins.
	h.exportAll[cat] = true
	got = audit(cat)
	if strings.Contains(got, "session.watch") || !strings.Contains(got, "192.0.2.9") || !strings.Contains(got, `"action":"recording.export"`) {
		t.Errorf("the export-all user's audit.jsonl = %s", got)
	}
	got = audit(ada)
	// The session user's and the export-all user's exports are listed
	// too.
	if strings.Count(got, "\n") != 4 || !strings.Contains(got, `"action":"session.watch"`) || !strings.Contains(got, "192.0.2.9") ||
		!strings.Contains(got, "tok1") || !strings.Contains(got, "req1") {
		t.Errorf("the admin's audit.jsonl = %s", got)
	}
}

// TestHeldDatesLookUnheld checks that a held recording looks to the
// session's user like one that isn't held: the same deletion dates.
func TestHeldDatesLookUnheld(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.session("s1", bob, "vm-b", "archived")
	h.session("s2", bob, "vm-b", "archived")
	h.exec(`UPDATE recordings SET archive_ref = 's3:x/' || id, archive_retention = 86400, local_path = NULL`)
	h.exec(`UPDATE recordings SET legal_hold = 1, legal_hold_reason = 'case', legal_hold_at = ? WHERE id = 'r-s1'`, start)
	get := func(user, id string) gen.Session {
		t.Helper()
		var out gen.Session
		h.do(user, "/api/sessions/"+id).JSON(t, &out)
		return out
	}
	held, unheld := get(bob, "s1"), get(bob, "s2")
	if held.Recording.DeleteAt == nil || unheld.Recording.DeleteAt == nil || !held.Recording.DeleteAt.Equal(*unheld.Recording.DeleteAt) ||
		held.Recording.LegalHold != nil {
		t.Errorf("held %+v, unheld %+v", held.Recording, unheld.Recording)
	}
	// An admin sees the hold, and no deletion date.
	if admin := get(ada, "s1"); admin.Recording.LegalHold == nil || admin.Recording.DeleteAt != nil {
		t.Errorf("the admin's view = %+v", admin.Recording)
	}
}
