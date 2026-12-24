package ui

import (
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/objstore/objstoretest"
	"github.com/josegonzalez/tidepool/internal/recording"
	"github.com/josegonzalez/tidepool/internal/vms/vmstest"
)

// archive moves a session's recording to a fake archive, its local copy
// gone, and returns the store.
func (s *vmSite) archive(id string) *objstoretest.Fake {
	s.t.Helper()
	f := objstoretest.New(s.t, s.Clock.Now)
	s.ObjectStorage(f.Config(), "tp")
	rel := filepath.Join(recording.Dir, id+".cast")
	body, err := os.ReadFile(filepath.Join(s.dataDir, rel))
	if err != nil {
		s.t.Fatal(err)
	}
	f.Put("tp/"+rel, body)
	if err := os.Remove(filepath.Join(s.dataDir, rel)); err != nil {
		s.t.Fatal(err)
	}
	if _, err := s.Store.DB().Exec(`UPDATE recordings SET state = 'archived', archive_ref = 's3:tp/' || local_path, local_path = NULL,
		size_bytes = ?, archived_at = ?, archive_retention = ? WHERE session_id = ?`, len(body), vmstest.Start.Add(time.Hour),
		int64(365*24*3600), id); err != nil {
		s.t.Fatal(err)
	}
	return f
}

func TestSessionArchiveCard(t *testing.T) {
	t.Parallel()
	s := newVMSite(t)
	v := s.create("bob", "brave-otter")
	s.addSession("s1", vmstest.Bob, v.ID, time.Minute, recording.StateLocal, false)
	s.addSession("s2", vmstest.Bob, v.ID, time.Minute, recording.StateLocal, false)
	s.addSession("s3", vmstest.Bob, v.ID, time.Second, "", false)

	// A recording not archived yet says so.
	w := s.send(http.MethodGet, "/sessions/s2", nil)
	expectPage(t, w, http.StatusOK, `data-archive-state="local"`, "not archived yet")
	lacks(t, w, `id="session-fetch"`)

	s.archive("s1")
	w = s.send(http.MethodGet, "/sessions/s1", nil)
	expectPage(t, w, http.StatusOK, `data-archive-state="archived"`, "in the archive only", "Fetch it back",
		`id="session-fetch"`, `hx-post="/sessions/s1/rehydrate"`, "data-archive-delete-at", "data-archive-retention",
		"archived copy 1y, from the session's end")
	lacks(t, w, "asciinema-player.min", "Download .cast")

	// Without JavaScript the form posts and comes back to the page.
	w = s.send(http.MethodPost, "/sessions/s1/rehydrate", nil)
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/sessions/s1" {
		t.Fatalf("plain post = %d %q", w.Code, w.Header().Get("Location"))
	}
	w = s.send(http.MethodPost, "/sessions/s1/rehydrate", nil, "HX-Request", "true")
	expectPage(t, w, http.StatusOK, `data-fetch-state="queued"`, `hx-trigger="every 1s"`, "Waiting to fetch")
	expectPage(t, s.send(http.MethodGet, "/sessions/s1", nil), http.StatusOK, `data-fetch-state="queued"`)

	var job string
	if err := s.Store.ReadDB().QueryRow(`SELECT id FROM jobs WHERE kind = ? AND state = 'pending'`, recording.KindRehydrate).
		Scan(&job); err != nil {
		t.Fatal(err)
	}
	j, err := s.Queue.Get(s.Ctx, job)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.sessions.RunJob(s.Ctx, j); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Store.DB().Exec(`UPDATE jobs SET state = 'succeeded' WHERE id = ?`, job); err != nil {
		t.Fatal(err)
	}
	// The next poll reloads the page, which plays it.
	w = s.send(http.MethodGet, "/sessions/s1/rehydrate", nil, "HX-Request", "true")
	expectPage(t, w, http.StatusOK, "Reloading")
	if w.Header().Get("HX-Refresh") != "true" {
		t.Error("no HX-Refresh once the copy landed")
	}
	expectPage(t, s.send(http.MethodGet, "/sessions/s1", nil), http.StatusOK, "fetched back from the archive",
		"data-archive-local-until", "asciinema-player.min", "Download .cast")

	// A failed fetch says why and offers to try again.
	s.addSession("s4", vmstest.Bob, v.ID, time.Minute, recording.StateLocal, false)
	f := s.archive("s4")
	f.Put("tp/"+filepath.Join(recording.Dir, "s4.cast"), []byte("short"))
	s.send(http.MethodPost, "/sessions/s4/rehydrate", nil, "HX-Request", "true")
	if err := s.Store.ReadDB().QueryRow(`SELECT id FROM jobs WHERE kind = ? AND state = 'pending'`, recording.KindRehydrate).
		Scan(&job); err != nil {
		t.Fatal(err)
	}
	j, _ = s.Queue.Get(s.Ctx, job)
	if err := s.sessions.RunJob(s.Ctx, j); err == nil {
		t.Fatal("a mismatched fetch succeeded")
	}
	if _, err := s.Store.DB().Exec(`UPDATE jobs SET state = 'failed' WHERE id = ?`, job); err != nil {
		t.Fatal(err)
	}
	expectPage(t, s.send(http.MethodGet, "/sessions/s4/rehydrate", nil, "HX-Request", "true"), http.StatusOK,
		`data-fetch-state="failed"`, "doesn&#39;t match", "Try again", `name="retry" value="1"`)
	// Posting without retry reports the failure; with it, starts again.
	expectPage(t, s.send(http.MethodPost, "/sessions/s4/rehydrate", nil, "HX-Request", "true"), http.StatusOK,
		`data-fetch-state="failed"`)
	expectPage(t, s.send(http.MethodPost, "/sessions/s4/rehydrate", url.Values{"retry": {"1"}}, "HX-Request", "true"),
		http.StatusOK, `data-fetch-state="queued"`)

	// A recording in an archive backend that isn't configured says so,
	// with no button.
	s.addSession("s6", vmstest.Bob, v.ID, time.Minute, recording.StateLocal, false)
	s.archive("s6")
	if _, err := s.Store.DB().Exec(`UPDATE recordings SET archive_ref = 'script:x/s6.cast' WHERE session_id = 's6'`); err != nil {
		t.Fatal(err)
	}
	w = s.send(http.MethodGet, "/sessions/s6", nil)
	expectPage(t, w, http.StatusOK, "data-archive-unavailable")
	lacks(t, w, `id="session-fetch"`)
	expectPage(t, s.send(http.MethodPost, "/sessions/s6/rehydrate", nil, "HX-Request", "true"), http.StatusOK,
		"data-archive-unavailable")

	// A deleted recording says when; a session without a recording, or
	// that isn't the caller's, has no card to fetch.
	if _, err := s.Store.DB().Exec(`UPDATE recordings SET state = 'deleted', deleted_at = ?, local_path = NULL WHERE session_id = 's2'`,
		vmstest.Start); err != nil {
		t.Fatal(err)
	}
	expectPage(t, s.send(http.MethodGet, "/sessions/s2", nil), http.StatusOK, `data-archive-state="deleted"`, "deleted on")
	expectPage(t, s.send(http.MethodPost, "/sessions/s2/rehydrate", nil, "HX-Request", "true"), http.StatusOK,
		`data-archive-state="deleted"`)
	if w := s.send(http.MethodGet, "/sessions/s3/rehydrate", nil); w.Code != http.StatusNotFound {
		t.Errorf("a session without a recording = %d", w.Code)
	}
	if w := s.send(http.MethodGet, "/sessions/nope/rehydrate", nil); w.Code != http.StatusNotFound {
		t.Errorf("a missing session = %d", w.Code)
	}
	s.addSession("s5", vmstest.Bob, v.ID, 0, recording.StateRecording, false)
	if w := s.send(http.MethodGet, "/sessions/s5/rehydrate", nil); w.Code != http.StatusConflict {
		t.Errorf("a running recording = %d", w.Code)
	}
	// A broken store fails the fragment.
	if _, err := s.Store.DB().Exec(`DROP TABLE recordings`); err != nil {
		t.Fatal(err)
	}
	if w := s.send(http.MethodGet, "/sessions/s1/rehydrate", nil); w.Code != http.StatusInternalServerError {
		t.Errorf("a broken store = %d", w.Code)
	}
}

func TestNeedsAttentionRecordings(t *testing.T) {
	t.Parallel()
	s := newVMSite(t)
	// The default s3 backend without object storage archives nothing.
	expectPage(t, s.send(http.MethodGet, "/admin/needs-attention", nil, "X-Test-User", "ada"), http.StatusOK,
		"data-archive-unconfigured")

	f := objstoretest.New(t, s.Clock.Now)
	s.ObjectStorage(f.Config(), "tp")
	s.mu.Lock()
	s.free = 300 << 20
	s.mu.Unlock()
	s.sessions.CheckDisk(s.Ctx)
	v := s.create("bob", "brave-otter")
	s.addSession("s1", vmstest.Bob, v.ID, time.Minute, recording.StateLocal, false)
	if _, err := s.Store.DB().Exec(`UPDATE recordings SET archive_error = 'the store is down', archive_failed_at = ?`,
		vmstest.Start); err != nil {
		t.Fatal(err)
	}
	w := s.send(http.MethodGet, "/admin/needs-attention", nil, "X-Test-User", "ada")
	expectPage(t, w, http.StatusOK, "data-disk-low", "300 MiB free", "5 GiB reserve", "Running recorded sessions are ending",
		`data-archive-failure="s1"`, "the store is down")
	lacks(t, w, "data-archive-unconfigured")

	// An archived recording in a backend that isn't configured is listed.
	if _, err := s.Store.DB().Exec(`UPDATE recordings SET state = 'archived', archive_ref = 'script:x/s1.cast', archived_at = ?`,
		vmstest.Start); err != nil {
		t.Fatal(err)
	}
	expectPage(t, s.send(http.MethodGet, "/admin/needs-attention", nil, "X-Test-User", "ada"), http.StatusOK,
		`data-archive-stranded-row="s1"`, "archive.backend is s3")
	if _, err := s.Store.DB().Exec(`ALTER TABLE recordings RENAME TO gone`); err != nil {
		t.Fatal(err)
	}
	if w := s.send(http.MethodGet, "/admin/needs-attention", nil, "X-Test-User", "ada"); w.Code != http.StatusInternalServerError {
		t.Errorf("a broken store = %d", w.Code)
	}
}

func TestFetchOfDetail(t *testing.T) {
	t.Parallel()
	st := recording.RehydrateStatus{State: recording.RehydrateFailed, Error: "public", Detail: "whole"}
	if f := fetchOf(st, true); f.Error != "whole" {
		t.Errorf("admin sees %q", f.Error)
	}
	if f := fetchOf(st, false); f.Error != "public" {
		t.Errorf("developer sees %q", f.Error)
	}
}
