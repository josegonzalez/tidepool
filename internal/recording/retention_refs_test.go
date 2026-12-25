package recording

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/jobs"
	"github.com/josegonzalez/tidepool/internal/recording/archive"
)

// archived adds a recording and archives it, its local copy deleted, and
// returns its id.
func (e *archiveEnv) archived(id, body string, ret Retention) string {
	e.t.Helper()
	rid := e.add(id, e.clock.Now(), body, ret)
	if err := e.svc.archiveOne(e.ctx, e.get(rid)); err != nil {
		e.t.Fatal(err)
	}
	rel := e.get(rid).LocalPath
	e.exec(`UPDATE recordings SET local_path = NULL WHERE id = ?`, rid)
	if err := os.Remove(filepath.Join(e.dir, rel)); err != nil {
		e.t.Fatal(err)
	}
	return rid
}

// writeStoreScript writes an archive script keeping objects in a folder,
// failing every call for refs under fail/ with stderr, and returns it.
func writeStoreScript(t *testing.T) (path, store string) {
	t.Helper()
	store = t.TempDir()
	path = filepath.Join(t.TempDir(), "archive.sh")
	body := "#!/bin/sh\nset -eu\ncase \"$2\" in */fail/*) echo 'secret bucket name' >&2; exit 4;; esac\n" +
		"case \"$1\" in\nput) mkdir -p \"" + store + "/$(dirname \"$2\")\"; cp \"$3\" \"" + store + "/$2\";;\n" +
		"get) cp \"" + store + "/$2\" \"$3\";;\ndelete) rm -f \"" + store + "/$2\";;\nesac\n"
	if err := os.WriteFile(path, []byte(body), 0o700); err != nil { //nolint:gosec // G306: the script must run
		t.Fatal(err)
	}
	return path, store
}

// A changed prefix doesn't lose archived copies: the stored ref names
// the whole key.
func TestArchiveRefSurvivesPrefixChange(t *testing.T) {
	t.Parallel()
	e := newArchiveEnv(t)
	rid := e.archived("s1", "x\n", Retention{Archive: day})
	ref := e.get(rid).ArchiveRef
	if ref != "s3:tp/"+localPath(rid, e.clock.Now().Add(-time.Minute)) {
		t.Fatalf("ref %q", ref)
	}
	e.setConfig(func(c *config.Config) { c.Storage.ObjectStorage.Prefix = "tp2" })
	rc, err := e.svc.OpenContent(e.ctx, e.get(rid))
	if err != nil {
		t.Fatal(err)
	}
	if b, err := io.ReadAll(rc); err != nil || string(b) != "x\n" {
		t.Errorf("read after a prefix change = %q, %v", b, err)
	}
	_ = rc.Close()
	e.clock.Advance(2 * day)
	e.sweep()
	if err := e.run(KindArchiveDelete); err != nil {
		t.Fatal(err)
	}
	if r := e.get(rid); r.State != StateDeleted || len(e.s3.Keys("")) != 0 {
		t.Errorf("after the deletion: %s, keys %v", r.State, e.s3.Keys(""))
	}
}

// A recording in a backend that isn't configured is refused, waits, is
// never marked deleted, and is listed for admins.
func TestArchiveInAnotherBackend(t *testing.T) {
	t.Parallel()
	e := newArchiveEnv(t)
	rid := e.archived("s1", "x\n", Retention{Archive: day})
	path, _ := writeStoreScript(t)
	e.setConfig(func(c *config.Config) {
		c.Archive = config.Archive{Backend: archive.BackendScript, Script: config.ArchiveScript{Path: path}}
	})
	actor := &audit.Actor{Kind: audit.KindUser, ID: "u1", Name: "bob"}
	if _, err := e.svc.Rehydrate(e.ctx, e.session(rid), actor, false); !errors.Is(err, ErrArchiveUnavailable) ||
		!strings.Contains(err.Error(), "in the s3 archive, and archive.backend is script") {
		t.Errorf("a rehydrate from another backend = %v", err)
	}
	e.clock.Advance(2 * day)
	e.sweep()
	if n := len(e.pending(KindArchiveDelete)); n != 0 {
		t.Errorf("%d deletions queued for another backend's recording", n)
	}
	if err := e.svc.runArchiveDelete(e.ctx, jobs.Job{Payload: []byte(`{"recording_id":"` + rid + `"}`)}); !errors.Is(err, ErrArchiveUnavailable) {
		t.Errorf("a deletion from another backend = %v", err)
	}
	if r := e.get(rid); r.State != StateArchived || len(e.s3.Keys("")) != 1 {
		t.Errorf("after the refused deletion: %s, keys %v", r.State, e.s3.Keys(""))
	}
	list, total, err := e.svc.Stranded(e.ctx)
	if err != nil || total != 1 || len(list) != 1 || list[0].RecordingID != rid || !strings.Contains(list[0].Error, "s3") {
		t.Errorf("Stranded = %+v, %d, %v", list, total, err)
	}
	// None lists every archived recording; back on s3 none is.
	e.setConfig(func(c *config.Config) { c.Archive.Backend = archive.BackendNone })
	if _, total, _ := e.svc.Stranded(e.ctx); total != 1 {
		t.Errorf("%d stranded without a backend, want 1", total)
	}
	e.setConfig(func(c *config.Config) { c.Archive.Backend = archive.BackendS3 })
	if _, total, _ := e.svc.Stranded(e.ctx); total != 0 {
		t.Errorf("%d stranded on its own backend, want 0", total)
	}
	bare := *e.svc
	bare.o.Config = nil
	if list, total, err := bare.Stranded(e.ctx); list != nil || total != 0 || err != nil {
		t.Errorf("Stranded without a configuration = %v %d %v", list, total, err)
	}
	if _, err := e.svc.backendOf("bogus"); err == nil {
		t.Error("backendOf took a bogus ref")
	}
	e.exec(`ALTER TABLE recordings RENAME TO gone`)
	if _, _, err := e.svc.Stranded(e.ctx); err == nil {
		t.Error("Stranded without recordings succeeded")
	}
}

// A local copy whose row let go of it, as a crash or a failed removal
// leaves, is removed by the next sweep.
func TestSweepRemovesUnnamedCopies(t *testing.T) {
	t.Parallel()
	e := newArchiveEnv(t)
	rid := e.add("s1", start, "x\n", Retention{})
	rel := e.get(rid).LocalPath
	e.exec(`UPDATE recordings SET local_path = NULL WHERE id = ?`, rid)
	old := e.clock.Now().Add(-time.Hour)
	if err := os.Chtimes(filepath.Join(e.dir, rel), old, old); err != nil {
		t.Fatal(err)
	}
	kept := e.add("s2", start, "y\n", Retention{})
	if err := os.Chtimes(filepath.Join(e.dir, e.get(kept).LocalPath), old, old); err != nil {
		t.Fatal(err)
	}
	e.sweep()
	if e.exists(rel) {
		t.Error("a copy no row names survived the sweep")
	}
	if !e.exists(e.get(kept).LocalPath) {
		t.Error("the sweep removed a copy its row names")
	}
}

// A recording closed without its size and checksum gets them from its
// file before it is archived, and comes back checked.
func TestArchiveMeasuresUnmeasured(t *testing.T) {
	t.Parallel()
	e := newArchiveEnv(t)
	path, _ := writeStoreScript(t)
	e.setConfig(func(c *config.Config) {
		c.Archive = config.Archive{Backend: archive.BackendScript, Script: config.ArchiveScript{Path: path}}
	})
	rid := e.add("s1", start, "real content\n", Retention{ArchiveAfter: day, Local: 2 * day})
	e.exec(`UPDATE recordings SET size_bytes = NULL, sha256 = NULL WHERE id = ?`, rid)
	e.clock.Advance(day)
	e.sweep()
	if err := e.run(KindArchive); err != nil {
		t.Fatal(err)
	}
	if r := e.get(rid); r.State != StateArchived || r.Size != 13 || r.SHA256 != sum([]byte("real content\n")) {
		t.Fatalf("after archiving: %+v", r)
	}
	e.clock.Advance(2 * day)
	e.sweep()
	if _, err := e.svc.Rehydrate(e.ctx, e.session(rid), nil, false); err != nil {
		t.Fatal(err)
	}
	if err := e.run(KindRehydrate); err != nil {
		t.Fatal(err)
	}
	if r := e.get(rid); r.State != StateRehydrated {
		t.Errorf("state %s", r.State)
	}
	// One whose file can't be read isn't archived.
	gone := e.add("s2", e.clock.Now(), "x\n", Retention{})
	r := e.get(gone)
	e.exec(`UPDATE recordings SET sha256 = NULL WHERE id = ?`, gone)
	if err := os.Remove(filepath.Join(e.dir, r.LocalPath)); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.archiveOne(e.ctx, e.get(gone)); err == nil || !strings.Contains(err.Error(), "checksum") {
		t.Errorf("archiving an unreadable recording = %v", err)
	}
	if r := e.get(gone); r.State != StateLocal || r.ArchiveRef != "" {
		t.Errorf("an unreadable recording was archived: %+v", r)
	}
}

// A rehydrate keeps the whole reserve free, counting a script's copy
// twice, and a script's failure is shown whole to admins only.
func TestRehydrateReserveAndScriptErrors(t *testing.T) {
	t.Parallel()
	e := newArchiveEnv(t)
	path, store := writeStoreScript(t)
	e.setConfig(func(c *config.Config) {
		c.Archive = config.Archive{Backend: archive.BackendScript, Script: config.ArchiveScript{Path: path}}
		c.Retention.Recordings.DiskReserve = 1000
	})
	body := strings.Repeat("x", 99) + "\n"
	rid := e.archived("s1", body, Retention{})
	// Room for one copy but not for the script's two.
	e.svc.disk.free = func(string) (int64, error) { return 1000 + 150, nil }
	if _, err := e.svc.Rehydrate(e.ctx, e.session(rid), nil, false); err != nil {
		t.Fatal(err)
	}
	if err := e.run(KindRehydrate); err == nil || !strings.Contains(err.Error(), "keeping the reserve") {
		t.Errorf("a script fetch without room for two copies = %v", err)
	}
	// Reading the archived copy, as an export does, needs room for the
	// script's one copy.
	e.svc.disk.free = func(string) (int64, error) { return 1000 + 50, nil }
	if _, err := e.svc.OpenContent(e.ctx, e.get(rid)); !errors.Is(err, ErrNoRoom) {
		t.Errorf("OpenContent without room = %v", err)
	}
	e.svc.disk.free = func(string) (int64, error) { return 1000 + 150, nil }
	rc, err := e.svc.OpenContent(e.ctx, e.get(rid))
	if err != nil {
		t.Fatal(err)
	}
	_ = rc.Close()
	e.svc.disk.free = func(string) (int64, error) { return 1000 + 200, nil }
	if _, err := e.svc.Rehydrate(e.ctx, e.session(rid), nil, true); err != nil {
		t.Fatal(err)
	}
	if err := e.run(KindRehydrate); err != nil {
		t.Errorf("a script fetch with room = %v", err)
	}

	// The script's stderr stays with admins.
	failing := e.add("s2", e.clock.Now(), "y\n", Retention{})
	r := e.get(failing)
	e.exec(`UPDATE recordings SET state = 'archived', archive_ref = 'script:recordings/fail/x.cast', local_path = NULL WHERE id = ?`, failing)
	_ = os.Remove(filepath.Join(e.dir, r.LocalPath))
	if _, err := e.svc.Rehydrate(e.ctx, e.session(failing), nil, false); err != nil {
		t.Fatal(err)
	}
	for range rehydrateAttempts {
		_ = e.run(KindRehydrate)
	}
	st := e.svc.RehydrateStatus(e.ctx, e.session(failing))
	if st.State != RehydrateFailed || strings.Contains(st.Error, "secret") || !strings.Contains(st.Detail, "secret bucket name") {
		t.Errorf("status = %+v", st)
	}
	// After FailureKept, asking again starts a new fetch.
	e.clock.Advance(FailureKept)
	if st, err := e.svc.Rehydrate(e.ctx, e.session(failing), nil, false); err != nil || st.State != RehydrateQueued {
		t.Errorf("Rehydrate after the failure was kept = %+v, %v", st, err)
	}
	_ = store
}

// A job that ended without the copy and without an error, as one that
// found nothing to do, shows as failed with a message.
func TestRehydrateEndedWithoutCopy(t *testing.T) {
	t.Parallel()
	e := newArchiveEnv(t)
	rid := e.archived("s1", "x\n", Retention{})
	if _, err := e.svc.Rehydrate(e.ctx, e.session(rid), nil, false); err != nil {
		t.Fatal(err)
	}
	j := e.pending(KindRehydrate)[0]
	e.exec(`UPDATE jobs SET state = 'succeeded' WHERE id = ?`, j.ID)
	if st := e.svc.RehydrateStatus(e.ctx, e.session(rid)); st.State != RehydrateFailed || st.Error == "" {
		t.Errorf("status = %+v", st)
	}
}

// A deletion claims the row before it deletes the archived copy; a hold
// before the claim stops it, one after doesn't.
func TestArchiveDeleteClaim(t *testing.T) {
	t.Parallel()
	e := newArchiveEnv(t)
	held := e.archived("s1", "x\n", Retention{})
	e.exec(`UPDATE recordings SET legal_hold = 1 WHERE id = ?`, held)
	if err := e.svc.runArchiveDelete(e.ctx, jobs.Job{Payload: []byte(`{"recording_id":"` + held + `"}`)}); err != nil {
		t.Fatal(err)
	}
	if r := e.get(held); r.State != StateArchived {
		t.Errorf("a held recording was deleted: %s", r.State)
	}
	claimed := e.archived("s2", "y\n", Retention{})
	e.exec(`UPDATE recordings SET legal_hold = 1, deleting_at = ? WHERE id = ?`, start, claimed)
	if err := e.svc.runArchiveDelete(e.ctx, jobs.Job{Payload: []byte(`{"recording_id":"` + claimed + `"}`)}); err != nil {
		t.Fatal(err)
	}
	if r := e.get(claimed); r.State != StateDeleted {
		t.Errorf("a claimed deletion stopped at a later hold: %s", r.State)
	}
	if n := e.count(`SELECT count(*) FROM recordings WHERE id = ? AND deleting_at IS NOT NULL`, held); n != 0 {
		t.Error("a held recording was claimed")
	}
}

// Failures are listed newest first.
func TestArchiveFailuresNewestFirst(t *testing.T) {
	t.Parallel()
	e := newArchiveEnv(t)
	a := e.add("s1", start, "x\n", Retention{})
	b := e.add("s2", start, "y\n", Retention{})
	e.exec(`UPDATE recordings SET archive_error = 'old', archive_failed_at = ? WHERE id = ?`, start, a)
	e.exec(`UPDATE recordings SET archive_error = 'new', archive_failed_at = ? WHERE id = ?`, start.Add(time.Hour), b)
	list, total, err := e.svc.ArchiveFailures(e.ctx)
	if err != nil || total != 2 || len(list) != 2 || list[0].RecordingID != b {
		t.Errorf("ArchiveFailures = %+v, %d, %v", list, total, err)
	}
}

// A script's copy larger than the recording is refused, and so is
// reading it.
func TestScriptCopyTooLarge(t *testing.T) {
	t.Parallel()
	e := newArchiveEnv(t)
	path, store := writeStoreScript(t)
	e.setConfig(func(c *config.Config) {
		c.Archive = config.Archive{Backend: archive.BackendScript, Script: config.ArchiveScript{Path: path}}
	})
	rid := e.archived("s1", "x\n", Retention{})
	_, key, _ := archive.ParseRef(e.get(rid).ArchiveRef)
	if err := os.WriteFile(filepath.Join(store, key), []byte("much more than that\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Rehydrate(e.ctx, e.session(rid), nil, false); err != nil {
		t.Fatal(err)
	}
	if err := e.run(KindRehydrate); !jobs.IsPermanent(err) || !errors.Is(err, archive.ErrTooLarge) {
		t.Errorf("a fetch of a copy too large = %v", err)
	}
	if _, err := e.svc.OpenContent(e.ctx, e.get(rid)); !errors.Is(err, errMismatch) {
		t.Errorf("OpenContent of a copy too large = %v", err)
	}
	// While a fetch runs its status says so.
	en := e.svc.rehydrates.entry(rid)
	en.mu.Lock()
	en.err = ""
	en.mu.Unlock()
	en.running.Store(true)
	if st := e.svc.RehydrateStatus(e.ctx, e.session(rid)); st.State != RehydrateRunning {
		t.Errorf("status while running = %+v", st)
	}
}

// Store failures while deleting recordings kept without an archive, and
// while measuring one, are reported.
func TestRetentionMoreStoreFailures(t *testing.T) {
	t.Parallel()
	e := newArchiveEnv(t)
	e.setConfig(func(c *config.Config) { c.Archive.Backend = archive.BackendNone })
	rid := e.add("s1", start, "x\n", Retention{Archive: day})
	e.clock.Advance(2 * day)
	if ok, err := e.svc.markDeleted(e.ctx, rid, StateArchived, StateArchived); ok || err != nil {
		t.Errorf("markDeleted of a recording in another state = %v, %v", ok, err)
	}
	if !e.exists(e.get(rid).LocalPath) {
		t.Error("markDeleted in another state removed the copy")
	}
	e.failUpdates()
	if err := e.svc.Sweep(e.ctx); err == nil || !strings.Contains(err.Error(), "kept without an archive") {
		t.Errorf("a sweep whose deletions fail = %v", err)
	}
	e.setConfig(func(c *config.Config) { c.Archive.Backend = archive.BackendS3 })
	e.exec(`DROP TRIGGER fail_updates`)
	e.exec(`UPDATE recordings SET sha256 = NULL WHERE id = ?`, rid)
	e.failUpdates()
	if err := e.svc.archiveOne(e.ctx, e.get(rid)); err == nil {
		t.Error("an archive whose checksum can't be stored succeeded")
	}
	e.exec(`DROP TRIGGER fail_updates`)
	e.exec(`ALTER TABLE sessions RENAME TO sessions_gone`)
	if err := e.svc.deleteUnarchived(e.ctx, Retention{}, Retention{}); err == nil {
		t.Error("deleteUnarchived without sessions succeeded")
	}
	e.exec(`UPDATE recordings SET state = 'archived', archive_ref = 'script:x/y.cast' WHERE id = ?`, rid)
	if _, _, err := e.svc.Stranded(e.ctx); err == nil {
		t.Error("Stranded without sessions succeeded")
	}
}

// The sweep leaves a running rehydrate alone: a script's get that takes
// longer than OrphanGrace still lands, and a .part of a rehydrate whose
// job waits is kept.
func TestSweepSparesRunningRehydrate(t *testing.T) {
	t.Parallel()
	e := newArchiveEnv(t)
	store := t.TempDir()
	path := filepath.Join(t.TempDir(), "archive.sh")
	body := "#!/bin/sh\nset -eu\ncase \"$1\" in\nput) mkdir -p \"" + store + "/$(dirname \"$2\")\"; cp \"$3\" \"" + store + "/$2\";;\n" +
		"get) touch \"" + store + "/started\"; while [ ! -f \"" + store + "/release\" ]; do sleep 0.05; done; cp \"" + store + "/$2\" \"$3\";;\nesac\n"
	if err := os.WriteFile(path, []byte(body), 0o700); err != nil { //nolint:gosec // G306: the script must run
		t.Fatal(err)
	}
	e.setConfig(func(c *config.Config) {
		c.Archive = config.Archive{Backend: archive.BackendScript, Script: config.ArchiveScript{Path: path}}
	})
	rid := e.archived("s1", "x\n", Retention{})
	final := filepath.Join(e.dir, localPath(rid, e.clock.Now().Add(-time.Minute)))
	if _, err := e.svc.Rehydrate(e.ctx, e.session(rid), nil, false); err != nil {
		t.Fatal(err)
	}
	// A stale .part while the job waits is kept.
	old := e.clock.Now().Add(-time.Hour)
	if err := os.MkdirAll(filepath.Dir(final), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(final+partSuffix, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(final+partSuffix, old, old); err != nil {
		t.Fatal(err)
	}
	e.svc.sweep(e.ctx)
	if _, err := os.Stat(final + partSuffix); err != nil {
		t.Fatalf("the sweep removed the .part of a waiting rehydrate: %v", err)
	}

	job := e.pending(KindRehydrate)[0]
	done := make(chan error, 1)
	go func() { done <- e.svc.RunJob(e.ctx, job) }()
	deadline := time.Now().Add(30 * time.Second)
	for {
		if _, err := os.Stat(filepath.Join(store, "started")); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the get never started")
		}
		runtime.Gosched()
	}
	// The get is held past OrphanGrace, and the sweep runs meanwhile.
	e.clock.Advance(OrphanGrace + time.Minute)
	if err := os.Chtimes(final+partSuffix, old, old); err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	e.svc.sweep(e.ctx)
	if err := os.WriteFile(filepath.Join(store, "release"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatalf("a rehydrate held past the grace = %v", err)
	}
	if r := e.get(rid); r.State != StateRehydrated || !e.exists(r.LocalPath) {
		t.Errorf("after the held rehydrate: %+v", r)
	}
	if _, err := os.Stat(final + partSuffix); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a .part survived the rehydrate: %v", err)
	}
	// Once nothing fetches it, a stale .part goes.
	e.exec(`UPDATE jobs SET state = 'succeeded' WHERE id = ?`, job.ID)
	if err := os.WriteFile(final+partSuffix, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(final+partSuffix, old, old); err != nil {
		t.Fatal(err)
	}
	e.svc.sweep(e.ctx)
	if _, err := os.Stat(final + partSuffix); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a stale .part nothing fetches survived: %v", err)
	}
}

// A stranded recording keeps its local copy past its local retention.
func TestStrandedKeepsLocalCopy(t *testing.T) {
	t.Parallel()
	e := newArchiveEnv(t)
	rid := e.add("s1", start, "x\n", Retention{Local: day})
	e.exec(`UPDATE recordings SET state = 'archived', archive_ref = 'script:recordings/x.cast' WHERE id = ?`, rid)
	e.clock.Advance(2 * day)
	e.sweep()
	if r := e.get(rid); r.LocalPath == "" || !e.exists(r.LocalPath) {
		t.Errorf("a stranded recording lost its local copy: %+v", r)
	}
	e.setConfig(func(c *config.Config) { c.Archive.Backend = archive.BackendNone })
	e.sweep()
	if r := e.get(rid); r.LocalPath == "" {
		t.Error("a recording lost its local copy without a backend")
	}
}
