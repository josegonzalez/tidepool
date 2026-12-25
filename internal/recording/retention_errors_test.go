package recording

import (
	"errors"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/gateway"
	"github.com/josegonzalez/tidepool/internal/jobs"
)

// failUpdates makes every update of recordings fail.
func (e *archiveEnv) failUpdates() {
	e.t.Helper()
	if _, err := e.st.DB().Exec(`CREATE TRIGGER fail_updates BEFORE UPDATE ON recordings BEGIN SELECT RAISE(ABORT, 'no updates'); END`); err != nil {
		e.t.Fatal(err)
	}
}

func (e *archiveEnv) exec(q string, args ...any) {
	e.t.Helper()
	if _, err := e.st.DB().Exec(q, args...); err != nil {
		e.t.Fatal(err)
	}
}

func TestRetentionUpdateFailures(t *testing.T) {
	t.Parallel()
	e := newArchiveEnv(t)
	ret := Retention{ArchiveAfter: day, Local: 2 * day, Archive: 3 * day}
	toArchive := e.add("s1", start, "a\n", ret)
	archivedLocal := e.add("s2", start, "b\n", ret)
	rehydrated := e.add("s3", start, "c\n", ret)
	archivedOnly := e.add("s4", start, "d\n", ret)
	for _, rid := range []string{archivedLocal, rehydrated, archivedOnly} {
		r := e.get(rid)
		e.s3.Put("tp/"+r.LocalPath, []byte("x"))
		e.exec(`UPDATE recordings SET state = 'archived', archive_ref = 's3:tp/' || local_path, archived_at = ? WHERE id = ?`, start, rid)
	}
	e.exec(`UPDATE recordings SET state = 'rehydrated', rehydrated_at = ? WHERE id = ?`, start, rehydrated)
	onlyPath := e.get(archivedOnly).LocalPath
	e.exec(`UPDATE recordings SET local_path = NULL WHERE id = ?`, archivedOnly)
	if err := os.Remove(filepath.Join(e.dir, onlyPath)); err != nil {
		t.Fatal(err)
	}
	e.clock.Advance(10 * day)
	e.failUpdates()

	if err := e.svc.Sweep(e.ctx); err == nil {
		t.Error("a sweep whose updates fail succeeded")
	}
	// The archive's update fails after the copy.
	if err := e.run(KindArchive); err == nil {
		t.Error("an archive whose update fails succeeded")
	}
	if r := e.get(toArchive); r.State != StateLocal {
		t.Errorf("state %q", r.State)
	}
	// The deletion's update fails after the archive delete.
	if err := e.run(KindArchiveDelete); err == nil {
		t.Error("a deletion whose update fails succeeded")
	}
	// A fetch whose update fails removes its copy.
	actor := &audit.Actor{Kind: audit.KindSystem, Name: "system"}
	if _, err := e.svc.Rehydrate(e.ctx, e.session(archivedOnly), actor, false); err != nil {
		t.Fatal(err)
	}
	if err := e.run(KindRehydrate); err == nil {
		t.Error("a fetch whose update fails succeeded")
	}
	if e.exists(onlyPath) {
		t.Error("a fetch whose update failed kept its copy")
	}
	// The failure is kept even so, logged.
	for range archiveAttempts {
		_ = e.run(KindArchive)
	}
}

func TestRetentionStoreFailures(t *testing.T) {
	t.Parallel()
	e := newArchiveEnv(t)
	rid := e.add("s1", start, "a\n", Retention{ArchiveAfter: day})
	e.clock.Advance(2 * day)
	// The queue's table gone fails the sweep and a rehydrate.
	e.exec(`ALTER TABLE jobs RENAME TO jobs_gone`)
	if err := e.svc.Sweep(e.ctx); err == nil {
		t.Error("a sweep without a queue table succeeded")
	}
	r := e.get(rid)
	e.exec(`UPDATE recordings SET state = 'archived', archive_ref = 's3:tp/' || local_path, local_path = NULL WHERE id = ?`, rid)
	if _, err := e.svc.Rehydrate(e.ctx, e.session(rid), nil, false); err == nil {
		t.Error("a rehydrate without a queue table succeeded")
	}
	e.exec(`ALTER TABLE jobs_gone RENAME TO jobs`)
	e.exec(`UPDATE recordings SET state = 'local', archive_ref = NULL, local_path = ? WHERE id = ?`, r.LocalPath, rid)

	// The recordings gone fail everything that reads them.
	e.sweep()
	job := e.pending(KindArchive)[0]
	e.exec(`ALTER TABLE recordings RENAME TO recordings_gone`)
	if err := e.svc.Sweep(e.ctx); err == nil {
		t.Error("a sweep without recordings succeeded")
	}
	if _, _, err := e.svc.ArchiveFailures(e.ctx); err == nil {
		t.Error("ArchiveFailures without recordings succeeded")
	}
	if err := e.svc.RunJob(e.ctx, job); err == nil || jobs.IsPermanent(err) {
		t.Errorf("an archive job without recordings = %v", err)
	}
	if _, err := e.svc.markDeleted(e.ctx, rid, StateLocal, StateLocal); err == nil {
		t.Error("markDeleted without recordings succeeded")
	}
	e.svc.archiveFailed(e.ctx, Session{Recording: &Recording{ID: rid}}, errors.New("x"))
	e.exec(`ALTER TABLE recordings_gone RENAME TO recordings`)
	e.exec(`ALTER TABLE sessions RENAME TO sessions_gone`)
	if _, _, err := e.svc.ArchiveFailures(e.ctx); err == nil {
		t.Error("ArchiveFailures without sessions succeeded")
	}
}

func TestRetentionEdges(t *testing.T) {
	t.Parallel()
	e := newArchiveEnv(t)
	// A local copy that can't be removed is logged, and the row moves
	// on.
	rid := e.add("s1", start, "a\n", Retention{ArchiveAfter: day, Local: 2 * day, Archive: 300 * day})
	e.clock.Advance(day)
	e.sweep()
	if err := e.run(KindArchive); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(Dir, "2026", "keep")
	if err := os.MkdirAll(filepath.Join(e.dir, dir, "inside"), 0o700); err != nil {
		t.Fatal(err)
	}
	e.exec(`UPDATE recordings SET local_path = ? WHERE id = ?`, dir, rid)
	e.clock.Advance(2 * day)
	e.sweep()
	if r := e.get(rid); r.LocalPath != "" {
		t.Errorf("row kept %q", r.LocalPath)
	}
	e.svc.removeLocal("../outside")

	// A deletion job for a recording that isn't archived does nothing;
	// one whose archive delete fails is retried.
	local := e.add("s2", e.clock.Now(), "b\n", Retention{})
	if err := e.svc.runArchiveDelete(e.ctx, jobs.Job{Payload: []byte(`{"recording_id":"` + local + `"}`)}); err != nil {
		t.Error(err)
	}
	if err := e.svc.runArchiveDelete(e.ctx, jobs.Job{Payload: []byte(`{"recording_id":"nope"}`)}); !jobs.IsPermanent(err) {
		t.Errorf("a deletion of a missing recording = %v", err)
	}
	e.setConfig(func(c *config.Config) { c.Storage.ObjectStorage.Endpoint = "" })
	if err := e.svc.runArchiveDelete(e.ctx, jobs.Job{Payload: []byte(`{"recording_id":"` + rid + `"}`)}); err == nil {
		t.Error("a deletion without a backend succeeded")
	}
	if err := e.svc.runArchive(e.ctx, jobs.Job{Payload: []byte(`{"recording_id":"` + local + `"}`)}); err == nil {
		t.Error("an archive without a backend succeeded")
	}
	// A recording whose path leaves the recordings folder isn't sent.
	e.exec(`UPDATE recordings SET local_path = '../x.cast' WHERE id = ?`, local)
	e.setConfig(func(c *config.Config) { c.Storage.ObjectStorage.Endpoint = e.s3.URL })
	if err := e.svc.archiveOne(e.ctx, e.get(local)); err == nil {
		t.Error("an archive of a path outside the folder succeeded")
	}

	// Without a configuration the sweep archives nothing and there is
	// no floor.
	bare := *e.svc
	bare.o.Config = nil
	if err := bare.Sweep(e.ctx); err != nil {
		t.Error(err)
	}
	if bare.ArchiveUnconfigured() {
		t.Error("ArchiveUnconfigured without a configuration")
	}
	if _, err := bare.OpenContent(e.ctx, e.get(rid)); err == nil {
		t.Error("OpenContent without a backend succeeded")
	}
}

func TestSweepRemovesHalfFetchedCopies(t *testing.T) {
	t.Parallel()
	e := newArchiveEnv(t)
	part := filepath.Join(e.dir, Dir, "2026", "12", "01", "x.cast"+partSuffix)
	if err := os.MkdirAll(filepath.Dir(part), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(part, []byte("half"), 0o600); err != nil {
		t.Fatal(err)
	}
	old := e.clock.Now().Add(-time.Hour)
	if err := os.Chtimes(part, old, old); err != nil {
		t.Fatal(err)
	}
	e.svc.sweep(e.ctx)
	if _, err := os.Stat(part); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the half-fetched copy is still there: %v", err)
	}
}

func TestDiskRefusalPatterns(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	var free atomic.Int64
	free.Store(1)
	e.withReserve(5<<30, &free)
	for _, info := range []gateway.TapInfo{{Web: true}, {Mosh: true}, {Job: gateway.JobCommand}} {
		if err := e.svc.diskRefusal(e.ctx, info, KindSSH); !errors.Is(err, refuseDisk) {
			t.Errorf("diskRefusal(%+v) = %v", info, err)
		}
	}
	e.rec.Flush()
}
