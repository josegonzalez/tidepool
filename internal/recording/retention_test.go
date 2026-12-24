package recording

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/activity"
	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/events"
	"github.com/josegonzalez/tidepool/internal/gateway"
	"github.com/josegonzalez/tidepool/internal/jobs"
	"github.com/josegonzalez/tidepool/internal/objstore/objstoretest"
	"github.com/josegonzalez/tidepool/internal/recording/archive"
	"github.com/josegonzalez/tidepool/internal/store"
	"github.com/josegonzalez/tidepool/internal/store/storetest"
)

const day = 24 * time.Hour

// archiveEnv is a Service with a queue, a configuration and an archive
// in a fake object store, with recordings added straight to the
// database.
type archiveEnv struct {
	t     *testing.T
	ctx   context.Context
	clock *clock.Fake
	st    *store.Store
	rec   *audit.Recorder
	feed  *activity.Feed
	q     *jobs.Queue
	dir   string
	svc   *Service
	s3    *objstoretest.Fake

	mu  sync.Mutex
	cfg *config.Config
}

func newArchiveEnv(t *testing.T) *archiveEnv {
	t.Helper()
	e := &archiveEnv{t: t, ctx: context.Background(), clock: clock.NewFake(start), st: storetest.New(t), dir: t.TempDir()}
	log := slog.New(slog.DiscardHandler)
	e.rec = audit.New(audit.Options{Store: e.st, Clock: e.clock, Logger: log})
	e.feed = activity.New(activity.Options{Store: e.st, Hub: events.New(events.Options{Clock: e.clock}), Clock: e.clock, Logger: log})
	e.q = jobs.New(e.st, jobs.Options{Clock: e.clock, Logger: log})
	e.s3 = objstoretest.New(t, e.clock.Now)
	e.cfg = config.Default()
	e.cfg.Storage.DataDir = e.dir
	oc := e.s3.Config()
	e.cfg.Storage.ObjectStorage = config.ObjectStorage{Endpoint: oc.Endpoint, Bucket: oc.Bucket, Region: oc.Region, Prefix: "tp",
		AccessKeyID: config.Secret(oc.AccessKeyID), SecretAccessKey: config.Secret(oc.SecretAccessKey)}
	var err error
	e.svc, err = New(Options{Store: e.st, Recorder: e.rec, Feed: e.feed,
		Lookup:  func(context.Context, gateway.Target) (TargetInfo, error) { return TargetInfo{}, nil },
		DataDir: func() string { return e.dir }, Config: e.config, Queue: e.q,
		Retention: func() Retention {
			r := e.config().Retention.Recordings
			return Retention{ArchiveAfter: r.ArchiveAfter.Std(), Local: r.Local.Std(), Archive: r.Archive.Std()}
		},
		// Plenty of room, whatever the machine running the tests has.
		FreeSpace: func(string) (int64, error) { return 1 << 40, nil },
		Clock:     e.clock, Logger: log})
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func (e *archiveEnv) config() *config.Config {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.cfg
}

func (e *archiveEnv) setConfig(fn func(c *config.Config)) {
	e.mu.Lock()
	defer e.mu.Unlock()
	c := *e.cfg
	fn(&c)
	e.cfg = &c
}

// add adds a session that ended at ended with a closed local recording
// of body, with the stored retention ret, and returns its recording id.
func (e *archiveEnv) add(id string, ended time.Time, body string, ret Retention) string {
	e.t.Helper()
	if _, err := e.st.DB().Exec(`INSERT INTO sessions (id, seq, target_kind, target_id, target_name, user_id, kind, path, pty,
		started_at, ended_at, end_reason) VALUES (?, (SELECT coalesce(max(seq), 0) + 1 FROM sessions), 'vm', 'vm-1', 'brave-otter',
		'u1', 'ssh', 'gateway', 1, ?, ?, 'exit')`, id, ended.Add(-time.Minute), ended); err != nil {
		e.t.Fatal(err)
	}
	rid := "r-" + id
	rel := localPath(rid, ended.Add(-time.Minute))
	abs := filepath.Join(e.dir, rel)
	if err := os.MkdirAll(filepath.Dir(abs), 0o700); err != nil {
		e.t.Fatal(err)
	}
	if err := os.WriteFile(abs, []byte(body), 0o600); err != nil {
		e.t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(body))
	if _, err := e.st.DB().Exec(`INSERT INTO recordings (id, session_id, policy, state, local_path, size_bytes, sha256,
		archive_after, local_retention, archive_retention) VALUES (?, ?, 'output', 'local', ?, ?, ?, ?, ?, ?)`, rid, id, rel,
		len(body), hex.EncodeToString(sum[:]), seconds(ret.ArchiveAfter), seconds(ret.Local), seconds(ret.Archive)); err != nil {
		e.t.Fatal(err)
	}
	return rid
}

func (e *archiveEnv) get(rid string) Recording {
	e.t.Helper()
	s, err := e.svc.ByRecording(e.ctx, rid)
	if err != nil {
		e.t.Fatal(err)
	}
	return *s.Recording
}

func (e *archiveEnv) session(rid string) Session {
	e.t.Helper()
	s, err := e.svc.ByRecording(e.ctx, rid)
	if err != nil {
		e.t.Fatal(err)
	}
	return s
}

// pending returns the pending jobs of kind.
func (e *archiveEnv) pending(kind string) []jobs.Job {
	e.t.Helper()
	rows, err := e.st.ReadDB().Query(`SELECT id FROM jobs WHERE state = 'pending' AND kind = ? ORDER BY created_at, rowid`, kind)
	if err != nil {
		e.t.Fatal(err)
	}
	var ids []string
	for rows.Next() {
		var id string
		_ = rows.Scan(&id)
		ids = append(ids, id)
	}
	_ = rows.Close()
	var out []jobs.Job
	for _, id := range ids {
		j, err := e.q.Get(e.ctx, id)
		if err != nil {
			e.t.Fatal(err)
		}
		out = append(out, j)
	}
	return out
}

// run runs the pending jobs of kind once each, marking those that
// succeed, and returns their errors joined.
func (e *archiveEnv) run(kind string) error {
	e.t.Helper()
	var errs []error
	for _, j := range e.pending(kind) {
		j.Attempts++
		if _, err := e.st.DB().Exec(`UPDATE jobs SET attempts = ? WHERE id = ?`, j.Attempts, j.ID); err != nil {
			e.t.Fatal(err)
		}
		err := e.svc.RunJob(e.ctx, j)
		state := "succeeded"
		if err != nil {
			errs = append(errs, err)
			state = "pending"
			if jobs.IsPermanent(err) || (j.MaxAttempts > 0 && j.Attempts >= j.MaxAttempts) {
				state = "failed"
			}
		}
		if _, err := e.st.DB().Exec(`UPDATE jobs SET state = ?, error = ? WHERE id = ?`, state, errString(err), j.ID); err != nil {
			e.t.Fatal(err)
		}
	}
	return errors.Join(errs...)
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func (e *archiveEnv) sweep() {
	e.t.Helper()
	if err := e.svc.Sweep(e.ctx); err != nil {
		e.t.Fatal(err)
	}
}

func (e *archiveEnv) exists(rel string) bool {
	_, err := os.Stat(filepath.Join(e.dir, rel))
	return err == nil
}

func TestRetentionLifecycle(t *testing.T) {
	t.Parallel()
	e := newArchiveEnv(t)
	body := "{\"version\": 2, \"width\": 80, \"height\": 24}\n[0.5, \"o\", \"hello\"]\n"
	ret := Retention{ArchiveAfter: 7 * day, Local: 30 * day, Archive: 365 * day}
	rid := e.add("s1", start, body, ret)
	rel := e.get(rid).LocalPath

	// Nothing is due before archive_after.
	e.clock.Advance(7*day - time.Hour)
	e.sweep()
	if n := len(e.pending(KindArchive)); n != 0 {
		t.Fatalf("%d archive jobs before the recording is due", n)
	}
	e.clock.Advance(time.Hour)
	e.sweep()
	e.sweep() // deduplicated
	if n := len(e.pending(KindArchive)); n != 1 {
		t.Fatalf("%d archive jobs, want 1", n)
	}
	if err := e.run(KindArchive); err != nil {
		t.Fatal(err)
	}
	r := e.get(rid)
	if r.State != StateArchived || r.ArchiveRef != "s3:tp/"+rel || !r.ArchivedAt.Equal(start.Add(7*day)) || !r.OnDisk() {
		t.Fatalf("after archiving: %+v", r)
	}
	if got, ok := e.s3.Get("tp/" + rel); !ok || string(got) != body {
		t.Fatalf("archived copy = %q, %v; keys %v", got, ok, e.s3.Keys(""))
	}
	// Running an archive job again changes nothing.
	if err := e.svc.runArchive(e.ctx, jobs.Job{Payload: []byte(`{"recording_id":"` + rid + `"}`)}); err != nil {
		t.Fatal(err)
	}
	sch := e.svc.Schedule(e.session(rid))
	if !sch.LocalDeleteAt.Equal(start.Add(30*day)) || !sch.DeleteAt.Equal(start.Add(365*day)) {
		t.Errorf("schedule %+v", sch)
	}

	// The local copy goes after its local retention.
	e.clock.Advance(23 * day)
	e.sweep()
	r = e.get(rid)
	if r.State != StateArchived || r.LocalPath != "" || r.OnDisk() || e.exists(rel) {
		t.Fatalf("after the local retention: %+v, file kept %v", r, e.exists(rel))
	}
	if sch := e.svc.Schedule(e.session(rid)); !sch.LocalDeleteAt.IsZero() {
		t.Errorf("schedule after the local deletion %+v", sch)
	}

	// Its content still reads, streamed from the archive.
	rc, err := e.svc.OpenContent(e.ctx, r)
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(rc)
	_ = rc.Close()
	if err != nil || string(got) != body {
		t.Fatalf("OpenContent = %q, %v", got, err)
	}
	if e.exists(rel) {
		t.Error("OpenContent kept a copy on the disk")
	}

	// Rehydrating fetches it back, audited once.
	actor := &audit.Actor{Kind: audit.KindUser, ID: "u1", Name: "bob"}
	if st := e.svc.RehydrateStatus(e.ctx, e.session(rid)); st.State != "" {
		t.Errorf("status before asking = %+v", st)
	}
	st, err := e.svc.Rehydrate(e.ctx, e.session(rid), actor, false)
	if err != nil || st.State != RehydrateQueued || st.Size != int64(len(body)) {
		t.Fatalf("Rehydrate = %+v, %v", st, err)
	}
	if _, err := e.svc.Rehydrate(e.ctx, e.session(rid), actor, false); err != nil {
		t.Fatal(err)
	}
	if n := len(e.pending(KindRehydrate)); n != 1 {
		t.Fatalf("%d rehydrate jobs, want 1", n)
	}
	e.clock.Advance(time.Hour)
	if err := e.run(KindRehydrate); err != nil {
		t.Fatal(err)
	}
	r = e.get(rid)
	if r.State != StateRehydrated || r.LocalPath != rel || !r.OnDisk() || !e.exists(rel) {
		t.Fatalf("after rehydrating: %+v", r)
	}
	if st := e.svc.RehydrateStatus(e.ctx, e.session(rid)); st.State != RehydrateDone || st.Fetched != int64(len(body)) {
		t.Errorf("status after = %+v", st)
	}
	if st, err := e.svc.Rehydrate(e.ctx, e.session(rid), actor, false); err != nil || st.State != RehydrateDone {
		t.Errorf("Rehydrate of a rehydrated recording = %+v, %v", st, err)
	}
	f, err := e.svc.OpenFile(r)
	if err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	e.rec.Flush()
	if n := e.count(`SELECT count(*) FROM audit_events WHERE action = 'recording.rehydrate' AND actor_id = 'u1'`); n != 1 {
		t.Errorf("%d recording.rehydrate entries, want 1", n)
	}
	sch = e.svc.Schedule(e.session(rid))
	if want := start.Add(30*day + time.Hour).Add(30 * day); !sch.LocalDeleteAt.Equal(want) {
		t.Errorf("rehydrated copy deleted at %v, want %v", sch.LocalDeleteAt, want)
	}

	// The rehydrated copy goes after the local retention from when it
	// was fetched.
	e.clock.Advance(30*day - time.Minute)
	e.sweep()
	if !e.exists(rel) {
		t.Fatal("the rehydrated copy went early")
	}
	e.clock.Advance(time.Minute)
	e.sweep()
	if r := e.get(rid); r.State != StateArchived || e.exists(rel) || !r.RehydratedAt.IsZero() {
		t.Fatalf("after the rehydrated copy's retention: %+v", r)
	}

	// Legal hold keeps it past its archive retention.
	if _, err := e.st.DB().Exec(`UPDATE recordings SET legal_hold = 1 WHERE id = ?`, rid); err != nil {
		t.Fatal(err)
	}
	e.clock.Advance(365 * day)
	e.sweep()
	if n := len(e.pending(KindArchiveDelete)); n != 0 {
		t.Fatalf("%d archive deletions of a held recording", n)
	}
	if sch := e.svc.Schedule(e.session(rid)); sch != (Schedule{}) {
		t.Errorf("a held recording's schedule %+v", sch)
	}
	// A deletion queued before the hold doesn't delete it either.
	if err := e.svc.runArchiveDelete(e.ctx, jobs.Job{Payload: []byte(`{"recording_id":"` + rid + `"}`)}); err != nil {
		t.Fatal(err)
	}
	if _, ok := e.s3.Get("tp/" + rel); !ok {
		t.Fatal("a held recording was deleted from the archive")
	}
	if _, err := e.st.DB().Exec(`UPDATE recordings SET legal_hold = 0 WHERE id = ?`, rid); err != nil {
		t.Fatal(err)
	}
	e.sweep()
	if err := e.run(KindArchiveDelete); err != nil {
		t.Fatal(err)
	}
	r = e.get(rid)
	if r.State != StateDeleted || r.DeletedAt.IsZero() {
		t.Fatalf("after the archive retention: %+v", r)
	}
	if _, ok := e.s3.Get("tp/" + rel); ok {
		t.Error("the archived copy is still there")
	}
	e.rec.Flush()
	if n := e.count(`SELECT count(*) FROM audit_events WHERE action = 'recording.delete'`); n != 1 {
		t.Errorf("%d recording.delete entries, want 1", n)
	}
	if _, err := e.svc.OpenContent(e.ctx, r); !errors.Is(err, ErrDeleted) {
		t.Errorf("OpenContent of a deleted recording = %v", err)
	}
	if _, err := e.svc.Rehydrate(e.ctx, e.session(rid), actor, false); !errors.Is(err, ErrDeleted) {
		t.Errorf("Rehydrate of a deleted recording = %v", err)
	}
}

func (e *archiveEnv) count(q string, args ...any) int {
	e.t.Helper()
	var n int
	if err := e.st.ReadDB().QueryRow(q, args...).Scan(&n); err != nil {
		e.t.Fatal(err)
	}
	return n
}

func TestRetentionGlobalValuesAndFloor(t *testing.T) {
	t.Parallel()
	e := newArchiveEnv(t)
	// No stored values: the global ones apply.
	rid := e.add("s1", start, "x\n", Retention{})
	e.setConfig(func(c *config.Config) {
		c.Retention.Recordings.ArchiveAfter = config.Duration(day)
		c.Retention.Recordings.Local = config.Duration(2 * day)
		c.Retention.Recordings.Floor.Local = config.Duration(5 * day)
	})
	e.clock.Advance(day)
	e.sweep()
	if err := e.run(KindArchive); err != nil {
		t.Fatal(err)
	}
	// The floor holds the local copy past the global local value.
	e.clock.Advance(3 * day)
	e.sweep()
	if r := e.get(rid); !r.OnDisk() {
		t.Fatal("the floor didn't hold the local copy")
	}
	if sch := e.svc.Schedule(e.session(rid)); !sch.LocalDeleteAt.Equal(start.Add(5 * day)) {
		t.Errorf("schedule with the floor %+v", sch)
	}
	e.clock.Advance(day)
	e.sweep()
	if r := e.get(rid); r.OnDisk() {
		t.Fatal("the local copy outlived the floor")
	}
}

func TestRetentionWithoutArchive(t *testing.T) {
	t.Parallel()
	e := newArchiveEnv(t)
	e.setConfig(func(c *config.Config) { c.Archive.Backend = archive.BackendNone })
	rid := e.add("s1", start, "x\n", Retention{ArchiveAfter: day, Local: 2 * day, Archive: 10 * day})
	rel := e.get(rid).LocalPath
	e.clock.Advance(9 * day)
	e.sweep()
	if r := e.get(rid); r.State != StateLocal || !e.exists(rel) {
		t.Fatalf("a recording kept without an archive went early: %+v", r)
	}
	if n := len(e.pending(KindArchive)); n != 0 {
		t.Errorf("%d archive jobs without an archive", n)
	}
	if sch := e.svc.Schedule(e.session(rid)); !sch.DeleteAt.Equal(start.Add(10 * day)) {
		t.Errorf("schedule without an archive %+v", sch)
	}
	if e.svc.ArchiveUnconfigured() {
		t.Error("none counts as unconfigured")
	}
	e.clock.Advance(day)
	e.sweep()
	if r := e.get(rid); r.State != StateDeleted || e.exists(rel) {
		t.Fatalf("after the archive retention without an archive: %+v", r)
	}
	if _, err := e.svc.Rehydrate(e.ctx, e.session(rid), nil, false); !errors.Is(err, ErrDeleted) {
		t.Errorf("Rehydrate = %v", err)
	}

	// s3 without object storage archives and deletes nothing, and says
	// so.
	e.setConfig(func(c *config.Config) {
		c.Archive.Backend = archive.BackendS3
		c.Storage.ObjectStorage = config.ObjectStorage{}
	})
	rid2 := e.add("s2", e.clock.Now(), "y\n", Retention{ArchiveAfter: day, Local: 2 * day, Archive: 3 * day})
	e.clock.Advance(4 * day)
	e.sweep()
	if r := e.get(rid2); r.State != StateLocal {
		t.Errorf("an unconfigured archive changed %+v", r)
	}
	if !e.svc.ArchiveUnconfigured() {
		t.Error("ArchiveUnconfigured = false")
	}
	if sch := e.svc.Schedule(e.session(rid2)); sch != (Schedule{}) {
		t.Errorf("schedule with an unconfigured archive %+v", sch)
	}
	// A bad endpoint fails the sweep.
	e.setConfig(func(c *config.Config) {
		c.Storage.ObjectStorage = config.ObjectStorage{Endpoint: "ftp://x", Bucket: "b", AccessKeyID: "a", SecretAccessKey: "s"}
	})
	if err := e.svc.Sweep(e.ctx); err == nil {
		t.Error("a sweep with a broken backend succeeded")
	}
}

func TestArchiveFailure(t *testing.T) {
	t.Parallel()
	e := newArchiveEnv(t)
	rid := e.add("s1", start, "x\n", Retention{ArchiveAfter: day, Local: 2 * day, Archive: 3 * day})
	e.s3.Fail = func(r *http.Request) int {
		if r.Method == http.MethodPut {
			return http.StatusServiceUnavailable
		}
		return 0
	}
	e.clock.Advance(day)
	e.sweep()
	for range archiveAttempts {
		if err := e.run(KindArchive); err == nil {
			t.Fatal("an archive to a failing store succeeded")
		}
	}
	r := e.get(rid)
	if r.State != StateLocal || r.ArchiveError == "" {
		t.Fatalf("after the archive failed: %+v", r)
	}
	failures, total, err := e.svc.ArchiveFailures(e.ctx)
	if err != nil || total != 1 || len(failures) != 1 || failures[0].RecordingID != rid || failures[0].TargetName != "brave-otter" {
		t.Fatalf("ArchiveFailures = %+v, %d, %v", failures, total, err)
	}
	if n := e.count(`SELECT count(*) FROM activity_events WHERE action = ?`, actionArchiveFailed); n != 1 {
		t.Errorf("%d feed entries, want 1", n)
	}
	// The next sweep tries again; a second failure in a row isn't told
	// again, and success clears it.
	e.sweep()
	for range archiveAttempts {
		_ = e.run(KindArchive)
	}
	if n := e.count(`SELECT count(*) FROM activity_events WHERE action = ?`, actionArchiveFailed); n != 1 {
		t.Errorf("%d feed entries after a second failure, want 1", n)
	}
	e.s3.Fail = nil
	// A recording whose archive failed waits before it is tried again,
	// so failures don't keep the others waiting.
	e.sweep()
	if n := len(e.pending(KindArchive)); n != 0 {
		t.Errorf("%d archive jobs right after the failure, want 0", n)
	}
	e.clock.Advance(ArchiveRetryAfter)
	e.sweep()
	if err := e.run(KindArchive); err != nil {
		t.Fatal(err)
	}
	if r := e.get(rid); r.State != StateArchived || r.ArchiveError != "" {
		t.Fatalf("after the archive succeeded: %+v", r)
	}
	if _, total, _ := e.svc.ArchiveFailures(e.ctx); total != 0 {
		t.Errorf("%d failures after success", total)
	}
}

func TestRehydrateFailures(t *testing.T) {
	t.Parallel()
	e := newArchiveEnv(t)
	body := "x\n"
	rid := e.add("s1", start, body, Retention{ArchiveAfter: day, Local: 2 * day, Archive: 30 * day})
	rel := e.get(rid).LocalPath
	e.clock.Advance(day)
	e.sweep()
	if err := e.run(KindArchive); err != nil {
		t.Fatal(err)
	}
	e.clock.Advance(2 * day)
	e.sweep()
	actor := &audit.Actor{Kind: audit.KindSystem, Name: "system"}

	// A copy that doesn't match fails for good, and says why.
	e.s3.Put("tp/"+rel, []byte("tampered\n"))
	if _, err := e.svc.Rehydrate(e.ctx, e.session(rid), actor, false); err != nil {
		t.Fatal(err)
	}
	if err := e.run(KindRehydrate); err == nil || !jobs.IsPermanent(err) {
		t.Fatalf("a mismatched copy = %v", err)
	}
	st := e.svc.RehydrateStatus(e.ctx, e.session(rid))
	if st.State != RehydrateFailed || !strings.Contains(st.Error, "doesn't match") {
		t.Errorf("status = %+v", st)
	}
	if e.exists(rel) || e.exists(rel+partSuffix) {
		t.Error("a mismatched copy was kept")
	}
	// Streaming the mismatched copy fails at its end.
	rc, err := e.svc.OpenContent(e.ctx, e.get(rid))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadAll(rc); !errors.Is(err, errMismatch) {
		t.Errorf("reading a mismatched copy = %v", err)
	}
	_ = rc.Close()
	e.s3.Put("tp/"+rel, []byte("x\nand more"))
	rc, _ = e.svc.OpenContent(e.ctx, e.get(rid))
	if _, err := io.ReadAll(rc); !errors.Is(err, errMismatch) {
		t.Errorf("reading a longer copy = %v", err)
	}
	_ = rc.Close()

	// Asking again soon after the failure reports it, without a new
	// fetch or audit entry; asking to retry starts one, which succeeds.
	e.s3.Put("tp/"+rel, []byte(body))
	st, err = e.svc.Rehydrate(e.ctx, e.session(rid), actor, false)
	if err != nil || st.State != RehydrateFailed || len(e.pending(KindRehydrate)) != 0 {
		t.Fatalf("Rehydrate soon after a failure = %+v, %v", st, err)
	}
	e.rec.Flush()
	if n := e.count(`SELECT count(*) FROM audit_events WHERE action = ?`, auditRehydrate); n != 1 {
		t.Errorf("%d rehydrate audit entries, want 1", n)
	}
	st, err = e.svc.Rehydrate(e.ctx, e.session(rid), actor, true)
	if err != nil || st.State != RehydrateQueued || st.Error != "" {
		t.Fatalf("Rehydrate with retry after a failure = %+v, %v", st, err)
	}
	// A failed job the server finished shows as failed too.
	j := e.pending(KindRehydrate)[0]
	if _, err := e.st.DB().Exec(`UPDATE jobs SET state = 'failed', error = 'gone' WHERE id = ?`, j.ID); err != nil {
		t.Fatal(err)
	}
	if st := e.svc.RehydrateStatus(e.ctx, e.session(rid)); st.State != RehydrateFailed || st.Error != "gone" {
		t.Errorf("status of a failed job = %+v", st)
	}
	if _, err := e.st.DB().Exec(`UPDATE jobs SET state = 'pending' WHERE id = ?`, j.ID); err != nil {
		t.Fatal(err)
	}

	// An archive that can't be read fails, retried; its last attempt
	// says so.
	e.s3.Fail = func(r *http.Request) int {
		if r.Method == http.MethodGet {
			return http.StatusInternalServerError
		}
		return 0
	}
	for range rehydrateAttempts {
		if err := e.run(KindRehydrate); err == nil {
			t.Fatal("a fetch from a failing store succeeded")
		}
	}
	if st := e.svc.RehydrateStatus(e.ctx, e.session(rid)); st.State != RehydrateFailed {
		t.Errorf("status after the attempts ran out = %+v", st)
	}
	if _, err := e.svc.OpenContent(e.ctx, e.get(rid)); err == nil {
		t.Error("OpenContent from a failing store succeeded")
	}
	e.s3.Fail = nil

	// A disk without room for the copy refuses it.
	e.svc.disk.free = func(string) (int64, error) { return 100 << 20, nil }
	if _, err := e.svc.Rehydrate(e.ctx, e.session(rid), actor, true); err != nil {
		t.Fatal(err)
	}
	if err := e.run(KindRehydrate); err == nil || !strings.Contains(err.Error(), "keeping the reserve") {
		t.Errorf("a fetch onto a full disk = %v", err)
	}
	e.svc.disk.free = func(string) (int64, error) { return 100 << 30, nil }

	// Without a backend there is nothing to fetch with.
	e.setConfig(func(c *config.Config) { c.Storage.ObjectStorage = config.ObjectStorage{} })
	if _, err := e.svc.Rehydrate(e.ctx, e.session(rid), actor, true); !errors.Is(err, ErrArchiveUnavailable) {
		t.Errorf("a rehydrate without a backend = %v", err)
	}
	if err := e.svc.fetch(e.ctx, e.session(rid), &rehydrate{}); !errors.Is(err, ErrArchiveUnavailable) || !jobs.IsPermanent(err) {
		t.Errorf("a fetch without a backend = %v", err)
	}
	if _, err := e.svc.OpenContent(e.ctx, e.get(rid)); !errors.Is(err, ErrArchiveUnavailable) {
		t.Errorf("OpenContent without a backend = %v", err)
	}
}

func TestRehydrateEdges(t *testing.T) {
	t.Parallel()
	e := newArchiveEnv(t)
	actor := &audit.Actor{Kind: audit.KindSystem, Name: "system"}
	// A running recording, and a local one.
	rid := e.add("s1", start, "x\n", Retention{})
	if _, err := e.svc.Rehydrate(e.ctx, Session{}, actor, false); !errors.Is(err, ErrNotFound) {
		t.Errorf("Rehydrate without a recording = %v", err)
	}
	if st := e.svc.RehydrateStatus(e.ctx, Session{}); st.State != "" {
		t.Errorf("status without a recording = %+v", st)
	}
	s := e.session(rid)
	s.Recording.State = StateRecording
	if _, err := e.svc.Rehydrate(e.ctx, s, actor, false); !errors.Is(err, ErrNotReady) {
		t.Errorf("Rehydrate of a running recording = %v", err)
	}
	if _, err := e.svc.OpenContent(e.ctx, *s.Recording); !errors.Is(err, ErrNotReady) {
		t.Errorf("OpenContent of a running recording = %v", err)
	}
	if st, err := e.svc.Rehydrate(e.ctx, e.session(rid), actor, false); err != nil || st.State != RehydrateDone {
		t.Errorf("Rehydrate of a local recording = %+v, %v", st, err)
	}
	// Not on the disk and never archived.
	s = e.session(rid)
	s.Recording.LocalPath, s.Recording.State = "", StateArchived
	if _, err := e.svc.Rehydrate(e.ctx, s, actor, false); !errors.Is(err, ErrNotReady) {
		t.Errorf("Rehydrate of a recording in neither place = %v", err)
	}
	if _, err := e.svc.OpenContent(e.ctx, *s.Recording); !errors.Is(err, ErrNotReady) {
		t.Errorf("OpenContent of a recording in neither place = %v", err)
	}
	// A local copy that vanished reads from the archive.
	e.clock.Advance(7 * day)
	e.sweep()
	if err := e.run(KindArchive); err != nil {
		t.Fatal(err)
	}
	r := e.get(rid)
	if err := os.Remove(filepath.Join(e.dir, r.LocalPath)); err != nil {
		t.Fatal(err)
	}
	rc, err := e.svc.OpenContent(e.ctx, r)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(rc)
	_ = rc.Close()
	if string(b) != "x\n" {
		t.Errorf("content = %q", b)
	}
	// A rehydrate job for a recording that is on the disk does nothing;
	// one for a recording that is gone fails for good.
	if err := e.svc.runRehydrate(e.ctx, jobs.Job{Payload: []byte(`{"recording_id":"` + rid + `"}`)}); err != nil {
		t.Error(err)
	}
	if err := e.svc.runRehydrate(e.ctx, jobs.Job{Payload: []byte(`{"recording_id":"nope"}`)}); !jobs.IsPermanent(err) {
		t.Errorf("a job for a missing recording = %v", err)
	}
	if err := e.svc.runArchive(e.ctx, jobs.Job{Payload: []byte(`not json`)}); !jobs.IsPermanent(err) {
		t.Errorf("a job with a bad payload = %v", err)
	}
	if err := e.svc.RunJob(e.ctx, jobs.Job{Kind: "other"}); err == nil {
		t.Error("RunJob ran an unknown kind")
	}
	// Without a queue nothing is fetched.
	noQueue := *e.svc
	noQueue.o.Queue = nil
	s = e.session(rid)
	s.Recording.LocalPath = ""
	if _, err := noQueue.Rehydrate(e.ctx, s, actor, false); !errors.Is(err, ErrNoArchive) {
		t.Errorf("Rehydrate without a queue = %v", err)
	}
	noQueue.RunRetention(e.ctx)
}

func TestRunRetention(t *testing.T) {
	t.Parallel()
	e := newArchiveEnv(t)
	ctx, cancel := context.WithCancel(e.ctx)
	done := make(chan struct{})
	go func() { e.svc.RunRetention(ctx); close(done) }()
	waitFor(t, func() bool { return len(e.pending(KindRetention)) == 1 })
	if err := e.run(KindRetention); err != nil {
		t.Fatal(err)
	}
	if err := e.clock.BlockUntil(e.ctx, 1); err != nil {
		t.Fatal(err)
	}
	e.clock.Advance(RetentionEvery)
	waitFor(t, func() bool { return len(e.pending(KindRetention)) == 1 })
	cancel()
	<-done
}

// waitFor waits until cond holds.
func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("timed out")
		}
		time.Sleep(time.Millisecond)
	}
}

func TestScriptArchive(t *testing.T) {
	t.Parallel()
	e := newArchiveEnv(t)
	// The archive goes through the backend the configuration names.
	store := t.TempDir()
	script := filepath.Join(t.TempDir(), "archive.sh")
	if err := os.WriteFile(script, []byte("#!/bin/sh\nset -eu\ncase \"$1\" in\nput) mkdir -p \""+store+
		"/$(dirname \"$2\")\"; cp \"$3\" \""+store+"/$2\";;\nget) cp \""+store+"/$2\" \"$3\";;\ndelete) rm -f \""+store+"/$2\";;\nesac\n"),
		0o700); err != nil { //nolint:gosec // G306: the script must run
		t.Fatal(err)
	}
	e.setConfig(func(c *config.Config) {
		c.Archive = config.Archive{Backend: archive.BackendScript, Script: config.ArchiveScript{Path: script}}
	})
	rid := e.add("s1", start, "x\n", Retention{ArchiveAfter: day})
	e.clock.Advance(day)
	e.sweep()
	if err := e.run(KindArchive); err != nil {
		t.Fatal(err)
	}
	r := e.get(rid)
	if b, err := os.ReadFile(filepath.Join(store, strings.TrimPrefix(r.ArchiveRef, "script:"))); err != nil || string(b) != "x\n" ||
		!strings.HasPrefix(r.ArchiveRef, "script:") {
		t.Errorf("the script stored %q, %v", b, err)
	}
}
