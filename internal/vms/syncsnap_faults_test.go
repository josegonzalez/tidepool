package vms_test

import (
	"errors"
	"net/http"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/jobs"
	"github.com/josegonzalez/tidepool/internal/objstore"
	"github.com/josegonzalez/tidepool/internal/vms"
	"github.com/josegonzalez/tidepool/internal/vms/vmstest"
)

// failWhen makes the fake store answer status to the requests match
// picks.
func (e *syncEnv) failWhen(status int, match func(r *http.Request) bool) {
	e.store.Fail = func(r *http.Request) int {
		if match(r) {
			return status
		}
		return 0
	}
}

func isList(r *http.Request) bool { return r.URL.Query().Get("list-type") == "2" }

func isCopy(r *http.Request) bool { return r.Header.Get(objstore.CopySourceHeader) != "" }

func TestHasSyncHome(t *testing.T) {
	t.Parallel()
	e := newSyncEnv(t)
	if ok, err := e.svc.HasSyncHome(e.ctx, vmstest.Ada); err != nil || ok {
		t.Errorf("before a push = %v, %v", ok, err)
	}
	e.pushedHome(map[string]string{"a.txt": "a"})
	if ok, err := e.svc.HasSyncHome(e.ctx, vmstest.Ada); err != nil || !ok {
		t.Errorf("after a push = %v, %v", ok, err)
	}
	e.exec(`DROP TABLE sync_homes`)
	if _, err := e.svc.HasSyncHome(e.ctx, vmstest.Ada); err == nil {
		t.Error("a broken store answered")
	}
}

func TestSyncSnapshotBrokenStore(t *testing.T) {
	t.Parallel()
	e := newSyncEnv(t)
	e.pushedHome(map[string]string{"a.txt": "a"})
	n := e.homeSnapshot()
	e.exec(`DROP TABLE sync_homes`)
	if _, err := e.svc.TakeHomeSnapshot(e.ctx, vmstest.Ada); err == nil {
		t.Error("a snapshot was taken on a broken store")
	}
	if _, err := e.svc.RestoreHome(e.ctx, n.ID); err == nil {
		t.Error("a restore began on a broken store")
	}
	if _, err := e.svc.CheckSchedules(e.ctx); err == nil {
		t.Error("schedules were checked on a broken store")
	}

	e2 := newSyncEnv(t)
	e2.pushedHome(map[string]string{"a.txt": "a"})
	e2.exec(`DROP TABLE snapshots`)
	if _, err := e2.svc.TakeHomeSnapshot(e2.ctx, vmstest.Ada); err == nil {
		t.Error("a snapshot was taken without a snapshots table")
	}
}

func TestSyncSnapshotObjectStoreFailures(t *testing.T) {
	t.Parallel()
	e := newSyncEnv(t)
	e.pushedHome(map[string]string{"a.txt": "a"})
	steps := map[string]func(r *http.Request) bool{
		"reading the home's manifest": func(r *http.Request) bool { return r.Method == http.MethodGet && !isList(r) },
		"listing the pool":            isList,
		"copying a blob":              isCopy,
	}
	for name, match := range steps {
		if _, err := e.svc.TakeHomeSnapshot(e.ctx, vmstest.Ada); err != nil {
			t.Fatal(err)
		}
		e.failWhen(http.StatusInternalServerError, match)
		if err := e.run(e.pending(vms.KindSnapshotCreate)[0]); err == nil {
			t.Errorf("%s failing: the attempt succeeded", name)
		}
		e.runKindAll(vms.KindSnapshotCreate, 3)
		e.store.Fail = nil
	}
	// Without object storage when the job runs, the snapshot is dropped,
	// and its pool can't be collected.
	if _, err := e.svc.TakeHomeSnapshot(e.ctx, vmstest.Ada); err != nil {
		t.Fatal(err)
	}
	(*e.cfg).Storage.ObjectStorage = config.ObjectStorage{}
	e.runKindAll(vms.KindSnapshotCreate, 3)
	if c := e.count(`SELECT count(*) FROM snapshots WHERE source = 'sync'`); c != 0 {
		t.Errorf("snapshots = %d", c)
	}
}

func TestSyncSnapshotMeasureFails(t *testing.T) {
	t.Parallel()
	e := newSyncEnv(t)
	e.pushedHome(map[string]string{"a.txt": "a"})
	home := e.storage(vmstest.Ada)
	if _, err := e.svc.TakeHomeSnapshot(e.ctx, vmstest.Ada); err != nil {
		t.Fatal(err)
	}
	// The copy lists the pool and the home; the measure after it fails,
	// so the attempt fails before the snapshot is available, and the pool
	// is marked stale.
	var lists atomic.Int32
	e.failWhen(http.StatusInternalServerError, func(r *http.Request) bool { return isList(r) && lists.Add(1) > 2 })
	j := e.pending(vms.KindSnapshotCreate)[0]
	if err := e.run(j); err == nil {
		t.Fatal("the attempt succeeded without measuring the pool")
	}
	if c := e.count(`SELECT count(*) FROM snapshots WHERE source = 'sync' AND state = 'creating'`); c != 1 {
		t.Errorf("creating snapshots = %d", c)
	}
	if c := e.count(`SELECT count(*) FROM sync_homes WHERE snapshot_stale = 1`); c != 1 {
		t.Errorf("stale pools = %d", c)
	}
	// The sync sweep measures a stale pool again.
	if _, err := e.svc.SweepSync(e.ctx); err == nil {
		// The listing still fails: it stays stale.
		if c := e.count(`SELECT count(*) FROM sync_homes WHERE snapshot_stale = 1`); c != 1 {
			t.Errorf("stale pools after a failed sweep = %d", c)
		}
	}
	e.store.Fail = nil
	if n, err := e.svc.SweepSync(e.ctx); err != nil || n != 1 {
		t.Errorf("sweep = %d, %v", n, err)
	}
	e.runOK(j)
	if c := e.count(`SELECT count(*) FROM snapshots WHERE source = 'sync' AND state = 'available'`); c != 1 {
		t.Errorf("available snapshots = %d", c)
	}
	if got := e.storage(vmstest.Ada); got <= home {
		t.Errorf("storage = %d, the home alone %d: the pool is uncounted", got, home)
	}
}

func TestSyncSnapshotCollectFailures(t *testing.T) {
	t.Parallel()
	e := newSyncEnv(t)
	v, root := e.pushedHome(map[string]string{"a.txt": "a"})
	keep := e.homeSnapshot()
	writeFile(t, filepath.Join(root, "b.txt"), "b")
	e.repush(v.ID, root)
	gone := e.homeSnapshot()
	if _, err := e.svc.DeleteSnapshot(e.ctx, gone.ID); err != nil {
		t.Fatal(err)
	}
	// In order: each step that fails leaves the ones after it to do.
	for _, step := range []struct {
		name  string
		match func(r *http.Request) bool
	}{
		{"listing the pool", isList},
		{"deleting a manifest", func(r *http.Request) bool {
			return r.Method == http.MethodDelete && strings.Contains(r.URL.Path, "/manifests/")
		}},
		{"deleting an unnamed blob", func(r *http.Request) bool {
			return r.Method == http.MethodDelete && strings.Contains(r.URL.Path, "/blobs/")
		}},
	} {
		e.failWhen(http.StatusInternalServerError, step.match)
		if err := e.run(e.pending(vms.KindSnapshotDelete)[0]); err == nil {
			t.Errorf("%s failing: the delete succeeded", step.name)
		}
	}
	e.store.Fail = nil
	e.runKind(vms.KindSnapshotDelete)
	if _, err := e.svc.GetSnapshot(e.ctx, keep.ID); err != nil {
		t.Errorf("the kept snapshot: %v", err)
	}
	// Without object storage a delete waits.
	if _, err := e.svc.DeleteSnapshot(e.ctx, keep.ID); err != nil {
		t.Fatal(err)
	}
	(*e.cfg).Storage.ObjectStorage = config.ObjectStorage{}
	if err := e.run(e.pending(vms.KindSnapshotDelete)[0]); err == nil {
		t.Error("a delete without object storage succeeded")
	}
}

func TestSyncSnapshotScheduleSkips(t *testing.T) {
	t.Parallel()
	e := newSyncEnv(t)
	sched := e.template("scheduled", `{"provider": "fake", "image": "img", "regions": ["local"],
		"home": {"mode": "sync", "size": "10M"}, "snapshots": {"schedule": "@daily", "keep": 2}}`)
	// Bob's sync home server without a schedule, and his server that
	// isn't a sync home's, are passed over.
	unscheduled := e.server()
	plain, _ := e.create(vms.CreateRequest{Template: e.template("plain", `{"provider": "fake", "image": "img", "regions": ["local"]}`).ID})
	e.exec(`UPDATE vms SET owner_id = ? WHERE id IN (?, ?)`, vmstest.Bob, unscheduled.ID, plain.ID)
	e.exec(`INSERT INTO sync_homes (user_id, updated_at) VALUES (?, ?)`, vmstest.Bob, e.clock.Now())
	e.tplID = sched.ID
	e.pushedHome(map[string]string{"a.txt": "a"})
	e.server()
	if _, err := e.svc.CheckSchedules(e.ctx); err != nil {
		t.Fatal(err)
	}
	// Two scheduled servers of one home take one snapshot a run.
	e.clock.Advance(25 * time.Hour)
	if n, err := e.svc.CheckSchedules(e.ctx); err != nil || n != 1 {
		t.Errorf("check = %d, %v", n, err)
	}
}

func TestRestoreHomeRefusalsMore(t *testing.T) {
	t.Parallel()
	e := newSyncEnv(t)
	v, _ := e.pushedHome(map[string]string{"a.txt": "a"})
	n := e.homeSnapshot()
	// A snapshot still being taken can't be restored.
	creating, err := e.svc.TakeHomeSnapshot(e.ctx, vmstest.Ada)
	if err != nil {
		t.Fatal(err)
	}
	e.stopPushed(v.ID)
	_, err = e.svc.RestoreHome(e.ctx, creating.ID)
	wantConflict(t, err, "only an available snapshot")
	e.runKind(vms.KindSnapshotCreate)
	// A lease held by a server that is gone doesn't stop it.
	e.exec(`UPDATE sync_homes SET lease_vm_id = 'gone' WHERE user_id = ?`, vmstest.Ada)
	// An empty home being restored already is refused, and an empty home
	// over the storage quota too.
	e.exec(`UPDATE sync_homes SET measured_keys = 0, restoring_snapshot_id = ? WHERE user_id = ?`, n.ID, vmstest.Ada)
	_, err = e.svc.RestoreHome(e.ctx, n.ID)
	wantConflict(t, err, "being restored")
	e.exec(`UPDATE sync_homes SET restoring_snapshot_id = NULL WHERE user_id = ?`, vmstest.Ada)
	(*e.cfg).Quotas.Storage = config.SizeQuota{Limit: 1, Action: "block"}
	if _, err := e.svc.RestoreHome(e.ctx, n.ID); err == nil {
		t.Error("a restore over quota began")
	}
	(*e.cfg).Quotas.Storage = config.SizeQuota{Limit: config.Unlimited, Action: "block"}
	if _, err := e.svc.RestoreHome(e.ctx, n.ID); err != nil {
		t.Fatal(err)
	}
	// Without object storage nothing begins.
	(*e.cfg).Storage.ObjectStorage = config.ObjectStorage{}
	if _, err := e.svc.RestoreHome(e.ctx, n.ID); !errors.Is(err, vms.ErrNoObjectStorage) {
		t.Errorf("restore without object storage = %v", err)
	}
	if _, err := e.svc.TakeHomeSnapshot(e.ctx, vmstest.Ada); !errors.Is(err, vms.ErrNoObjectStorage) {
		t.Errorf("snapshot without object storage = %v", err)
	}
	// A restore job without object storage fails.
	if err := e.run(e.pending(vms.KindHomeRestore)[0]); err == nil {
		t.Error("a restore without object storage succeeded")
	}
}

func TestRestoreHomeJobFailures(t *testing.T) {
	t.Parallel()
	e := newSyncEnv(t)
	v, root := e.pushedHome(map[string]string{"a.txt": "a"})
	n := e.homeSnapshot()
	// Two pushes of other files leave the home without the snapshot's
	// blob, so a restore copies it back, and deletes the new ones.
	writeFile(t, filepath.Join(root, "a.txt"), "changed")
	e.repush(v.ID, root)
	writeFile(t, filepath.Join(root, "a.txt"), "changed again")
	e.repush(v.ID, root)
	e.stopPushed(v.ID)
	e.exec(`UPDATE sync_homes SET measured_keys = 0 WHERE user_id = ?`, vmstest.Ada)
	// In order: a step that fails leaves the ones after it to do.
	steps := []struct {
		name  string
		match func(r *http.Request) bool
	}{
		{"listing the home", func(r *http.Request) bool { return isList(r) && strings.Contains(r.URL.RawQuery, "tp%2Fhomes%2F") }},
		{"copying a blob", isCopy},
		{"writing the manifest", func(r *http.Request) bool { return r.Method == http.MethodPut && !isCopy(r) }},
	}
	for _, step := range steps {
		if _, err := e.svc.RestoreHome(e.ctx, n.ID); err != nil {
			t.Fatalf("%s: %v", step.name, err)
		}
		e.failWhen(http.StatusInternalServerError, step.match)
		if err := e.run(e.pending(vms.KindHomeRestore)[0]); err == nil {
			t.Errorf("%s failing: the restore succeeded", step.name)
		}
		e.runKindAll(vms.KindHomeRestore, 3)
		e.store.Fail = nil
	}
	if c := e.count(`SELECT count(*) FROM activity_events WHERE action = 'home.restore_fail'`); c != len(steps) {
		t.Errorf("restore failures = %d", c)
	}
	// Once the manifest is written the restore is done: old blobs it
	// can't delete are a warning, and the home is measured and pushed.
	if _, err := e.svc.RestoreHome(e.ctx, n.ID); err != nil {
		t.Fatal(err)
	}
	e.failWhen(http.StatusInternalServerError, func(r *http.Request) bool {
		return r.Method == http.MethodDelete && strings.Contains(r.URL.Path, "/tp/homes/")
	})
	e.runKind(vms.KindHomeRestore)
	e.store.Fail = nil
	if c := e.count(`SELECT count(*) FROM activity_events WHERE action = 'home.restored' AND summary LIKE '%next push deletes them%'`); c != 1 {
		t.Errorf("restores with a warning = %d", c)
	}
	if c := e.count(`SELECT count(*) FROM sync_homes WHERE last_push_at IS NOT NULL AND last_push_vm_id = ?`, v.ID); c != 1 {
		t.Errorf("the restore lost the home's last pusher, or isn't its last push")
	}
	// A job that can't be read is dropped.
	if err := e.svc.RunJob(e.ctx, jobs.Job{Kind: vms.KindHomeRestore, Payload: []byte("{")}); err == nil {
		t.Error("a bad payload ran")
	}
}

func TestRestoreHomeFirstSnapshotCases(t *testing.T) {
	t.Parallel()
	e := newSyncEnv(t)
	v, root := e.pushedHome(map[string]string{"a.txt": "a"})
	n := e.homeSnapshot()
	writeFile(t, filepath.Join(root, "b.txt"), "b")
	e.repush(v.ID, root)
	e.stopPushed(v.ID)
	// The snapshot first is taken, then writing the home fails: the next
	// attempt finds it taken and goes on.
	res, err := e.svc.RestoreHome(e.ctx, n.ID)
	if err != nil {
		t.Fatal(err)
	}
	e.failWhen(http.StatusInternalServerError, func(r *http.Request) bool {
		return r.Method == http.MethodPut && strings.Contains(r.URL.Path, "/tp/homes/")
	})
	j := e.pending(vms.KindHomeRestore)[0]
	err = e.run(j)
	if err == nil {
		t.Fatal("the restore succeeded")
	}
	if got, _ := e.svc.GetSnapshot(e.ctx, res.Before.ID); got.State != vms.SnapshotAvailable {
		t.Errorf("the snapshot first is %s (%v)", got.State, err)
	}
	e.store.Fail = nil
	e.runOK(j)
	e.exec(`UPDATE jobs SET state = 'succeeded' WHERE id = ?`, j.ID)
	// A snapshot first removed by hand is passed over.
	if res, err = e.svc.RestoreHome(e.ctx, n.ID); err != nil {
		t.Fatal(err)
	}
	e.exec(`DELETE FROM snapshots WHERE id = ?`, res.Before.ID)
	e.runKind(vms.KindHomeRestore)
	// A home whose manifest went has nothing to keep: the snapshot first
	// is dropped and the restore goes on.
	if res, err = e.svc.RestoreHome(e.ctx, n.ID); err != nil {
		t.Fatal(err)
	}
	e.failWhen(http.StatusNotFound, func(r *http.Request) bool {
		return r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/homes/"+vmstest.Ada+"/manifest.json")
	})
	e.runKind(vms.KindHomeRestore)
	if _, err := e.svc.GetSnapshot(e.ctx, res.Before.ID); !errors.Is(err, vms.ErrSnapshotNotFound) {
		t.Errorf("the snapshot first of a home with nothing: %v", err)
	}
}
