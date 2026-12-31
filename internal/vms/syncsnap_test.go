package vms_test

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/homesync"
	"github.com/josegonzalez/tidepool/internal/objstore"
	"github.com/josegonzalez/tidepool/internal/vms"
	"github.com/josegonzalez/tidepool/internal/vms/vmstest"
)

// Key prefixes of Ada's home and its snapshots in the fake store, under
// the env's "tp" base prefix.
const (
	adaHome  = "tp/homes/" + vmstest.Ada + "/"
	adaSnaps = "tp/home-snapshots/" + vmstest.Ada + "/"
)

// pushedHome makes a writer whose home holds files, pushed and measured,
// and returns it with its home directory.
func (e *syncEnv) pushedHome(files map[string]string) (vms.VM, string) {
	e.t.Helper()
	v := e.writer()
	root := e.t.TempDir()
	for name, body := range files {
		writeFile(e.t, filepath.Join(root, name), body)
	}
	if _, err := e.syncOp(v.ID, homesync.OpPush, root); err != nil {
		e.t.Fatal(err)
	}
	return v, root
}

// repush pushes root again a minute on, so the push is measured.
func (e *syncEnv) repush(id, root string) {
	e.t.Helper()
	e.clock.Advance(time.Minute)
	// URLs that expired unmeasured hold off writes until the sweep.
	if _, err := e.svc.SweepSync(e.ctx); err != nil {
		e.t.Fatal(err)
	}
	if _, err := e.syncOp(id, homesync.OpPush, root); err != nil {
		e.t.Fatal(err)
	}
}

// homeSnapshot takes a snapshot of Ada's sync home and runs its job.
func (e *syncEnv) homeSnapshot() vms.Snapshot {
	e.t.Helper()
	n, err := e.svc.TakeHomeSnapshot(e.ctx, vmstest.Ada)
	if err != nil {
		e.t.Fatal(err)
	}
	e.runKind(vms.KindSnapshotCreate)
	got, err := e.svc.GetSnapshot(e.ctx, n.ID)
	if err != nil {
		e.t.Fatal(err)
	}
	return got
}

// manifestAt reads the manifest the fake store holds at key.
func (e *syncEnv) manifestAt(key string) homesync.Manifest {
	e.t.Helper()
	body, ok := e.store.Get(key)
	if !ok {
		e.t.Fatalf("no %s", key)
	}
	m, err := homesync.ReadManifest(strings.NewReader(string(body)))
	if err != nil {
		e.t.Fatal(err)
	}
	return m
}

func paths(m homesync.Manifest) []string {
	var out []string
	for _, en := range m.Entries {
		out = append(out, en.Path)
	}
	return out
}

// stopPushed stops the server with a final push that succeeds, which
// releases the lease.
func (e *syncEnv) stopPushed(id string) {
	e.t.Helper()
	e.SyncPush = func(ctx context.Context, id string) error { return e.pushed(id) }
	_, job, err := e.svc.Stop(e.ctx, id)
	if err != nil {
		e.t.Fatal(err)
	}
	e.runOK(job)
	e.wantState(id, vms.StateStopped)
}

func wantConflict(t *testing.T, err error, want string) {
	t.Helper()
	var se *vms.VolumeStateError
	if !errors.As(err, &se) || !strings.Contains(se.Problem, want) {
		t.Fatalf("err = %v, want a conflict saying %q", err, want)
	}
}

func TestSyncSnapshotCopiesTheHomeWithoutExcludes(t *testing.T) {
	t.Parallel()
	e := newSyncEnv(t)
	v, root := e.pushedHome(map[string]string{"keep.txt": "keep", "secret/key": "shh", "same.txt": "keep"})
	// The user's own excludes apply to snapshots taken after they change.
	e.exec(`UPDATE users SET home_excludes = '["secret/"]' WHERE id = ?`, vmstest.Ada)
	homeBytes := e.storage(vmstest.Ada)
	n, err := e.svc.TakeHomeSnapshot(e.ctx, vmstest.Ada)
	if err != nil {
		t.Fatal(err)
	}
	if n.Source != vms.SnapshotSync || n.State != vms.SnapshotCreating || n.VolumeID != "" || n.Kind != vms.VolumeHome ||
		n.CreatedBy != vmstest.Ada {
		t.Fatalf("snapshot = %+v", n)
	}
	// While it is taken it counts at the home's size.
	if got := e.storage(vmstest.Ada); got != 2*homeBytes {
		t.Errorf("storage while taken = %d, want %d", got, 2*homeBytes)
	}
	if _, err := e.svc.TakeHomeSnapshot(e.ctx, vmstest.Ada); err == nil {
		t.Error("a second snapshot was taken while one is")
	} else {
		wantConflict(t, err, "being taken")
	}
	e.runKind(vms.KindSnapshotCreate)
	n, _ = e.svc.GetSnapshot(e.ctx, n.ID)
	if n.State != vms.SnapshotAvailable || n.SourceSizeBytes != 4 || n.SizeBytes != 4 || !n.SizeReported {
		t.Fatalf("snapshot = %+v", n)
	}
	man := e.manifestAt(adaSnaps + "manifests/" + n.ID + ".json")
	if got := paths(man); !slices.Equal(got, []string{"keep.txt", "same.txt"}) {
		t.Errorf("snapshot paths = %v", got)
	}
	// Both files share one blob, copied once into the pool; nothing of
	// the snapshot is under the home's prefix.
	blobs := e.store.Keys(adaSnaps + "blobs/")
	if len(blobs) != 1 {
		t.Errorf("pool = %v", blobs)
	}
	for _, k := range e.store.Keys(adaHome) {
		if strings.Contains(k, n.ID) {
			t.Errorf("a snapshot key is under the home: %s", k)
		}
	}
	// Once available its pool counts, each blob once, with the manifest.
	var snapBytes int64
	if err := e.st.ReadDB().QueryRow(`SELECT snapshot_bytes FROM sync_homes WHERE user_id = ?`, vmstest.Ada).Scan(&snapBytes); err != nil {
		t.Fatal(err)
	}
	body, _ := e.store.Get(adaSnaps + "manifests/" + n.ID + ".json")
	if snapBytes != 4+int64(len(body)) || e.storage(vmstest.Ada) != homeBytes+snapBytes {
		t.Errorf("snapshot bytes = %d, storage = %d (home %d)", snapBytes, e.storage(vmstest.Ada), homeBytes)
	}
	st, err := e.svc.SyncStatusOf(e.ctx, v)
	if err != nil || st.SnapshotBytes != snapBytes {
		t.Errorf("status = %+v, %v", st, err)
	}
	// A push that changes the home deletes its old blobs; the snapshot's
	// copy stays.
	if err := os.WriteFile(filepath.Join(root, "keep.txt"), []byte("changed"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "same.txt"), []byte("changed"), 0o644); err != nil {
		t.Fatal(err)
	}
	e.repush(v.ID, root)
	e.repush(v.ID, root)
	if got := e.store.Keys(adaSnaps + "blobs/"); !slices.Equal(got, blobs) {
		t.Errorf("pool after pushes = %v, want %v", got, blobs)
	}
	if e.count(`SELECT count(*) FROM activity_events WHERE action = 'snapshot.available' AND owner_id = ?`, vmstest.Ada) != 1 {
		t.Error("no feed line for the snapshot")
	}
}

func TestSyncSnapshotRefusals(t *testing.T) {
	t.Parallel()
	e := newSyncEnv(t)
	if _, err := e.svc.TakeHomeSnapshot(e.ctx, vmstest.Ada); err == nil {
		t.Fatal("a home that was never used was snapshotted")
	} else {
		wantConflict(t, err, "nothing pushed")
	}
	if _, err := e.svc.TakeHomeSnapshot(e.ctx, "nobody"); !errors.Is(err, vms.ErrNotFound) {
		t.Errorf("unknown user: %v", err)
	}
	e.writer()
	if _, err := e.svc.TakeHomeSnapshot(e.ctx, vmstest.Ada); err == nil {
		t.Error("an empty home was snapshotted")
	}
	(*e.cfg).Quotas.Storage = config.SizeQuota{Limit: 1, Action: "block"}
	e.exec(`UPDATE sync_homes SET measured_keys = 1, measured_bytes = 10 WHERE user_id = ?`, vmstest.Ada)
	if _, err := e.svc.TakeHomeSnapshot(e.ctx, vmstest.Ada); err == nil || !strings.Contains(err.Error(), "quota") {
		t.Errorf("over quota: %v", err)
	}
	(*e.cfg).Quotas.Storage = config.SizeQuota{Limit: config.Unlimited, Action: "block"}
	// A snapshot of a sync home restores only into it.
	e.exec(`INSERT INTO snapshots (id, source, volume_id, owner_id, kind, provider_id, region, source_size_bytes, size_bytes,
		state, scheduled, created_at, updated_at) VALUES ('s1', 'sync', '', ?, 'home', '', '', 1, 1, 'available', 0, ?, ?)`,
		vmstest.Ada, e.clock.Now(), e.clock.Now())
	if _, err := e.svc.RestoreSnapshot(e.ctx, "s1", vms.RestoreRequest{Kind: vms.VolumeHome}); err == nil {
		t.Error("a sync home's snapshot restored into a volume")
	} else {
		wantConflict(t, err, "only into that sync home")
	}
	e.exec(`UPDATE snapshots SET state = 'creating' WHERE id = 's1'`)
	if _, err := e.svc.RestoreHome(e.ctx, "s1"); err == nil {
		t.Error("a snapshot being taken was restored")
	}
	if _, err := e.svc.RestoreHome(e.ctx, "gone"); !errors.Is(err, vms.ErrSnapshotNotFound) {
		t.Errorf("unknown snapshot: %v", err)
	}
	// Object storage that isn't configured refuses at once.
	(*e.cfg).Storage.ObjectStorage = config.ObjectStorage{}
	if _, err := e.svc.TakeHomeSnapshot(e.ctx, vmstest.Ada); !errors.Is(err, vms.ErrNoObjectStorage) {
		t.Errorf("no object storage: %v", err)
	}
	if _, err := e.svc.RestoreHome(e.ctx, "s1"); !errors.Is(err, vms.ErrNoObjectStorage) {
		t.Errorf("restore without object storage: %v", err)
	}
}

func TestRestoreHomeOfAVolumeSnapshot(t *testing.T) {
	t.Parallel()
	e := newSyncEnv(t)
	e.exec(`INSERT INTO snapshots (id, volume_id, owner_id, kind, provider_id, region, source_size_bytes, size_bytes,
		state, scheduled, created_at, updated_at) VALUES ('v1', 'vol', ?, 'home', 'p', 'r', 1, 1, 'available', 0, ?, ?)`,
		vmstest.Ada, e.clock.Now(), e.clock.Now())
	if _, err := e.svc.RestoreHome(e.ctx, "v1"); err == nil {
		t.Error("a volume snapshot restored into a sync home")
	} else {
		wantConflict(t, err, "of a volume")
	}
}

func TestRestoreHomeTakesASnapshotFirst(t *testing.T) {
	t.Parallel()
	e := newSyncEnv(t)
	v, root := e.pushedHome(map[string]string{"a.txt": "first"})
	old := e.homeSnapshot()
	writeFile(t, filepath.Join(root, "a.txt"), "second")
	writeFile(t, filepath.Join(root, "b.txt"), "new")
	e.repush(v.ID, root)
	// A running holder keeps the home.
	if _, err := e.svc.RestoreHome(e.ctx, old.ID); err == nil {
		t.Fatal("a home whose lease is held was restored")
	} else {
		wantConflict(t, err, "holds the sync home's write lease")
	}
	e.stopPushed(v.ID)
	homeBlobs := e.store.Keys(adaHome + "blobs/")
	res, err := e.svc.RestoreHome(e.ctx, old.ID)
	if err != nil {
		t.Fatal(err)
	}
	before := res.Before
	if res.Snapshot.ID != old.ID || before.ID == "" || before.Note != "before restore of "+old.ID || before.Scheduled ||
		before.State != vms.SnapshotCreating || before.CreatedBy != vmstest.Ada {
		t.Fatalf("restore = %+v", res)
	}
	// While it runs: no second restore, snapshot, start or create, and
	// the snapshot restored can't be deleted.
	if _, err := e.svc.RestoreHome(e.ctx, old.ID); err == nil {
		t.Error("a second restore ran")
	}
	if _, err := e.svc.TakeHomeSnapshot(e.ctx, vmstest.Ada); err == nil {
		t.Error("a snapshot was taken while the home is restored")
	} else {
		wantConflict(t, err, "being restored")
	}
	if _, _, err := e.svc.Start(e.ctx, v.ID); err == nil {
		t.Error("a sync server started while its home is restored")
	} else {
		wantConflict(t, err, "being restored")
	}
	if _, _, err := e.svc.Create(e.ctx, e.ada, vms.CreateRequest{Template: e.tplID}); err == nil {
		t.Error("a sync server was created while its home is restored")
	}
	if _, err := e.svc.DeleteSnapshot(e.ctx, old.ID); err == nil {
		t.Error("the snapshot being restored was deleted")
	}
	if n := e.count(`SELECT count(*) FROM audit_events WHERE action = 'snapshot.restore' AND details LIKE ?`,
		"%"+before.ID+"%"); n != 1 {
		t.Errorf("restore audits naming the first snapshot = %d", n)
	}
	e.runKind(vms.KindHomeRestore)
	// The home is the old snapshot's, its blobs no more than it names.
	man := e.manifestAt(adaHome + homesync.ManifestKey)
	if got := paths(man); !slices.Equal(got, []string{"a.txt"}) || man.VMID != "" {
		t.Errorf("home after restore = %v (%s)", got, man.VMID)
	}
	if got := e.store.Keys(adaHome + "blobs/"); len(got) != 1 || slices.Equal(got, homeBlobs) {
		t.Errorf("home blobs = %v (before %v)", got, homeBlobs)
	}
	// The first snapshot holds the home as it was, so it can be undone.
	before, _ = e.svc.GetSnapshot(e.ctx, before.ID)
	if before.State != vms.SnapshotAvailable || before.SourceSizeBytes != int64(len("second")+len("new")) {
		t.Errorf("first snapshot = %+v", before)
	}
	if got := paths(e.manifestAt(adaSnaps + "manifests/" + before.ID + ".json")); !slices.Equal(got, []string{"a.txt", "b.txt"}) {
		t.Errorf("first snapshot paths = %v", got)
	}
	// The next start restores the old files.
	if _, _, err := e.svc.Start(e.ctx, v.ID); err != nil {
		t.Fatal(err)
	}
	if l := e.lease(v.ID, true); l.Role != vms.SyncWriter {
		t.Fatalf("lease = %+v", l)
	}
	if _, err := e.syncOp(v.ID, homesync.OpRestore, root); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(root, "a.txt")); string(b) != "first" {
		t.Errorf("restored a.txt = %q", b)
	}
	if _, err := os.Stat(filepath.Join(root, "b.txt")); !os.IsNotExist(err) {
		t.Errorf("b.txt survived the restore: %v", err)
	}
	if n := e.count(`SELECT count(*) FROM activity_events WHERE action = 'home.restored' AND owner_id = ?`, vmstest.Ada); n != 1 {
		t.Errorf("restored feed lines = %d", n)
	}
	// Undo: restoring the first snapshot brings the newer files back.
	e.stopPushed(v.ID)
	if _, err := e.svc.RestoreHome(e.ctx, before.ID); err != nil {
		t.Fatal(err)
	}
	e.runKind(vms.KindHomeRestore)
	if got := paths(e.manifestAt(adaHome + homesync.ManifestKey)); !slices.Equal(got, []string{"a.txt", "b.txt"}) {
		t.Errorf("home after undo = %v", got)
	}
}

func TestRestoreHomeRefusesStartingServers(t *testing.T) {
	t.Parallel()
	e := newSyncEnv(t)
	v, _ := e.pushedHome(map[string]string{"a.txt": "a"})
	n := e.homeSnapshot()
	e.stopPushed(v.ID)
	// A sync server being made would take the lease.
	starting := e.server()
	if _, err := e.svc.RestoreHome(e.ctx, n.ID); err == nil {
		t.Fatal("a home was restored while a server starts with it")
	} else {
		wantConflict(t, err, "is starting")
	}
	e.exec(`UPDATE vms SET state = 'terminated' WHERE id = ?`, starting.ID)
	// A lease held by a server since terminated holds nothing.
	e.exec(`UPDATE sync_homes SET lease_vm_id = ? WHERE user_id = ?`, starting.ID, vmstest.Ada)
	if _, err := e.svc.RestoreHome(e.ctx, n.ID); err != nil {
		t.Fatal(err)
	}
}

func TestRestoreHomeWithAStaleMeasurement(t *testing.T) {
	t.Parallel()
	e := newSyncEnv(t)
	v, root := e.pushedHome(map[string]string{"a.txt": "a"})
	n := e.homeSnapshot()
	writeFile(t, filepath.Join(root, "b.txt"), "b")
	e.repush(v.ID, root)
	e.stopPushed(v.ID)
	// A measurement that failed says the home holds nothing; it still
	// gets a snapshot first, which keeps what it holds.
	e.exec(`UPDATE sync_homes SET measured_keys = 0, measured_bytes = 0 WHERE user_id = ?`, vmstest.Ada)
	res, err := e.svc.RestoreHome(e.ctx, n.ID)
	if err != nil || res.Before.ID == "" {
		t.Fatalf("restore = %+v, %v", res, err)
	}
	e.runKind(vms.KindHomeRestore)
	if got := paths(e.manifestAt(adaHome + homesync.ManifestKey)); !slices.Equal(got, []string{"a.txt"}) {
		t.Errorf("home = %v", got)
	}
	before, err := e.svc.GetSnapshot(e.ctx, res.Before.ID)
	if err != nil || before.State != vms.SnapshotAvailable || !before.BeforeRestore {
		t.Fatalf("snapshot first = %+v, %v", before, err)
	}
	if got := paths(e.manifestAt(adaSnaps + "manifests/" + before.ID + ".json")); !slices.Equal(got, []string{"a.txt", "b.txt"}) {
		t.Errorf("snapshot first = %v", got)
	}
}

func TestRestoreHomeFirstSnapshotFails(t *testing.T) {
	t.Parallel()
	e := newSyncEnv(t)
	v, root := e.pushedHome(map[string]string{"a.txt": "a"})
	n := e.homeSnapshot()
	writeFile(t, filepath.Join(root, "b.txt"), "b")
	e.repush(v.ID, root)
	e.stopPushed(v.ID)
	home := e.manifestAt(adaHome + homesync.ManifestKey)
	res, err := e.svc.RestoreHome(e.ctx, n.ID)
	if err != nil {
		t.Fatal(err)
	}
	// Every copy fails, so the first snapshot can't be taken.
	e.store.Fail = func(r *http.Request) int {
		if r.Header.Get(objstore.CopySourceHeader) != "" {
			return http.StatusInternalServerError
		}
		return 0
	}
	e.runKindAll(vms.KindHomeRestore, 3)
	if _, err := e.svc.GetSnapshot(e.ctx, res.Before.ID); !errors.Is(err, vms.ErrSnapshotNotFound) {
		t.Errorf("the failed first snapshot stayed: %v", err)
	}
	// The home is as it was, and no longer restoring.
	if got := paths(e.manifestAt(adaHome + homesync.ManifestKey)); !slices.Equal(got, paths(home)) {
		t.Errorf("home = %v, want %v", got, paths(home))
	}
	if n := e.count(`SELECT count(*) FROM sync_homes WHERE restoring_snapshot_id IS NOT NULL`); n != 0 {
		t.Error("the home is still restoring")
	}
	if n := e.count(`SELECT count(*) FROM activity_events WHERE action = 'home.restore_fail' AND summary LIKE '%unchanged%'`); n != 1 {
		t.Errorf("restore failure feed lines = %d", n)
	}
}

func TestRestoreHomeCopyFails(t *testing.T) {
	t.Parallel()
	e := newSyncEnv(t)
	v, _ := e.pushedHome(map[string]string{"a.txt": "a"})
	n := e.homeSnapshot()
	e.stopPushed(v.ID)
	e.exec(`UPDATE sync_homes SET measured_keys = 0 WHERE user_id = ?`, vmstest.Ada)
	if _, err := e.svc.RestoreHome(e.ctx, n.ID); err != nil {
		t.Fatal(err)
	}
	// The snapshot's manifest is gone: the restore fails, and the home is
	// left as it was.
	e.store.Fail = func(r *http.Request) int {
		if strings.Contains(r.URL.Path, "/manifests/") {
			return http.StatusNotFound
		}
		return 0
	}
	e.runKindAll(vms.KindHomeRestore, 3)
	if c := e.count(`SELECT count(*) FROM activity_events WHERE action = 'home.restore_fail'`); c != 1 {
		t.Errorf("restore failure feed lines = %d", c)
	}
	e.store.Fail = nil
	// A restore whose snapshot row was removed by hand just ends.
	if _, err := e.svc.RestoreHome(e.ctx, n.ID); err != nil {
		t.Fatal(err)
	}
	e.exec(`DELETE FROM snapshots WHERE id = ?`, n.ID)
	e.runKind(vms.KindHomeRestore)
	if c := e.count(`SELECT count(*) FROM sync_homes WHERE restoring_snapshot_id IS NOT NULL`); c != 0 {
		t.Error("the home is still restoring")
	}
}

func TestSyncSnapshotDeleteCollectsThePool(t *testing.T) {
	t.Parallel()
	e := newSyncEnv(t)
	v, root := e.pushedHome(map[string]string{"shared.txt": "shared"})
	first := e.homeSnapshot()
	writeFile(t, filepath.Join(root, "own.txt"), "own")
	e.repush(v.ID, root)
	second := e.homeSnapshot()
	if got := len(e.store.Keys(adaSnaps + "blobs/")); got != 2 {
		t.Fatalf("pool holds %d blobs", got)
	}
	if _, err := e.svc.DeleteSnapshot(e.ctx, second.ID); err != nil {
		t.Fatal(err)
	}
	// While it is deleted it no longer counts on its own.
	e.runKind(vms.KindSnapshotDelete)
	if _, err := e.svc.GetSnapshot(e.ctx, second.ID); !errors.Is(err, vms.ErrSnapshotNotFound) {
		t.Errorf("deleted snapshot: %v", err)
	}
	// The blob only it named is gone; the shared one stays for the first.
	if got := len(e.store.Keys(adaSnaps + "blobs/")); got != 1 {
		t.Errorf("pool after a delete holds %d blobs", got)
	}
	if _, ok := e.store.Get(adaSnaps + "manifests/" + second.ID + ".json"); ok {
		t.Error("the deleted snapshot's manifest stayed")
	}
	if _, err := e.svc.DeleteSnapshot(e.ctx, first.ID); err != nil {
		t.Fatal(err)
	}
	e.runKind(vms.KindSnapshotDelete)
	if got := e.store.Keys(adaSnaps); len(got) != 0 {
		t.Errorf("pool after every delete = %v", got)
	}
	var snapBytes int64
	if err := e.st.ReadDB().QueryRow(`SELECT snapshot_bytes FROM sync_homes WHERE user_id = ?`, vmstest.Ada).Scan(&snapBytes); err != nil ||
		snapBytes != 0 {
		t.Errorf("snapshot bytes = %d, %v", snapBytes, err)
	}
}

func TestSyncSnapshotCollectIsCareful(t *testing.T) {
	t.Parallel()
	e := newSyncEnv(t)
	e.pushedHome(map[string]string{"a.txt": "a"})
	keep := e.homeSnapshot()
	gone := e.homeSnapshot()
	// A stray manifest and blob, as a crash between copy and record
	// would leave.
	e.store.Put(adaSnaps+"manifests/stray.json", []byte(`{"version":1,"entries":[]}`))
	e.store.Put(adaSnaps+"blobs/"+strings.Repeat("e", 64), []byte("orphan"))
	e.store.Put(adaSnaps+"other", []byte("x"))
	// A manifest that can't be read stops the collection before any blob
	// goes.
	e.store.Put(adaSnaps+"manifests/"+keep.ID+".json", []byte("{"))
	if _, err := e.svc.DeleteSnapshot(e.ctx, gone.ID); err != nil {
		t.Fatal(err)
	}
	e.runKindAll(vms.KindSnapshotDelete, 1)
	if _, ok := e.store.Get(adaSnaps + "blobs/" + strings.Repeat("e", 64)); !ok {
		t.Error("a blob went while a manifest couldn't be read")
	}
	if _, err := e.svc.GetSnapshot(e.ctx, gone.ID); err != nil {
		t.Errorf("the snapshot went before its collection: %v", err)
	}
	e.store.Put(adaSnaps+"manifests/"+keep.ID+".json", []byte(`{"version":1,"entries":[]}`))
	e.runKind(vms.KindSnapshotDelete)
	if got := e.store.Keys(adaSnaps); !slices.Equal(got, []string{adaSnaps + "manifests/" + keep.ID + ".json", adaSnaps + "other"}) {
		t.Errorf("after collection = %v", got)
	}
}

func TestSyncSnapshotFailures(t *testing.T) {
	t.Parallel()
	e := newSyncEnv(t)
	e.pushedHome(map[string]string{"a.txt": "a"})
	// A push that replaced the home meanwhile deleted the blob (its copy
	// answers 404): the attempt fails and is tried again.
	if _, err := e.svc.TakeHomeSnapshot(e.ctx, vmstest.Ada); err != nil {
		t.Fatal(err)
	}
	e.store.Fail = func(r *http.Request) int {
		if r.Header.Get(objstore.CopySourceHeader) != "" {
			return http.StatusNotFound
		}
		return 0
	}
	j := e.pending(vms.KindSnapshotCreate)[0]
	if j.MaxAttempts != 0 {
		t.Errorf("the queue gives up after %d attempts", j.MaxAttempts)
	}
	if err := e.run(j); err == nil || !strings.Contains(err.Error(), "replaced the home") {
		t.Errorf("first attempt = %v", err)
	}
	// On its last attempt it is dropped, with a feed line, and what it
	// copied is collected.
	e.runKindAll(vms.KindSnapshotCreate, 3)
	if n := e.count(`SELECT count(*) FROM snapshots WHERE source = 'sync'`); n != 0 {
		t.Errorf("snapshots = %d", n)
	}
	if n := e.count(`SELECT count(*) FROM activity_events WHERE action = 'snapshot.fail'`); n != 1 {
		t.Errorf("failure feed lines = %d", n)
	}
	e.store.Fail = nil
	// A home whose manifest is gone fails at once.
	if _, err := e.svc.TakeHomeSnapshot(e.ctx, vmstest.Ada); err != nil {
		t.Fatal(err)
	}
	e.store.Fail = func(r *http.Request) int {
		if strings.HasSuffix(r.URL.Path, "/"+homesync.ManifestKey) {
			return http.StatusNotFound
		}
		return 0
	}
	e.runKindAll(vms.KindSnapshotCreate, 1)
	if n := e.count(`SELECT count(*) FROM activity_events WHERE action = 'snapshot.fail' AND summary LIKE '%nothing pushed%'`); n != 1 {
		t.Errorf("nothing pushed feed lines = %d", n)
	}
}

func TestSyncSnapshotSchedule(t *testing.T) {
	t.Parallel()
	e := newSyncEnv(t)
	tpl := e.template("scheduled", `{"provider": "fake", "image": "img", "regions": ["local"],
		"home": {"mode": "sync", "size": "10M"}, "sync": {"push_interval": "5m"},
		"snapshots": {"schedule": "@daily", "keep": 2}}`)
	e.tplID = tpl.ID
	v, root := e.pushedHome(map[string]string{"a.txt": "a"})
	onDemand := e.homeSnapshot()
	// First seen: the schedule's next time is the first.
	if n, err := e.svc.CheckSchedules(e.ctx); err != nil || n != 0 {
		t.Fatalf("first check = %d, %v", n, err)
	}
	for day := 1; day <= 3; day++ {
		e.clock.Advance(24 * time.Hour)
		writeFile(t, filepath.Join(root, "a.txt"), strings.Repeat("x", day))
		e.repush(v.ID, root)
		if n, err := e.svc.CheckSchedules(e.ctx); err != nil || n != 1 {
			t.Fatalf("day %d check = %d, %v", day, n, err)
		}
		// Once a run: a second check takes nothing.
		if n, _ := e.svc.CheckSchedules(e.ctx); n != 0 {
			t.Errorf("day %d second check = %d", day, n)
		}
		e.runKind(vms.KindSnapshotCreate)
		e.runKind(vms.KindSnapshotDelete)
	}
	list, err := e.svc.Snapshots(e.ctx, vmstest.Ada)
	if err != nil {
		t.Fatal(err)
	}
	var scheduled int
	for _, n := range list {
		if n.Scheduled {
			scheduled++
		}
	}
	if scheduled != 2 || !slices.ContainsFunc(list, func(n vms.Snapshot) bool { return n.ID == onDemand.ID }) {
		t.Errorf("scheduled = %d of %+v", scheduled, list)
	}
	// A quota that refuses skips the run with a feed line.
	e.clock.Advance(24 * time.Hour)
	(*e.cfg).Quotas.Storage = config.SizeQuota{Limit: 1, Action: "block"}
	if n, err := e.svc.CheckSchedules(e.ctx); err != nil || n != 0 {
		t.Errorf("over quota check = %d, %v", n, err)
	}
	if n := e.count(`SELECT count(*) FROM activity_events WHERE action = 'snapshot.skip' AND owner_id = ?`, vmstest.Ada); n != 1 {
		t.Errorf("skip feed lines = %d", n)
	}
	// A home being snapshotted is skipped silently.
	(*e.cfg).Quotas.Storage = config.SizeQuota{Limit: config.Unlimited, Action: "block"}
	if _, err := e.svc.TakeHomeSnapshot(e.ctx, vmstest.Ada); err != nil {
		t.Fatal(err)
	}
	e.clock.Advance(24 * time.Hour)
	if n, err := e.svc.CheckSchedules(e.ctx); err != nil || n != 0 {
		t.Errorf("busy check = %d, %v", n, err)
	}
}

func TestSyncSnapshotKeepSparesARestore(t *testing.T) {
	t.Parallel()
	e := newSyncEnv(t)
	e.pushedHome(map[string]string{"a.txt": "a"})
	old := e.homeSnapshot()
	e.exec(`UPDATE snapshots SET scheduled = 1 WHERE id = ?`, old.ID)
	e.exec(`UPDATE sync_homes SET restoring_snapshot_id = ? WHERE user_id = ?`, old.ID, vmstest.Ada)
	// A scheduled snapshot made while old is restored keeps it.
	e.exec(`UPDATE sync_homes SET restoring_snapshot_id = NULL WHERE user_id = ?`, vmstest.Ada)
	n, err := e.svc.TakeHomeSnapshot(e.ctx, vmstest.Ada)
	if err != nil {
		t.Fatal(err)
	}
	e.exec(`UPDATE snapshots SET scheduled = 1 WHERE id = ?`, n.ID)
	e.exec(`UPDATE jobs SET payload = json_set(payload, '$.keep', 1) WHERE kind = ?`, vms.KindSnapshotCreate)
	e.exec(`UPDATE sync_homes SET restoring_snapshot_id = ? WHERE user_id = ?`, old.ID, vmstest.Ada)
	e.runKind(vms.KindSnapshotCreate)
	if got, _ := e.svc.GetSnapshot(e.ctx, old.ID); got.State != vms.SnapshotAvailable {
		t.Errorf("the snapshot being restored was pruned: %+v", got)
	}
}
