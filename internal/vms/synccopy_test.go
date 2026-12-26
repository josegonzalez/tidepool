package vms_test

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/josegonzalez/tidepool/internal/homesync"
	"github.com/josegonzalez/tidepool/internal/vms"
	"github.com/josegonzalez/tidepool/internal/vms/vmstest"
)

// copySpec is syncSpec whose second server restores a snapshot_copy.
const copySpec = `{"provider": "fake", "image": "img", "regions": ["local"],
	"home": {"mode": "sync", "size": "10M", "excludes": ["node_modules/"], "second_server": "snapshot_copy"},
	"sync": {"push_interval": "5m"}}`

func newCopyEnv(t *testing.T) *syncEnv {
	t.Helper()
	e := newSyncEnv(t)
	e.tplID = e.template("copied", copySpec).ID
	return e
}

func TestSnapshotCopyRestoresTheLatestSnapshot(t *testing.T) {
	t.Parallel()
	e := newCopyEnv(t)
	w, root := e.pushedHome(map[string]string{"a.txt": "snapshotted"})
	n := e.homeSnapshot()
	writeFile(t, filepath.Join(root, "a.txt"), "live")
	e.repush(w.ID, root)
	// The second server is a reader that restores the snapshot, not the
	// live home.
	r := e.server()
	if l := e.lease(r.ID, true); l.Role != vms.SyncReader {
		t.Fatalf("lease = %+v", l)
	}
	dir := t.TempDir()
	if _, err := e.syncOp(r.ID, homesync.OpRestore, dir); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "a.txt")); string(b) != "snapshotted" {
		t.Errorf("a.txt = %q, want the snapshot's", b)
	}
	st, err := e.svc.SyncStatusOf(e.ctx, r)
	if err != nil || st.CopyOf != n.ID || !strings.Contains(st.Copy, n.ID) || !strings.Contains(st.Copy, "never pushed") {
		t.Errorf("status = %+v, %v", st, err)
	}
	if n := e.count(`SELECT count(*) FROM vm_events WHERE vm_id = ? AND detail LIKE '%latest snapshot%'`, r.ID); n != 1 {
		t.Errorf("progress lines = %d", n)
	}
	// It never writes, and the snapshot it restores can't go meanwhile.
	if _, err := e.svc.PresignSync(e.ctx, r.ID, "", []homesync.Op{{Op: "PUT", Key: homesync.ManifestKey, Size: 1}}); !errors.Is(err,
		vms.ErrNotLeaseHolder) {
		t.Errorf("a copy's write: %v", err)
	}
	if _, err := e.svc.DeleteSnapshot(e.ctx, n.ID); err == nil {
		t.Error("the snapshot a server restores was deleted")
	}
	// The writer's status names no copy.
	if st, _ := e.svc.SyncStatusOf(e.ctx, w); st.Copy != "" || st.CopyOf != "" {
		t.Errorf("writer status = %+v", st)
	}
}

func TestSnapshotCopyFallsBackToTheLiveHome(t *testing.T) {
	t.Parallel()
	e := newCopyEnv(t)
	e.pushedHome(map[string]string{"a.txt": "live"})
	r := e.server()
	if l := e.lease(r.ID, true); l.Role != vms.SyncReader {
		t.Fatalf("lease = %+v", l)
	}
	dir := t.TempDir()
	if _, err := e.syncOp(r.ID, homesync.OpRestore, dir); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "a.txt")); string(b) != "live" {
		t.Errorf("a.txt = %q", b)
	}
	st, err := e.svc.SyncStatusOf(e.ctx, r)
	if err != nil || st.CopyOf != "" || !strings.Contains(st.Copy, "no snapshot yet") {
		t.Errorf("status = %+v, %v", st, err)
	}
}

func TestSnapshotCopyCheckedOps(t *testing.T) {
	t.Parallel()
	e := newCopyEnv(t)
	e.pushedHome(map[string]string{"a.txt": "a"})
	e.homeSnapshot()
	r := e.server()
	e.lease(r.ID, true)
	// A copy's reader may still name only a home's keys: never another
	// snapshot's manifest or key outside its prefix.
	for _, key := range []string{"manifests/x.json", "../home-snapshots/u1/blobs/" + strings.Repeat("a", 64), "blobs/x"} {
		if _, err := e.svc.PresignSync(e.ctx, r.ID, "", []homesync.Op{{Op: "GET", Key: key}}); err == nil {
			t.Errorf("presigned %q", key)
		}
	}
	signed, err := e.svc.PresignSync(e.ctx, r.ID, "", []homesync.Op{{Op: "GET", Key: homesync.ManifestKey},
		{Op: "LIST", Key: homesync.BlobsPrefix}})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(signed[0].URL, "/home-snapshots/") || !strings.Contains(signed[0].URL, "/manifests/") ||
		!strings.Contains(signed[1].URL, "home-snapshots") {
		t.Errorf("copy URLs = %v", signed)
	}
	// It never writes, to the snapshot least of all.
	if _, err := e.svc.PresignSync(e.ctx, r.ID, "", []homesync.Op{{Op: "PUT", Key: homesync.ManifestKey, Size: 2}}); err == nil {
		t.Error("a copy's reader presigned a write")
	}
	if _, err := e.svc.PresignCopyOp(vmstest.Ada, "x", homesync.Op{Op: "PUT", Key: homesync.ManifestKey, Size: 2}); !errors.Is(err,
		vms.ErrNotLeaseHolder) {
		t.Errorf("a copy's write = %v", err)
	}
}
