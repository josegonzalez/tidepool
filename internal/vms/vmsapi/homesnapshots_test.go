package vmsapi_test

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/homesync"
	"github.com/josegonzalez/tidepool/internal/objstore/objstoretest"
	"github.com/josegonzalez/tidepool/internal/vms/vmstest"
)

// pushedHome puts a pushed sync home for the user straight into a fake
// object store, as a push would have left it, and measures it.
func pushedHome(t *testing.T, h *harness, userID string) *objstoretest.Fake {
	t.Helper()
	f := objstoretest.New(t, h.Clock.Now)
	h.ObjectStorage(f.Config(), "")
	body := []byte("hello")
	sum := sha256.Sum256(body)
	hash := hex.EncodeToString(sum[:])
	man, _ := json.Marshal(homesync.Manifest{Version: homesync.ManifestVersion, Entries: []homesync.Entry{
		{Path: "a.txt", Type: homesync.TypeFile, Mode: 0o644, Size: int64(len(body)), Hash: hash}}})
	f.Put(homesync.Prefix("", userID)+homesync.ManifestKey, man)
	f.Put(homesync.Prefix("", userID)+homesync.BlobKey(hash), body)
	h.exec(t, `INSERT INTO sync_homes (user_id, measured_bytes, measured_keys, updated_at) VALUES (?, ?, 2, ?)`,
		userID, len(man)+len(body), h.Clock.Now())
	return f
}

func TestHomeSnapshotsAPI(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	pushedHome(t, h, vmstest.Bob)
	var n gen.Snapshot
	h.expect("bob", http.MethodPost, "/api/me/home/snapshots", "", http.StatusAccepted).JSON(t, &n)
	if n.Source != gen.SnapshotSourceSync || n.State != gen.SnapshotStateCreating || n.VolumeId != "" || n.OwnerId != vmstest.Bob {
		t.Fatalf("snapshot = %+v", n)
	}
	if code(t, h.expect("bob", http.MethodPost, "/api/me/home/snapshots", "", http.StatusConflict)) != "conflict" {
		t.Error("a second snapshot wasn't a conflict")
	}
	// Only an admin snapshots another user's home; a token limited to
	// servers snapshots none.
	h.expect("bob", http.MethodPost, "/api/users/"+vmstest.Ada+"/home/snapshots", "", http.StatusForbidden)
	h.expect("ada", http.MethodPost, "/api/users/nobody/home/snapshots", "", http.StatusNotFound)
	h.expect("bob", http.MethodPost, "/api/me/home/snapshots", "", http.StatusForbidden, "X-Test-Servers", "x")
	h.expect("ada", http.MethodPost, "/api/users/"+vmstest.Bob+"/home/snapshots", "", http.StatusForbidden, "X-Test-Servers", "x")
	h.RunAll()
	h.expect("bob", http.MethodGet, "/api/snapshots/"+n.Id, "", http.StatusOK).JSON(t, &n)
	if n.State != gen.SnapshotStateAvailable || n.SourceSizeBytes != 5 {
		t.Fatalf("taken = %+v", n)
	}
	var admin gen.Snapshot
	h.expect("ada", http.MethodPost, "/api/users/"+vmstest.Bob+"/home/snapshots", "", http.StatusAccepted).JSON(t, &admin)
	if admin.OwnerId != vmstest.Bob || admin.Source != gen.SnapshotSourceSync {
		t.Errorf("admin's snapshot = %+v", admin)
	}
	h.RunAll()
	// A limited token sees no sync home snapshot.
	var list gen.SnapshotList
	h.expect("bob", http.MethodGet, "/api/snapshots", "", http.StatusOK, "X-Test-Servers", "x").JSON(t, &list)
	if len(list.Items) != 0 {
		t.Errorf("limited list = %+v", list)
	}
	h.expect("bob", http.MethodPost, "/api/snapshots/"+n.Id+"/restore-home", "", http.StatusForbidden, "X-Test-Servers", "x")
	// A sync home's snapshot restores only into the home.
	h.expect("bob", http.MethodPost, "/api/snapshots/"+n.Id+"/restore", `{"kind":"home"}`, http.StatusConflict)
	// Another user can't read, delete or restore it.
	h.exec(t, `UPDATE snapshots SET owner_id = ? WHERE id = ?`, vmstest.Ada, n.Id)
	h.expect("bob", http.MethodGet, "/api/snapshots/"+n.Id, "", http.StatusNotFound)
	h.expect("bob", http.MethodDelete, "/api/snapshots/"+n.Id, "", http.StatusNotFound)
	h.expect("bob", http.MethodPost, "/api/snapshots/"+n.Id+"/restore-home", "", http.StatusNotFound)
	h.exec(t, `UPDATE snapshots SET owner_id = ? WHERE id = ?`, vmstest.Bob, n.Id)
	// The restore takes a snapshot of the home first.
	var res gen.HomeRestore
	h.expect("bob", http.MethodPost, "/api/snapshots/"+n.Id+"/restore-home", "", http.StatusAccepted).JSON(t, &res)
	if res.Snapshot.Id != n.Id || res.BeforeSnapshot == nil || res.BeforeSnapshot.Note == nil ||
		*res.BeforeSnapshot.Note != "before restore of "+n.Id {
		t.Fatalf("restore = %+v", res)
	}
	h.expect("bob", http.MethodPost, "/api/snapshots/"+n.Id+"/restore-home", "", http.StatusConflict)
	h.RunAll()
	h.expect("bob", http.MethodPost, "/api/snapshots/nope/restore-home", "", http.StatusNotFound)
	// Object storage that isn't configured.
	h.Config.Storage.ObjectStorage = config.ObjectStorage{}
	h.expect("bob", http.MethodPost, "/api/me/home/snapshots", "", http.StatusBadRequest)
}

func TestRestoreHomeOfAVolumeSnapshotAPI(t *testing.T) {
	t.Parallel()
	h := snapHarness(t)
	pushedHome(t, h, vmstest.Bob)
	a := h.stoppedServer("alpha")
	data := dataVolume(t, a)
	var n gen.Snapshot
	h.expect("bob", http.MethodPost, "/api/volumes/"+data.Id+"/snapshots", "", http.StatusAccepted).JSON(t, &n)
	h.RunAll()
	if n.Source != gen.SnapshotSourceVolume {
		t.Errorf("source = %s", n.Source)
	}
	h.expect("bob", http.MethodPost, "/api/snapshots/"+n.Id+"/restore-home", "", http.StatusConflict)
}

func TestHomeSnapshotsRateLimitAPI(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	pushedHome(t, h, vmstest.Bob)
	for range 10 {
		h.expect("bob", http.MethodPost, "/api/me/home/snapshots", "", http.StatusAccepted)
		h.RunAll()
	}
	w := h.expect("bob", http.MethodPost, "/api/me/home/snapshots", "", http.StatusTooManyRequests)
	if code(t, w) != "rate_limited" {
		t.Error("the eleventh snapshot in an hour wasn't rate limited")
	}
}
