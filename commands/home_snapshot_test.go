package commands

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"regexp"
	"strings"
	"testing"

	"github.com/josegonzalez/tidepool/internal/homesync"
	"github.com/josegonzalez/tidepool/internal/objstore/objstoretest"
	"github.com/josegonzalez/tidepool/internal/vms/vmstest"
)

// TestHomeSnapshotCLI snapshots a sync home and restores it from the
// snapshot. It sets the environment and swaps stdout, so it isn't
// parallel.
func TestHomeSnapshotCLI(t *testing.T) {
	s := newServersAPIOn(t, nil)
	s.useToken(t, "bob")
	f := objstoretest.New(t, s.Clock.Now)
	s.ObjectStorage(f.Config(), "")
	body := []byte("hello")
	sum := sha256.Sum256(body)
	hash := hex.EncodeToString(sum[:])
	man, _ := json.Marshal(homesync.Manifest{Version: homesync.ManifestVersion, Entries: []homesync.Entry{
		{Path: "a.txt", Type: homesync.TypeFile, Mode: 0o644, Size: int64(len(body)), Hash: hash}}})
	f.Put(homesync.Prefix("", vmstest.Bob)+homesync.ManifestKey, man)
	f.Put(homesync.Prefix("", vmstest.Bob)+homesync.BlobKey(hash), body)
	if _, err := s.Store.DB().Exec(`INSERT INTO sync_homes (user_id, measured_bytes, measured_keys, updated_at) VALUES (?, 10, 2, ?)`,
		vmstest.Bob, s.Clock.Now()); err != nil {
		t.Fatal(err)
	}
	out := ok(t, "home", "snapshot")
	id := regexp.MustCompile(`snapshot ([a-z2-7]{26}) of the sync home of bob`).FindStringSubmatch(out)
	if id == nil {
		t.Fatalf("home snapshot = %q", out)
	}
	s.RunAll()
	if out := ok(t, "home", "snapshot", "--json"); !strings.Contains(out, `"source": "sync"`) {
		t.Errorf("home snapshot --json = %q", out)
	}
	s.RunAll()
	// Another user's needs a user the server knows.
	if out := fail(t, "home", "snapshot", "--user", "grace"); out == "" {
		t.Error("an unknown user was snapshotted")
	}
	if out := fail(t, "snapshots", "restore", id[1], "--sync-home", "--name", "x"); !strings.Contains(out, "--sync-home takes no") {
		t.Errorf("restore with both = %q", out)
	}
	if out := ok(t, "snapshots", "restore", id[1], "--sync-home"); !strings.Contains(out, "keeps the home as it was") {
		t.Errorf("restore --sync-home = %q", out)
	}
	s.RunAll()
	if out := ok(t, "snapshots", "restore", id[1], "--sync-home", "--json"); !strings.Contains(out, `"before_snapshot"`) {
		t.Errorf("restore --sync-home --json = %q", out)
	}
	s.RunAll()
	// A home whose measurement found nothing still gets a snapshot first.
	if _, err := s.Store.DB().Exec(`UPDATE sync_homes SET measured_keys = 0 WHERE user_id = ?`, vmstest.Bob); err != nil {
		t.Fatal(err)
	}
	if out := ok(t, "snapshots", "restore", id[1], "--sync-home"); !strings.Contains(out, "keeps the home") {
		t.Errorf("restore of an empty home = %q", out)
	}
	if out := fail(t, "snapshots", "restore", "nope", "--sync-home"); out == "" {
		t.Error("an unknown snapshot was restored")
	}
}
