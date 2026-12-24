package vms_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/homesync"
	"github.com/josegonzalez/tidepool/internal/vms"
	"github.com/josegonzalez/tidepool/internal/vms/vmstest"
)

func TestRestoreHomeJobGoneIsEnded(t *testing.T) {
	t.Parallel()
	e := newSyncEnv(t)
	v, _ := e.pushedHome(map[string]string{"a.txt": "a"})
	n := e.homeSnapshot()
	e.stopPushed(v.ID)
	res, err := e.svc.RestoreHome(e.ctx, n.ID)
	if err != nil {
		t.Fatal(err)
	}
	// A restore retries until it ends itself.
	if c := e.count(`SELECT count(*) FROM jobs WHERE kind = ? AND max_attempts = 0`, vms.KindHomeRestore); c != 1 {
		t.Errorf("restore jobs retrying forever = %d", c)
	}
	// While its job is pending the sweep leaves it.
	if _, err := e.svc.Sweep(e.ctx); err != nil {
		t.Fatal(err)
	}
	if c := e.count(`SELECT count(*) FROM sync_homes WHERE restoring_snapshot_id IS NOT NULL`); c != 1 {
		t.Fatal("the sweep ended a restore whose job is pending")
	}
	// The queue failed it anyway, as its worker stopped: the sweep ends
	// it, dropping the snapshot first.
	e.exec(`UPDATE jobs SET state = 'failed' WHERE kind = ?`, vms.KindHomeRestore)
	if n, err := e.svc.Sweep(e.ctx); err != nil || n != 1 {
		t.Fatalf("sweep = %d, %v", n, err)
	}
	if c := e.count(`SELECT count(*) FROM sync_homes WHERE restoring_snapshot_id IS NOT NULL`); c != 0 {
		t.Error("the home is still restoring")
	}
	if _, err := e.svc.GetSnapshot(e.ctx, res.Before.ID); !errors.Is(err, vms.ErrSnapshotNotFound) {
		t.Errorf("the snapshot first stayed: %v", err)
	}
	if c := e.count(`SELECT count(*) FROM activity_events WHERE action = 'home.restore_fail' AND summary LIKE '%job stopped%'`); c != 1 {
		t.Errorf("restore failure feed lines = %d", c)
	}
	if _, _, err := e.svc.Start(e.ctx, v.ID); err != nil {
		t.Errorf("start after the sweep: %v", err)
	}
	// A stuck restore whose snapshot row is gone just ends.
	e.exec(`UPDATE sync_homes SET restoring_snapshot_id = 'gone' WHERE user_id = ?`, vmstest.Ada)
	if n, err := e.svc.Sweep(e.ctx); err != nil || n != 1 {
		t.Errorf("sweep of a gone snapshot = %d, %v", n, err)
	}
	if c := e.count(`SELECT count(*) FROM sync_homes WHERE restoring_snapshot_id IS NOT NULL`); c != 0 {
		t.Error("the home is still restoring a gone snapshot")
	}
}

func TestVolumeRestoreJobGoneIsEnded(t *testing.T) {
	t.Parallel()
	e := snapEnv(t)
	_, data := e.withData()
	n := e.snapshot(data.ID)
	vol, err := e.svc.RestoreSnapshot(e.ctx, n.ID, vms.RestoreRequest{Name: "copy"})
	if err != nil {
		t.Fatal(err)
	}
	if c := e.count(`SELECT count(*) FROM jobs WHERE kind = ? AND max_attempts = 0`, vms.KindVolumeRestore); c != 1 {
		t.Errorf("restore jobs retrying forever = %d", c)
	}
	e.exec(`UPDATE jobs SET state = 'failed' WHERE kind = ?`, vms.KindVolumeRestore)
	if n, err := e.svc.Sweep(e.ctx); err != nil || n != 1 {
		t.Fatalf("sweep = %d, %v", n, err)
	}
	if _, err := e.svc.GetVolume(e.ctx, vol.ID); !errors.Is(err, vms.ErrVolumeNotFound) {
		t.Errorf("a restore the provider was never asked for stayed: %v", err)
	}
	// One whose provider call began is kept lost.
	vol, err = e.svc.RestoreSnapshot(e.ctx, n.ID, vms.RestoreRequest{Name: "copy2"})
	if err != nil {
		t.Fatal(err)
	}
	e.exec(`UPDATE volumes SET create_called_at = ? WHERE id = ?`, e.clock.Now(), vol.ID)
	e.exec(`UPDATE jobs SET state = 'failed' WHERE kind = ?`, vms.KindVolumeRestore)
	if _, err := e.svc.Sweep(e.ctx); err != nil {
		t.Fatal(err)
	}
	if got, _ := e.svc.GetVolume(e.ctx, vol.ID); got.State != vms.VolumeLost {
		t.Errorf("restore = %+v", got)
	}
}

func TestSyncSnapshotSizeIsWhatIsStored(t *testing.T) {
	t.Parallel()
	e := newSyncEnv(t)
	big := strings.Repeat("x", 10_000)
	e.pushedHome(map[string]string{"big.bin": big, "small.txt": "s", "copy.bin": big})
	// The agent writes the manifest: sizes in it count for nothing.
	man := e.manifestAt(adaHome + homesync.ManifestKey)
	for i := range man.Entries {
		man.Entries[i].Size = 0
	}
	body, _ := json.Marshal(man)
	e.store.Put(adaHome+homesync.ManifestKey, body)
	n := e.homeSnapshot()
	// Each blob once, at the size object storage lists.
	if n.SizeBytes != 10_001 || n.SourceSizeBytes != 10_001 {
		t.Errorf("snapshot sizes = %d, %d", n.SizeBytes, n.SourceSizeBytes)
	}
	// A second snapshot sharing the pool's blobs is sized the same.
	if again := e.homeSnapshot(); again.SizeBytes != 10_001 {
		t.Errorf("second snapshot size = %d", again.SizeBytes)
	}
}

func TestSyncSnapshotLimits(t *testing.T) {
	t.Parallel()
	e := newSyncEnv(t)
	v, _ := e.pushedHome(map[string]string{"a.txt": "a", "b.txt": "b"})
	n := e.homeSnapshot()
	// The pool and the home hold at most twice the home's object limit.
	e.svc.SetMaxSyncObjects(2)
	_, err := e.svc.TakeHomeSnapshot(e.ctx, vmstest.Ada)
	wantConflict(t, err, "too many files")
	e.stopPushed(v.ID)
	_, err = e.svc.RestoreHome(e.ctx, n.ID)
	wantConflict(t, err, "too many files")
	if c := e.count(`SELECT count(*) FROM sync_homes WHERE restoring_snapshot_id IS NOT NULL`); c != 0 {
		t.Error("a refused restore left the home restoring")
	}
	e.svc.SetMaxSyncObjects(0)
	// At most maxOnDemandSnapshots on-demand snapshots are kept.
	for i := range 19 {
		e.exec(`INSERT INTO snapshots (id, source, volume_id, owner_id, kind, provider_id, region, source_size_bytes, size_bytes,
			size_reported, state, scheduled, created_at, updated_at) VALUES (?, 'sync', '', ?, 'home', '', '', 1, 1, 1, 'available', 0, ?, ?)`,
			fmt.Sprintf("od%02d", i), vmstest.Ada, e.clock.Now(), e.clock.Now())
	}
	_, err = e.svc.TakeHomeSnapshot(e.ctx, vmstest.Ada)
	wantConflict(t, err, "the most it may keep")
	e.exec(`DELETE FROM snapshots WHERE id LIKE 'od%'`)
	// Snapshots taken before a restore keep the last keepBeforeRestore,
	// never the one being restored.
	for i := range 5 {
		e.exec(`INSERT INTO snapshots (id, source, volume_id, owner_id, kind, provider_id, region, source_size_bytes, size_bytes,
			size_reported, state, scheduled, before_restore, note, created_at, updated_at) VALUES (?, 'sync', '', ?, 'home', '', '', 1, 1, 1,
			'available', 0, 1, 'before restore of x', ?, ?)`,
			fmt.Sprintf("br%d", i), vmstest.Ada, e.clock.Now().Add(time.Duration(i-10)*time.Minute), e.clock.Now())
	}
	// Restoring n takes a sixth, and the oldest, br0, is pruned.
	if _, err := e.svc.RestoreHome(e.ctx, n.ID); err != nil {
		t.Fatal(err)
	}
	e.runKind(vms.KindHomeRestore)
	if c := e.count(`SELECT count(*) FROM snapshots WHERE before_restore = 1 AND state = 'available'`); c != 5 {
		t.Errorf("kept snapshots taken before a restore = %d", c)
	}
	if c := e.count(`SELECT count(*) FROM snapshots WHERE id = 'br0' AND state = 'deleting'`); c != 1 {
		t.Error("the oldest snapshot taken before a restore wasn't pruned")
	}
}

func TestSyncSnapshotRateLimit(t *testing.T) {
	t.Parallel()
	e := newSyncEnv(t)
	// A refused take doesn't count.
	if _, err := e.svc.TakeHomeSnapshot(e.ctx, vmstest.Ada); err == nil {
		t.Fatal("a home with nothing pushed was snapshotted")
	}
	v, _ := e.pushedHome(map[string]string{"a.txt": "a"})
	var last vms.Snapshot
	for range 9 {
		last = e.homeSnapshot()
	}
	e.stopPushed(v.ID)
	// A restore counts too.
	if _, err := e.svc.RestoreHome(e.ctx, last.ID); err != nil {
		t.Fatal(err)
	}
	e.runKind(vms.KindHomeRestore)
	_, err := e.svc.TakeHomeSnapshot(e.ctx, vmstest.Ada)
	var rl *vms.RateLimitedError
	if !errors.As(err, &rl) || rl.RetryAfter <= 0 || rl.RetryAfter > time.Hour || !strings.Contains(err.Error(), "an hour") {
		t.Fatalf("eleventh = %v", err)
	}
	if _, err := e.svc.RestoreHome(e.ctx, last.ID); !errors.As(err, &rl) {
		t.Errorf("restore past the limit = %v", err)
	}
	e.clock.Advance(time.Hour)
	if _, err := e.svc.TakeHomeSnapshot(e.ctx, vmstest.Ada); err != nil {
		t.Errorf("after an hour = %v", err)
	}
	// The schedule isn't limited, and other users have their own budget.
	if _, err := e.svc.TakeHomeSnapshot(e.ctx, vmstest.Bob); errors.As(err, &rl) {
		t.Errorf("bob was limited by ada's snapshots")
	}
}

func TestRestoreHomeUnpushedHolder(t *testing.T) {
	t.Parallel()
	e := newSyncEnv(t)
	v, _ := e.pushedHome(map[string]string{"a.txt": "a"})
	n := e.homeSnapshot()
	e.exec(`UPDATE vms SET state = 'stopped' WHERE id = ?`, v.ID)
	e.exec(`UPDATE sync_homes SET unpushed = 1 WHERE user_id = ?`, vmstest.Ada)
	_, err := e.svc.RestoreHome(e.ctx, n.ID)
	wantConflict(t, err, "start it so it pushes them, or ask an admin to force its terminate")
}

func TestLockPoolWaitsForItsContext(t *testing.T) {
	t.Parallel()
	e := newSyncEnv(t)
	unlock, err := e.svc.LockPool(e.ctx, vmstest.Ada)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(e.ctx)
	cancel()
	if _, err := e.svc.LockPool(ctx, vmstest.Ada); !errors.Is(err, context.Canceled) {
		t.Errorf("a held pool = %v", err)
	}
	unlock()
	if _, err := e.svc.LockPool(ctx, vmstest.Ada); !errors.Is(err, context.Canceled) {
		t.Errorf("a free pool with a done context = %v", err)
	}
	if again, err := e.svc.LockPool(e.ctx, vmstest.Ada); err != nil {
		t.Errorf("a free pool = %v", err)
	} else {
		again()
	}
}
