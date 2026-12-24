package vms_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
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

// blobOf puts body under prefix's blobs and returns its hash.
func (e *syncEnv) blobOf(prefix, body string) string {
	sum := sha256.Sum256([]byte(body))
	h := hex.EncodeToString(sum[:])
	e.store.Put(prefix+homesync.BlobKey(h), []byte(body))
	return h
}

// uploadUnmeasured adds n files to Ada's home as an agent's presigned
// uploads would, without the home being measured.
func (e *syncEnv) uploadUnmeasured(n int) {
	e.t.Helper()
	man := e.manifestAt(adaHome + homesync.ManifestKey)
	for i := range n {
		body := fmt.Sprintf("new-%d", i)
		man.Entries = append(man.Entries, homesync.Entry{Path: fmt.Sprintf("n%d", i), Type: homesync.TypeFile, Mode: 0o644,
			Size: int64(len(body)), Hash: e.blobOf(adaHome, body)})
	}
	b, err := json.Marshal(man)
	if err != nil {
		e.t.Fatal(err)
	}
	e.store.Put(adaHome+homesync.ManifestKey, b)
}

// homeSnapshotFails takes a snapshot of Ada's sync home, runs its job
// and checks it was dropped with want in its feed line.
func (e *syncEnv) homeSnapshotFails(want string) {
	e.t.Helper()
	n, err := e.svc.TakeHomeSnapshot(e.ctx, vmstest.Ada)
	if err != nil {
		e.t.Fatal(err)
	}
	e.runKind(vms.KindSnapshotCreate)
	if _, err := e.svc.GetSnapshot(e.ctx, n.ID); !errors.Is(err, vms.ErrSnapshotNotFound) {
		e.t.Errorf("the snapshot stayed: %v", err)
	}
	if c := e.count(`SELECT count(*) FROM activity_events WHERE action = 'snapshot.fail' AND summary LIKE ?`, "%"+want+"%"); c != 1 {
		e.t.Errorf("failure lines with %q = %d", want, c)
	}
	if len(e.pending(vms.KindSnapshotCreate)) != 0 {
		e.t.Error("the failed snapshot retries")
	}
}

func TestSyncSnapshotCapUnmeasuredUploads(t *testing.T) {
	t.Parallel()
	e := newSyncEnv(t)
	e.svc.SetMaxSyncObjects(10) // the pool and home hold at most 20
	e.pushedHome(map[string]string{"a.txt": "a"})
	if n := e.homeSnapshot(); n.State != vms.SnapshotAvailable {
		t.Fatalf("first snapshot %s", n.State)
	}
	// The home took more files than its measurement says: the copy
	// checks the cap again and fails the snapshot for good.
	e.uploadUnmeasured(25)
	e.homeSnapshotFails("most files")
	if keys := e.store.Keys(adaSnaps); len(keys) != 2 {
		t.Errorf("pool keys = %d, want the first snapshot's blob and manifest", len(keys))
	}
}

func TestSyncSnapshotCapCountsPresignedKeys(t *testing.T) {
	t.Parallel()
	e := newSyncEnv(t)
	e.svc.SetMaxSyncObjects(10)
	e.pushedHome(map[string]string{"a.txt": "a"})
	now := e.clock.Now().UTC()
	for i := range 20 {
		expires := now.Add(time.Hour)
		if i%2 == 0 {
			expires = now.Add(-time.Minute) // expired: not counted
		}
		e.exec(`INSERT INTO sync_presigns (user_id, key, bytes, presigned_at, expires_at) VALUES (?, ?, 1, ?, ?)`,
			vmstest.Ada, fmt.Sprintf("blobs/k%d", i), now, expires)
	}
	if _, err := e.svc.TakeHomeSnapshot(e.ctx, vmstest.Ada); err != nil {
		t.Fatalf("10 unexpired keys refused: %v", err)
	}
	e.runKind(vms.KindSnapshotCreate)
	e.exec(`UPDATE sync_presigns SET expires_at = ?`, now.Add(time.Hour))
	_, err := e.svc.TakeHomeSnapshot(e.ctx, vmstest.Ada)
	if !errors.Is(err, vms.ErrVolumeState) || !strings.Contains(err.Error(), "too many files") {
		t.Errorf("20 presigned keys = %v", err)
	}
}

func TestSyncSnapshotCapHomeListing(t *testing.T) {
	t.Parallel()
	e := newSyncEnv(t)
	e.svc.SetMaxSyncObjects(10)
	e.pushedHome(map[string]string{"a.txt": "a"})
	for i := range int(10 + vms.MaxSyncBatch) {
		e.blobOf(adaHome, fmt.Sprintf("extra-%d", i))
	}
	e.homeSnapshotFails("the sync home holds more than 210 files")
}

func TestSyncSnapshotPoolPastTheListingLimit(t *testing.T) {
	t.Parallel()
	e := newSyncEnv(t)
	e.svc.SetMaxSyncObjects(10) // the pool listing counts at most 420
	e.pushedHome(map[string]string{"a.txt": "a"})
	s0 := e.homeSnapshot()
	limit := 2 * (10 + vms.MaxSyncBatch)
	for i := range limit + 30 {
		e.blobOf(adaSnaps, fmt.Sprintf("orphan-%d%s", i, strings.Repeat("x", i%7)))
	}
	// A measure past the limit counts it high and stays stale.
	e.exec(`UPDATE sync_homes SET snapshot_stale = 1`)
	if _, err := e.svc.SweepSync(e.ctx); err != nil {
		t.Fatal(err)
	}
	var keys, bytes, stale int64
	read := func() {
		t.Helper()
		if err := e.st.DB().QueryRow(`SELECT snapshot_keys, snapshot_bytes, snapshot_stale FROM sync_homes WHERE user_id = ?`,
			vmstest.Ada).Scan(&keys, &bytes, &stale); err != nil {
			t.Fatal(err)
		}
	}
	read()
	var largest int64
	for _, k := range e.store.Keys(adaSnaps) {
		v, _ := e.store.Get(k)
		largest = max(largest, int64(len(v)))
	}
	if keys <= int64(limit) || stale != 1 || bytes < keys*largest {
		t.Errorf("pool past the limit measured as %d keys, %d bytes (largest %d), stale %d", keys, bytes, largest, stale)
	}
	// New snapshots are refused, and deleting one collects the pool.
	if _, err := e.svc.TakeHomeSnapshot(e.ctx, vmstest.Ada); !errors.Is(err, vms.ErrVolumeState) {
		t.Errorf("snapshot of a full pool = %v", err)
	}
	if _, err := e.svc.DeleteSnapshot(e.ctx, s0.ID); err != nil {
		t.Fatal(err)
	}
	e.runKind(vms.KindSnapshotDelete)
	read()
	if keys != 0 || bytes != 0 || stale != 0 || len(e.store.Keys(adaSnaps)) != 0 {
		t.Errorf("collected pool = %d keys, %d bytes, stale %d, %d stored", keys, bytes, stale, len(e.store.Keys(adaSnaps)))
	}
}

func TestSyncSnapshotCopyOfAPoolPastTheListingLimit(t *testing.T) {
	t.Parallel()
	e := newSyncEnv(t)
	e.svc.SetMaxSyncObjects(10)
	e.pushedHome(map[string]string{"a.txt": "a"})
	for i := range 2*(10+vms.MaxSyncBatch) + 1 {
		e.blobOf(adaSnaps, fmt.Sprintf("orphan-%d", i))
	}
	// The pool's measurement lags, so the take is let through; the copy
	// finds the pool full, fails, and its collect shrinks the pool.
	e.homeSnapshotFails("most files")
	if keys := e.store.Keys(adaSnaps); len(keys) != 0 {
		t.Errorf("pool keys after the collect = %d", len(keys))
	}
}

func TestMeasureStalePoolsSkipsABusyPool(t *testing.T) {
	t.Parallel()
	e := newSyncEnv(t)
	e.pushedHome(map[string]string{"a.txt": "a"})
	e.homeSnapshot()
	e.exec(`UPDATE sync_homes SET snapshot_stale = 1`)
	unlock, err := e.svc.LockPool(e.ctx, vmstest.Ada)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.SweepSync(e.ctx); err != nil {
		t.Fatal(err)
	}
	if c := e.count(`SELECT count(*) FROM sync_homes WHERE snapshot_stale = 1`); c != 1 {
		t.Error("the sweep measured a pool another held")
	}
	unlock()
	if _, err := e.svc.SweepSync(e.ctx); err != nil {
		t.Fatal(err)
	}
	if c := e.count(`SELECT count(*) FROM sync_homes WHERE snapshot_stale = 1`); c != 0 {
		t.Error("the sweep left a free pool stale")
	}
}

func TestRestoreCancelledIsEndedAtOnce(t *testing.T) {
	t.Parallel()
	e := newSyncEnv(t)
	v, _ := e.pushedHome(map[string]string{"a.txt": "a"})
	n := e.homeSnapshot()
	e.stopPushed(v.ID)
	if _, err := e.svc.RestoreHome(e.ctx, n.ID); err != nil {
		t.Fatal(err)
	}
	j := e.pending(vms.KindHomeRestore)[0]
	// A shutdown cuts the attempt short: the restore goes on.
	ctx, cancel := context.WithCancel(e.ctx)
	cancel()
	if err := e.svc.RunJob(ctx, j); err == nil {
		t.Fatal("a cut-short attempt succeeded")
	}
	if c := e.count(`SELECT count(*) FROM sync_homes WHERE restoring_snapshot_id IS NOT NULL`); c != 1 {
		t.Fatal("a shutdown ended the restore")
	}
	// A cancel of its job ends it once the handler returns.
	e.exec(`UPDATE jobs SET state = 'cancelled' WHERE id = ?`, j.ID)
	if err := e.svc.RunJob(ctx, j); err == nil {
		t.Fatal("a cancelled attempt succeeded")
	}
	if c := e.count(`SELECT count(*) FROM sync_homes WHERE restoring_snapshot_id IS NOT NULL`); c != 0 {
		t.Error("the cancelled restore is still going")
	}
}

func TestLockPoolGivesUpWhenItsContextEnds(t *testing.T) {
	t.Parallel()
	e := newSyncEnv(t)
	unlock, err := e.svc.LockPool(e.ctx, vmstest.Ada)
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	ctx, cancel := context.WithTimeout(e.ctx, time.Millisecond)
	defer cancel()
	if _, err := e.svc.LockPool(ctx, vmstest.Ada); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("waiting on a held pool = %v", err)
	}
}

func TestSyncSnapshotStoreFaults(t *testing.T) {
	t.Parallel()
	e := newSyncEnv(t)
	e.pushedHome(map[string]string{"a.txt": "a"})
	e.homeSnapshot()
	e.exec(`ALTER TABLE sync_presigns RENAME TO sync_presigns_away`)
	if _, err := e.svc.TakeHomeSnapshot(e.ctx, vmstest.Ada); err == nil {
		t.Error("a take without its presigns succeeded")
	}
	e.exec(`ALTER TABLE sync_presigns_away RENAME TO sync_presigns`)
	e.exec(`ALTER TABLE sync_homes RENAME COLUMN snapshot_stale TO stale_away`)
	if _, err := e.svc.SweepSync(e.ctx); err == nil {
		t.Error("a sync sweep without the stale column succeeded")
	}
	e.exec(`ALTER TABLE sync_homes RENAME COLUMN stale_away TO snapshot_stale`)
	e.exec(`ALTER TABLE sync_homes RENAME COLUMN restoring_snapshot_id TO restoring_away`)
	if _, err := e.svc.Sweep(e.ctx); err == nil {
		t.Error("a sweep without the restoring column succeeded")
	}
	e.exec(`ALTER TABLE sync_homes RENAME COLUMN restoring_away TO restoring_snapshot_id`)
}
