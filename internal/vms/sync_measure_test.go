package vms_test

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/homesync"
	"github.com/josegonzalez/tidepool/internal/objstore"
	"github.com/josegonzalez/tidepool/internal/vms"
	"github.com/josegonzalez/tidepool/internal/vms/vmstest"
)

// measured reads the home's measured bytes and presigned totals.
func (e *syncEnv) measured() (bytes, pending, keys int64) {
	e.t.Helper()
	if err := e.st.ReadDB().QueryRow(`SELECT measured_bytes, pending_bytes, pending_keys FROM sync_homes WHERE user_id = ?`,
		vmstest.Ada).Scan(&bytes, &pending, &keys); err != nil {
		e.t.Fatal(err)
	}
	return bytes, pending, keys
}

func TestSyncStopKeepsTheChangesWhenTheStopFails(t *testing.T) {
	t.Parallel()
	e := newSyncEnv(t)
	v := e.writer()
	e.failPushes()
	// The last attempt's push and the provider's stop both fail.
	e.failStop(v)
	if !e.unpushed() {
		t.Fatal("not unpushed before the provider's stop")
	}
	for _, j := range e.pending(vms.KindCleanup) {
		e.runOK(j)
	}
	e.wantState(v.ID, vms.StateStopped)
	got, _ := e.svc.Get(e.ctx, v.ID)
	if got.InstanceID != v.InstanceID || e.holder(vmstest.Ada) != v.ID {
		t.Errorf("instance = %q, holder = %q", got.InstanceID, e.holder(vmstest.Ada))
	}
	if n := strings.Count(e.eventLog(v.ID), "final push failed, so this server keeps"); n != 1 {
		t.Errorf("%d messages: %s", n, e.eventLog(v.ID))
	}
}

func TestSyncCleanupKeepsAReadyHolder(t *testing.T) {
	t.Parallel()
	e := newSyncEnv(t)
	// A ready holder that failed before any final push keeps its
	// instance, unpushed.
	v := e.writer()
	e.exec(`UPDATE vms SET state = 'failed' WHERE id = ?`, v.ID)
	e.runOK(e.enqueue(vms.KindCleanup, v.ID))
	e.wantState(v.ID, vms.StateStopped)
	if e.holder(vmstest.Ada) != v.ID || !e.unpushed() {
		t.Errorf("holder = %q, unpushed = %v", e.holder(vmstest.Ada), e.unpushed())
	}
	// One whose final push succeeded since its restore is cleaned up.
	e.exec(`UPDATE sync_homes SET unpushed = 0`)
	e.exec(`UPDATE vms SET state = 'failed', sync_final_at = ? WHERE id = ?`, e.clock.Now().Add(time.Minute).UTC(), v.ID)
	e.runOK(e.enqueue(vms.KindCleanup, v.ID))
	if e.holder(vmstest.Ada) != "" {
		t.Errorf("holder = %q", e.holder(vmstest.Ada))
	}
}

func TestSyncCleanupOfAHolderWithoutAnInstance(t *testing.T) {
	t.Parallel()
	e := newSyncEnv(t)
	// A ready, unpushed holder whose create never recorded its instance,
	// with an instance labelled for it at the provider.
	v := e.writer()
	e.exec(`UPDATE sync_homes SET unpushed = 1`)
	e.exec(`UPDATE vms SET state = 'failed', instance_id = NULL WHERE id = ?`, v.ID)
	e.runOK(e.enqueue(vms.KindCleanup, v.ID))
	e.wantState(v.ID, vms.StateFailed)
	if e.holder(vmstest.Ada) != "" {
		t.Errorf("holder = %q", e.holder(vmstest.Ada))
	}
	if d, _ := e.lastAudit(vmstest.Ada, "home.lease_release"); d["reason"] != "cleanup" {
		t.Errorf("audit = %v", d)
	}
	if !strings.Contains(e.eventLog(v.ID), "instance "+v.InstanceID+" destroyed") {
		t.Errorf("the labelled instance wasn't destroyed: %s", e.eventLog(v.ID))
	}
}

func TestSyncMeasureAccountsForPushedKeys(t *testing.T) {
	t.Parallel()
	e := newSyncEnv(t)
	v := e.writer()
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "data.bin"), strings.Repeat("x", 8<<20))
	if _, err := e.syncOp(v.ID, homesync.OpPush, root); err != nil {
		t.Fatal(err)
	}
	// The push's blobs were found by its measurement, so they stop
	// counting (its manifest counts until its URL expires), and an 8M
	// file in a 10M home can be replaced at once.
	if bytes, pending, keys := e.measured(); bytes < 8<<20 || pending == 0 || pending > 1<<10 || keys != 0 {
		t.Errorf("measured %d, pending %d in %d keys", bytes, pending, keys)
	}
	e.clock.Advance(2 * time.Minute)
	writeFile(t, filepath.Join(root, "data.bin"), strings.Repeat("y", 8<<20))
	if _, err := e.syncOp(v.ID, homesync.OpPush, root); err != nil {
		t.Errorf("replacing = %v", err)
	}
	// A URL whose upload didn't happen keeps counting after a
	// measurement until it expires, then the sweep drops it.
	e.clock.Advance(2 * time.Minute)
	unused := homesync.BlobKey(strings.Repeat("c", 64))
	if _, err := e.svc.PresignSync(e.ctx, v.ID, "", []homesync.Op{{Op: "PUT", Key: unused, Size: 1 << 20}}); err != nil {
		t.Fatal(err)
	}
	if err := e.pushed(v.ID); err != nil {
		t.Fatal(err)
	}
	if _, pending, keys := e.measured(); pending < 1<<20 || pending > 1<<20+1<<10 || keys != 1 {
		t.Errorf("pending %d in %d keys", pending, keys)
	}
	if n, err := e.svc.SweepSync(e.ctx); n != 0 || err != nil {
		t.Errorf("sweep before the expiry = %d, %v", n, err)
	}
	e.clock.Advance(vms.SyncURLTTL)
	if n, err := e.svc.SweepSync(e.ctx); n != 1 || err != nil {
		t.Errorf("sweep = %d, %v", n, err)
	}
	if _, pending, keys := e.measured(); pending != 0 || keys != 0 {
		t.Errorf("after the sweep: pending %d in %d keys", pending, keys)
	}
}

func TestSyncFinalPushIsMeasured(t *testing.T) {
	t.Parallel()
	e := newSyncEnv(t)
	v := e.writer()
	e.write(v.ID)
	if err := e.pushed(v.ID); err != nil {
		t.Fatal(err)
	}
	// Within the minute a push report wouldn't measure, but a final push
	// does.
	e.clock.Advance(time.Second)
	e.store.Put(homesync.Prefix("tp", vmstest.Ada)+homesync.BlobKey(strings.Repeat("f", 64)), []byte("12345"))
	e.SyncPush = func(ctx context.Context, id string) error { return e.pushed(id) }
	e.stop(v.ID)
	e.wantState(v.ID, vms.StateStopped)
	if bytes, _, _ := e.measured(); bytes != 5 {
		t.Errorf("measured %d", bytes)
	}
}

func TestSyncSweepFailures(t *testing.T) {
	t.Parallel()
	e := newSyncEnv(t)
	v := e.writer()
	if _, err := e.svc.PresignSync(e.ctx, v.ID, "", []homesync.Op{{Op: "PUT", Key: homesync.BlobKey(strings.Repeat("a", 64)), Size: 1}}); err != nil {
		t.Fatal(err)
	}
	e.clock.Advance(vms.SyncURLTTL)
	// Object storage that refuses the listing measures nothing.
	bad := e.store.Config()
	bad.SecretAccessKey = "wrong"
	e.ObjectStorage(bad, "tp")
	if n, err := e.svc.SweepSync(e.ctx); n != 0 || err != nil {
		t.Errorf("failing store = %d, %v", n, err)
	}
	// Without object storage either.
	e.ObjectStorage(objstore.Config{}, "")
	if n, err := e.svc.SweepSync(e.ctx); n != 0 || err != nil {
		t.Errorf("no store = %d, %v", n, err)
	}
	e.exec(`DROP TABLE sync_presigns`)
	if _, err := e.svc.SweepSync(e.ctx); err == nil {
		t.Error("a broken store swept")
	}
}

func TestRunSyncSweep(t *testing.T) {
	t.Parallel()
	e := newSyncEnv(t)
	ctx, cancel := context.WithCancel(e.t.Context())
	done := make(chan struct{})
	go func() { e.svc.RunSyncSweep(ctx); close(done) }()
	if err := e.clock.BlockUntil(e.t.Context(), 1); err != nil {
		t.Fatal(err)
	}
	e.exec(`DROP TABLE sync_presigns`)
	e.clock.Advance(vms.SyncSweepInterval)
	if err := e.clock.BlockUntil(e.t.Context(), 1); err != nil {
		t.Fatal(err)
	}
	cancel()
	<-done
}

func TestSyncHeldServers(t *testing.T) {
	t.Parallel()
	e := newSyncEnv(t)
	e.tplID = e.template("synced-life", syncLifeSpec).ID
	a := e.writer()
	e.stopUnpushed(a.ID)
	if held, err := e.svc.HeldServers(e.ctx); err != nil || len(held) != 0 {
		t.Fatalf("held before = %+v, %v", held, err)
	}
	var since time.Time
	for range 20 {
		e.clock.Advance(10 * time.Minute)
		if _, _, err := e.svc.CheckTimers(e.ctx); err != nil {
			t.Fatal(err)
		}
		if since.IsZero() && strings.Contains(e.eventLog(a.ID), "terminate was skipped") {
			since = e.clock.Now()
		}
	}
	held, err := e.svc.HeldServers(e.ctx)
	if err != nil || len(held) != 1 {
		t.Fatalf("held = %+v, %v", held, err)
	}
	if h := held[0]; h.VM.ID != a.ID || h.Reason != vms.ReasonLifetime || !h.Since.Equal(since.UTC()) {
		t.Errorf("held = %+v, since %s", h, since)
	}
	// A forced terminate drops the lease, and the server leaves the list.
	if _, _, err := e.svc.ForceTerminate(e.ctx, a.ID); err != nil {
		t.Fatal(err)
	}
	if held, err := e.svc.HeldServers(e.ctx); err != nil || len(held) != 0 {
		t.Errorf("held after = %+v, %v", held, err)
	}
	e.exec(`DROP TABLE sync_homes`)
	if _, err := e.svc.HeldServers(e.ctx); err == nil {
		t.Error("a broken store listed")
	}
}
