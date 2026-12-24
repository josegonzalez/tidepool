package vms_test

import (
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/homesync"
	"github.com/josegonzalez/tidepool/internal/quotas"
	"github.com/josegonzalez/tidepool/internal/vms"
	"github.com/josegonzalez/tidepool/internal/vms/vmstest"
)

// bob is the env's second user as a creator.
func (e *env) bob() vms.Creator {
	return vms.Creator{UserID: vmstest.Bob, Username: "bob", Perms: anyTemplate}
}

// wantTransferErr checks err is a transfer refusal with code.
func wantTransferErr(t *testing.T, err error, code string) {
	t.Helper()
	te, ok := errors.AsType[*vms.TransferError](err)
	if !ok || te.Code != code || !strings.HasPrefix(te.Error(), "vms: ") {
		t.Fatalf("err = %v, want %s", err, code)
	}
}

func TestTransferUserDataBlock(t *testing.T) {
	t.Parallel()
	e := snapEnv(t)
	v, data := e.withData()
	home := e.volumesOf(v.ID)[vms.VolumeHome]
	n := e.snapshot(data.ID)
	// Only a disabled user's volumes move.
	_, err := e.svc.TransferUserData(e.ctx, vmstest.Ada, vmstest.Bob, false)
	wantTransferErr(t, err, vms.TransferNotDisabled)
	e.disable(vmstest.Ada)
	// Not while attached.
	_, err = e.svc.TransferUserData(e.ctx, vmstest.Ada, vmstest.Bob, false)
	wantTransferErr(t, err, vms.TransferBusy)
	e.terminated(v.ID)
	// Not to themselves, a disabled user or no one.
	_, err = e.svc.TransferUserData(e.ctx, vmstest.Ada, vmstest.Ada, false)
	wantTransferErr(t, err, vms.TransferTarget)
	_, err = e.svc.TransferUserData(e.ctx, vmstest.Ada, "nobody", false)
	wantTransferErr(t, err, vms.TransferTarget)
	if _, err := e.svc.TransferUserData(e.ctx, "nobody", vmstest.Bob, false); !errors.Is(err, vms.ErrNotFound) {
		t.Errorf("unknown source = %v", err)
	}
	// Past Bob's storage quota only with the override.
	e.exec(`INSERT INTO quotas (subject_kind, subject_id, quota, limit_value, action, updated_at) VALUES ('user', ?, 'storage', '1M', 'block', ?)`,
		vmstest.Bob, e.clock.Now())
	if _, err := e.svc.TransferUserData(e.ctx, vmstest.Ada, vmstest.Bob, false); !errorsAsQuota(err) {
		t.Fatalf("over quota = %v", err)
	}
	e.exec(`UPDATE volumes SET seeded_at = ? WHERE id = ?`, e.clock.Now().UTC(), home.ID)
	res, err := e.svc.TransferUserData(e.ctx, vmstest.Ada, vmstest.Bob, true)
	if err != nil {
		t.Fatal(err)
	}
	// The home stays seeded (§7.9.2.1), so Bob's servers don't seed it.
	if c := e.count(`SELECT count(*) FROM volumes WHERE id = ? AND seeded_at IS NOT NULL`, home.ID); c != 1 {
		t.Error("the transferred home lost its seeded mark")
	}
	if res.Volumes != 2 || res.Snapshots != 1 || res.SyncHome || res.QuotaOverride == "" || res.StorageBytes == 0 {
		t.Errorf("res = %+v", res)
	}
	for _, id := range []string{data.ID, home.ID} {
		if vol, _ := e.svc.GetVolume(e.ctx, id); vol.OwnerID != vmstest.Bob || !vol.DeleteAfter.IsZero() {
			t.Errorf("volume %s = %+v", id, vol)
		}
	}
	if got, _ := e.svc.GetSnapshot(e.ctx, n.ID); got.OwnerID != vmstest.Bob {
		t.Errorf("snapshot = %+v", got)
	}
	if c := e.count(`SELECT count(*) FROM audit_events WHERE action = 'volume.transfer' AND details LIKE '%quota_override%'`); c != 3 {
		t.Errorf("audits = %d", c)
	}
	if c := e.count(`SELECT count(*) FROM activity_events WHERE action = 'volume.transfer' AND owner_id = ?`, vmstest.Bob); c != 1 {
		t.Errorf("feed = %d", c)
	}
	// Nothing is left to move.
	_, err = e.svc.TransferUserData(e.ctx, vmstest.Ada, vmstest.Bob, false)
	wantTransferErr(t, err, vms.TransferNothing)
	// Bob's next server of the name gets the volume.
	e.exec(`DELETE FROM quotas`)
	nv, job, err := e.svc.Create(e.ctx, e.bob(), vms.CreateRequest{Name: v.Name})
	if err != nil {
		t.Fatal(err)
	}
	e.runOK(job)
	if got := e.volumesOf(nv.ID)[vms.VolumeData]; got.ID != data.ID {
		t.Errorf("bob's server got %+v", got)
	}
}

func errorsAsQuota(err error) bool {
	_, ok := errors.AsType[*quotas.ExceededError](err)
	return ok
}

func TestTransferRefusesCollisions(t *testing.T) {
	t.Parallel()
	e := snapEnv(t)
	v, _ := e.withData()
	e.terminated(v.ID)
	// Bob has a home in the same provider and region.
	bv, job, err := e.svc.Create(e.ctx, e.bob(), vms.CreateRequest{Name: "other"})
	if err != nil {
		t.Fatal(err)
	}
	e.runOK(job)
	e.disable(vmstest.Ada)
	_, err = e.svc.TransferUserData(e.ctx, vmstest.Ada, vmstest.Bob, false)
	wantTransferErr(t, err, vms.TransferHomeExists)
	// Without the home, a data volume of the same name collides.
	e.exec(`UPDATE volumes SET state = 'lost' WHERE owner_id = ? AND kind = 'home'`, vmstest.Ada)
	e.exec(`UPDATE volumes SET vm_name = ? WHERE owner_id = ? AND kind = 'data'`, v.Name, vmstest.Bob)
	_, err = e.svc.TransferUserData(e.ctx, vmstest.Ada, vmstest.Bob, false)
	wantTransferErr(t, err, vms.TransferNameTaken)
	_ = bv
	// A disabled target is refused.
	e.disable(vmstest.Bob)
	_, err = e.svc.TransferUserData(e.ctx, vmstest.Ada, vmstest.Bob, false)
	wantTransferErr(t, err, vms.TransferTarget)
}

func TestTransferRefusesBusySnapshots(t *testing.T) {
	t.Parallel()
	e := snapEnv(t)
	v, data := e.withData()
	e.terminated(v.ID)
	if _, err := e.svc.TakeSnapshot(e.ctx, data.ID); err != nil {
		t.Fatal(err)
	}
	e.disable(vmstest.Ada)
	_, err := e.svc.TransferUserData(e.ctx, vmstest.Ada, vmstest.Bob, false)
	wantTransferErr(t, err, vms.TransferBusy)
	// A volume being made is busy too.
	e.runKind(vms.KindSnapshotCreate)
	e.exec(`UPDATE volumes SET state = 'creating' WHERE id = ?`, data.ID)
	_, err = e.svc.TransferUserData(e.ctx, vmstest.Ada, vmstest.Bob, false)
	wantTransferErr(t, err, vms.TransferBusy)
}

func TestTransferSyncHome(t *testing.T) {
	t.Parallel()
	e := newSyncEnv(t)
	v, _ := e.pushedHome(map[string]string{"a.txt": "a", "b.txt": "b"})
	snap := e.homeSnapshot()
	e.disable(vmstest.Ada)
	// Not while a server holds the lease.
	_, err := e.svc.TransferUserData(e.ctx, vmstest.Ada, vmstest.Bob, false)
	wantTransferErr(t, err, vms.TransferBusy)
	e.stopPushed(v.ID)
	e.exec(`UPDATE vms SET state = 'terminated', terminated_at = ? WHERE id = ?`, e.clock.Now().UTC(), v.ID)
	// Nor while the URLs given to its agent may still be used.
	_, err = e.svc.TransferUserData(e.ctx, vmstest.Ada, vmstest.Bob, false)
	wantTransferErr(t, err, vms.TransferBusy)
	e.clock.Advance(6 * time.Minute)
	// Bob with a sync home of his own is refused.
	e.exec(`INSERT INTO snapshots (id, volume_id, owner_id, kind, provider_id, region, state, scheduled, source, source_size_bytes,
		size_bytes, created_at, updated_at) VALUES ('bobs', '', ?, 'home', '', '', 'available', 0, 'sync', 0, 0, ?, ?)`,
		vmstest.Bob, e.clock.Now(), e.clock.Now())
	_, err = e.svc.TransferUserData(e.ctx, vmstest.Ada, vmstest.Bob, false)
	wantTransferErr(t, err, vms.TransferHomeExists)
	e.exec(`DELETE FROM snapshots WHERE id = 'bobs'`)
	adaKeys := e.store.Keys("tp/")
	res, err := e.svc.TransferUserData(e.ctx, vmstest.Ada, vmstest.Bob, false)
	if err != nil {
		t.Fatal(err)
	}
	if !res.SyncHome || res.Volumes != 0 || res.Snapshots != 0 {
		t.Errorf("res = %+v", res)
	}
	// While it moves, Bob's home can't be snapshotted, and another
	// transfer of either user is refused.
	if _, err := e.svc.TakeHomeSnapshot(e.ctx, vmstest.Bob); !strings.Contains(errString(err), "transferred") {
		t.Errorf("snapshot during = %v", err)
	}
	_, err = e.svc.TransferUserData(e.ctx, vmstest.Ada, vmstest.Bob, false)
	wantTransferErr(t, err, vms.TransferBusy)
	// A failing store retries the job.
	e.store.Fail = func(*http.Request) int { return http.StatusInternalServerError }
	if err := e.run(e.pending(vms.KindHomeTransfer)[0]); err == nil {
		t.Fatal("a failing store moved the home")
	}
	e.store.Fail = nil
	e.runKind(vms.KindHomeTransfer)
	if left := e.store.Keys("tp/homes/" + vmstest.Ada + "/"); len(left) != 0 {
		t.Errorf("ada's home = %q", left)
	}
	if left := e.store.Keys("tp/home-snapshots/" + vmstest.Ada + "/"); len(left) != 0 {
		t.Errorf("ada's snapshots = %q", left)
	}
	moved := 0
	for _, k := range adaKeys {
		if _, ok := e.store.Get(strings.Replace(k, "/"+vmstest.Ada+"/", "/"+vmstest.Bob+"/", 1)); ok {
			moved++
		}
	}
	if moved != len(adaKeys) {
		t.Errorf("moved %d of %d", moved, len(adaKeys))
	}
	if got, _ := e.svc.GetSnapshot(e.ctx, snap.ID); got.OwnerID != vmstest.Bob {
		t.Errorf("snapshot = %+v", got)
	}
	if c := e.count(`SELECT count(*) FROM sync_homes WHERE user_id = ? AND lease_vm_id IS NULL`, vmstest.Bob); c != 1 {
		t.Errorf("bob's row = %d", c)
	}
	if c := e.count(`SELECT count(*) FROM home_transfers`); c != 0 {
		t.Errorf("transfers = %d", c)
	}
	if isNew, err := e.svc.SyncHomeIsNew(e.ctx, vmstest.Bob); err != nil || isNew {
		t.Errorf("bob's home is new = %v, %v", isNew, err)
	}
	// A job for a transfer that is done does nothing.
	e.exec(`UPDATE jobs SET state = 'pending' WHERE kind = ?`, vms.KindHomeTransfer)
	e.runKind(vms.KindHomeTransfer)

	// Bob's next sync server restores Ada's files, and the restore finds
	// the home isn't new, so home seeding (§7.9.2.1) leaves it alone.
	bv, job, err := e.svc.Create(e.ctx, e.bob(), vms.CreateRequest{Template: e.tplID})
	if err != nil {
		t.Fatal(err)
	}
	e.runOK(job)
	if l := e.lease(bv.ID, true); l.Role != vms.SyncWriter {
		t.Fatalf("bob's lease = %+v", l)
	}
	root := t.TempDir()
	got, err := e.syncOp(bv.ID, homesync.OpRestore, root)
	if err != nil {
		t.Fatal(err)
	}
	if got.New {
		t.Error("bob's transferred home restored as new, so it would be seeded")
	}
	if body, err := os.ReadFile(filepath.Join(root, "a.txt")); err != nil || string(body) != "a" {
		t.Errorf("a.txt = %q, %v", body, err)
	}
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}
