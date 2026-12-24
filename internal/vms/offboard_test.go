package vms_test

import (
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/vms"
	"github.com/josegonzalez/tidepool/internal/vms/vmstest"
)

// disable marks the user disabled, as auth.Service.SetDisabled does.
func (e *env) disable(userID string) {
	e.t.Helper()
	e.exec(`UPDATE users SET disabled_at = ? WHERE id = ?`, e.clock.Now().UTC(), userID)
}

// disableDue marks the user disabled with their data due for deletion:
// the date passed, and the 1-day warning a full day old.
func (e *env) disableDue(userID string) {
	e.t.Helper()
	now := e.clock.Now().UTC()
	e.exec(`UPDATE users SET disabled_at = ?, volumes_delete_after = ?, offboard_warned = 86400, offboard_warned_at = ?
		WHERE id = ?`, now.Add(-30*24*time.Hour), now.Add(-time.Hour), now.Add(-25*time.Hour), userID)
}

// deleteData calls DeleteUserData, failing the test on an error.
func (e *env) deleteData(userID string) vms.OffboardResult {
	e.t.Helper()
	res, err := e.svc.DeleteUserData(e.ctx, userID)
	if err != nil {
		e.t.Fatal(err)
	}
	return res
}

func TestStopUserServers(t *testing.T) {
	t.Parallel()
	e := newEnvKnown(t)
	stopped := e.stopped()
	v := e.running()
	// An enabled user's servers aren't stopped.
	if n, err := e.svc.StopUserServers(e.ctx, vmstest.Ada); err != nil || n != 0 {
		t.Fatalf("enabled = %d, %v", n, err)
	}
	e.disable(vmstest.Ada)
	if n, err := e.svc.StopUserServers(e.ctx, vmstest.Ada); err != nil || n != 1 {
		t.Fatalf("disabled = %d, %v", n, err)
	}
	e.wantState(v.ID, vms.StateStopping)
	if c := e.count(`SELECT count(*) FROM audit_events WHERE action = 'vm.stop' AND target_id = ? AND details LIKE '%offboard%'`, v.ID); c != 1 {
		t.Errorf("audits = %d", c)
	}
	// A disabled user's server can't be started, even by an admin.
	if _, _, err := e.svc.Start(e.ctx, stopped.ID); !errors.Is(err, vms.ErrOwnerDisabled) {
		t.Errorf("start = %v", err)
	}
	// A second call has nothing left to stop.
	if n, err := e.svc.StopUserServers(e.ctx, vmstest.Ada); err != nil || n != 0 {
		t.Errorf("again = %d, %v", n, err)
	}
}

func TestDeleteUserDataBlock(t *testing.T) {
	t.Parallel()
	e := snapEnv(t)
	v, data := e.withData()
	home := e.volumesOf(v.ID)[vms.VolumeHome]
	n := e.snapshot(data.ID)
	seed := e.snapshot(home.ID)
	e.template("seeded", `{"provider": "fake", "image": "x", "size": "small", "regions": ["local", "remote"],
		"data_seed": {"snapshot": "`+seed.ID+`"}}`)
	// An enabled user's data isn't deleted.
	if _, err := e.svc.DeleteUserData(e.ctx, vmstest.Ada); !errors.Is(err, vms.ErrState) {
		t.Fatalf("enabled = %v", err)
	}
	e.disableDue(vmstest.Ada)
	// The servers go first, forced, and nothing else until they are gone.
	if res := e.deleteData(vmstest.Ada); res.Done {
		t.Fatal("done with a server left")
	}
	e.wantState(v.ID, vms.StateTerminating)
	if res := e.deleteData(vmstest.Ada); res.Done {
		t.Fatal("done while terminating")
	}
	if vol, _ := e.svc.GetVolume(e.ctx, data.ID); vol.State == vms.VolumeDeleting {
		t.Fatal("a volume is deleting before its server is gone")
	}
	e.runKind(vms.KindTerminate)
	e.wantState(v.ID, vms.StateTerminated)
	// Then the volumes and snapshots, but the template's seed.
	res := e.deleteData(vmstest.Ada)
	if res.Done || len(res.Kept) != 1 || !strings.Contains(res.Kept[0], "the seed of seeded") {
		t.Fatalf("deleting = %+v", res)
	}
	for _, id := range []string{data.ID, home.ID} {
		if vol, _ := e.svc.GetVolume(e.ctx, id); vol.State != vms.VolumeDeleting {
			t.Errorf("volume %s = %s", id, vol.State)
		}
	}
	if got, _ := e.svc.GetSnapshot(e.ctx, n.ID); got.State != vms.SnapshotDeleting {
		t.Errorf("snapshot = %s", got.State)
	}
	if res := e.deleteData(vmstest.Ada); res.Done {
		t.Fatal("done while deleting")
	}
	e.runKind(vms.KindVolumeDelete)
	e.runKind(vms.KindSnapshotDelete)
	res = e.deleteData(vmstest.Ada)
	if !res.Done || len(res.Kept) != 1 {
		t.Fatalf("done = %+v", res)
	}
	if _, err := e.svc.GetSnapshot(e.ctx, seed.ID); err != nil {
		t.Errorf("seed = %v", err)
	}
	if c := e.count(`SELECT count(*) FROM audit_events WHERE action = 'volume.delete' AND details LIKE '%offboard%'`); c != 2 {
		t.Errorf("volume audits = %d", c)
	}
}

func TestDeleteUserDataKeepsTheUndeletable(t *testing.T) {
	t.Parallel()
	e := snapEnv(t)
	v, data := e.withData()
	n := e.snapshot(data.ID)
	e.terminated(v.ID)
	e.disableDue(vmstest.Ada)
	e.exec(`UPDATE volumes SET error = ? WHERE owner_id = ?`, vms.ErrorDeleteUnsupported, vmstest.Ada)
	e.exec(`UPDATE snapshots SET error = 'the provider can''t delete snapshots' WHERE id = ?`, n.ID)
	e.deleteData(vmstest.Ada)
	e.runKind(vms.KindVolumeDelete)
	res := e.deleteData(vmstest.Ada)
	if !res.Done || len(res.Kept) != 3 {
		t.Fatalf("res = %+v", res)
	}
	slices.Sort(res.Kept)
	if !strings.HasPrefix(res.Kept[0], "data volume "+v.Name) || !strings.HasPrefix(res.Kept[1], "home volume home") ||
		!strings.HasPrefix(res.Kept[2], "snapshot "+n.ID) {
		t.Errorf("kept = %q", res.Kept)
	}
}

func TestDeleteUserDataWaitsOnBusyVolumes(t *testing.T) {
	t.Parallel()
	e := snapEnv(t)
	v, data := e.withData()
	e.terminated(v.ID)
	e.disableDue(vmstest.Ada)
	// A snapshot being taken holds the volume and itself.
	if _, err := e.svc.TakeSnapshot(e.ctx, data.ID); err != nil {
		t.Fatal(err)
	}
	if res := e.deleteData(vmstest.Ada); res.Done {
		t.Fatal("done while a snapshot is being taken")
	}
	if vol, _ := e.svc.GetVolume(e.ctx, data.ID); vol.State == vms.VolumeDeleting {
		t.Error("deleted a volume being snapshotted")
	}
	e.runKind(vms.KindSnapshotCreate)
	e.deleteData(vmstest.Ada)
	e.runKind(vms.KindVolumeDelete)
	e.runKind(vms.KindSnapshotDelete)
	if res := e.deleteData(vmstest.Ada); !res.Done {
		t.Errorf("res = %+v", res)
	}
}

func TestDeleteUserDataSyncHome(t *testing.T) {
	t.Parallel()
	e := newSyncEnv(t)
	v, _ := e.pushedHome(map[string]string{"a.txt": "a"})
	e.homeSnapshot()
	e.stopPushed(v.ID)
	e.disableDue(vmstest.Ada)
	e.deleteData(vmstest.Ada)
	e.runKind(vms.KindTerminate)
	e.wantState(v.ID, vms.StateTerminated)
	if res := e.deleteData(vmstest.Ada); res.Done {
		t.Fatal("done with a sync snapshot left")
	}
	e.runKind(vms.KindSnapshotDelete)
	// The home's URLs may still be used until they expire.
	e.exec(`INSERT INTO sync_presigns (user_id, key, bytes, presigned_at, expires_at) VALUES (?, 'blobs/x', 1, ?, ?)`,
		vmstest.Ada, e.clock.Now().UTC(), e.clock.Now().UTC().Add(5*time.Minute))
	if res := e.deleteData(vmstest.Ada); res.Done {
		t.Fatal("done with live URLs")
	}
	// A transfer from or to the user holds it too.
	e.exec(`INSERT INTO home_transfers (from_user, to_user, stage, started_at) VALUES ('x', ?, 'copy', ?)`, vmstest.Ada, e.clock.Now().UTC())
	e.clock.Advance(6 * time.Minute)
	if res := e.deleteData(vmstest.Ada); res.Done {
		t.Fatal("done during a transfer")
	}
	e.exec(`DELETE FROM home_transfers`)
	e.store.Fail = func(*http.Request) int { return http.StatusInternalServerError }
	if _, err := e.svc.DeleteUserData(e.ctx, vmstest.Ada); err == nil {
		t.Fatal("a failing store deleted the home")
	}
	e.store.Fail = nil
	if res := e.deleteData(vmstest.Ada); !res.Done {
		t.Fatalf("res = %+v", res)
	}
	if keys := e.store.Keys("tp/"); len(keys) != 0 {
		t.Errorf("left %q", keys)
	}
	if c := e.count(`SELECT count(*) FROM sync_homes WHERE user_id = ?`, vmstest.Ada); c != 0 {
		t.Errorf("sync rows = %d", c)
	}
	if c := e.count(`SELECT count(*) FROM audit_events WHERE action = 'home.delete' AND target_id = ?`, vmstest.Ada); c != 1 {
		t.Errorf("home audits = %d", c)
	}
	// Nothing is left the next time.
	if res := e.deleteData(vmstest.Ada); !res.Done {
		t.Errorf("again = %+v", res)
	}
}

func TestDeleteUserDataOnlyWhenDue(t *testing.T) {
	t.Parallel()
	e := snapEnv(t)
	v, data := e.withData()
	e.terminated(v.ID)
	now := e.clock.Now().UTC()
	// Disabled with no date, held, or warned less than a day ago: nothing.
	e.disable(vmstest.Ada)
	for i, set := range []func(){
		func() {},
		func() {
			e.exec(`UPDATE users SET volumes_delete_after = ?, offboard_warned = 86400, offboard_warned_at = ?,
				offboard_hold_reason = 'legal' WHERE id = ?`, now.Add(-time.Minute), now.Add(-25*time.Hour), vmstest.Ada)
		},
		func() {
			e.exec(`UPDATE users SET offboard_hold_reason = NULL, offboard_warned_at = ? WHERE id = ?`, now.Add(-time.Hour), vmstest.Ada)
		},
	} {
		set()
		if res := e.deleteData(vmstest.Ada); res.Done {
			t.Fatalf("%d: done", i)
		}
		if vol, _ := e.svc.GetVolume(e.ctx, data.ID); vol.State == vms.VolumeDeleting {
			t.Fatalf("%d: deleted a volume", i)
		}
	}
}

// A volume transferred, or a hold put, after the sweep read the list
// isn't deleted: each delete checks again in its transaction.
func TestDeleteUserDataRechecksEachDelete(t *testing.T) {
	t.Parallel()
	e := snapEnv(t)
	v, data := e.withData()
	n := e.snapshot(data.ID)
	e.terminated(v.ID)
	e.disableDue(vmstest.Ada)
	// The trigger stands in for a transfer landing mid-sweep: the home's
	// delete moves the data volume and the snapshot to Bob.
	e.exec(`CREATE TRIGGER moved AFTER UPDATE OF state ON volumes WHEN NEW.state = 'deleting' AND NEW.kind = 'home' BEGIN
		UPDATE volumes SET owner_id = 'u2' WHERE kind = 'data';
		UPDATE snapshots SET owner_id = 'u2';
	END`)
	e.deleteData(vmstest.Ada)
	e.exec(`DROP TRIGGER moved`)
	if vol, _ := e.svc.GetVolume(e.ctx, data.ID); vol.State == vms.VolumeDeleting || vol.OwnerID != vmstest.Bob {
		t.Errorf("transferred volume = %+v", vol)
	}
	if got, _ := e.svc.GetSnapshot(e.ctx, n.ID); got.State == vms.SnapshotDeleting {
		t.Errorf("transferred snapshot = %+v", got)
	}
	// A hold put mid-sweep stops the deletes after it.
	e2 := snapEnv(t)
	v2, data2 := e2.withData()
	e2.snapshot(data2.ID)
	e2.terminated(v2.ID)
	e2.disableDue(vmstest.Ada)
	e2.exec(`CREATE TRIGGER held AFTER UPDATE OF state ON volumes WHEN NEW.state = 'deleting' BEGIN
		UPDATE users SET offboard_hold_reason = 'legal' WHERE id = 'u1';
	END`)
	e2.deleteData(vmstest.Ada)
	if c := e2.count(`SELECT count(*) FROM volumes WHERE state = 'deleting'`); c != 1 {
		t.Errorf("volumes deleting after the hold = %d", c)
	}
	if c := e2.count(`SELECT count(*) FROM snapshots WHERE state = 'deleting'`); c != 0 {
		t.Errorf("snapshots deleting after the hold = %d", c)
	}
}

// A sweep while a sync home transfer moves deletes nothing.
func TestDeleteUserDataWaitsForTransfers(t *testing.T) {
	t.Parallel()
	e := newSyncEnv(t)
	v, _ := e.pushedHome(map[string]string{"a.txt": "a"})
	snap := e.homeSnapshot()
	e.stopPushed(v.ID)
	e.exec(`UPDATE vms SET state = 'terminated', terminated_at = ? WHERE id = ?`, e.clock.Now().UTC(), v.ID)
	e.clock.Advance(6 * time.Minute)
	e.disable(vmstest.Ada)
	if _, err := e.svc.TransferUserData(e.ctx, vmstest.Ada, vmstest.Bob, false); err != nil {
		t.Fatal(err)
	}
	e.disableDue(vmstest.Ada)
	if res := e.deleteData(vmstest.Ada); res.Done {
		t.Fatal("done during a transfer")
	}
	if got, _ := e.svc.GetSnapshot(e.ctx, snap.ID); got.State != vms.SnapshotAvailable {
		t.Fatalf("snapshot = %+v", got)
	}
	e.runKind(vms.KindHomeTransfer)
	if got, _ := e.svc.GetSnapshot(e.ctx, snap.ID); got.OwnerID != vmstest.Bob || got.State != vms.SnapshotAvailable {
		t.Errorf("moved snapshot = %+v", got)
	}
	if res := e.deleteData(vmstest.Ada); !res.Done {
		t.Errorf("after the transfer = %+v", res)
	}
}

func TestDeleteUserDataKeepsHomeSeeds(t *testing.T) {
	t.Parallel()
	e := snapEnv(t)
	v, _ := e.withData()
	home := e.volumesOf(v.ID)[vms.VolumeHome]
	seed := e.snapshot(home.ID)
	e.terminated(v.ID)
	e.template("homeseeded", `{"provider": "fake", "image": "x", "size": "small", "regions": ["local", "remote"],
		"home": {"mode": "block"}, "home_seed": {"mode": "volume", "snapshot": "`+seed.ID+`"}}`)
	e.disableDue(vmstest.Ada)
	res := e.deleteData(vmstest.Ada)
	if got, _ := e.svc.GetSnapshot(e.ctx, seed.ID); got.State == vms.SnapshotDeleting {
		t.Error("deleting a home seed")
	}
	if len(res.Kept) != 1 || !strings.Contains(res.Kept[0], "the seed of homeseeded") {
		t.Errorf("kept = %q", res.Kept)
	}
}
