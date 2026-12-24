package vms_test

import (
	"errors"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/vms"
	"github.com/josegonzalez/tidepool/internal/vms/vmstest"
)

// syncHomeDue makes Ada's pushed sync home, with her server terminated
// and her data due, ready for deleteSyncHome.
func syncHomeDue(t *testing.T) *syncEnv {
	t.Helper()
	e := newSyncEnv(t)
	v, _ := e.pushedHome(map[string]string{"a.txt": "a", "b.txt": "b", "c.txt": "c"})
	e.stopPushed(v.ID)
	e.disableDue(vmstest.Ada)
	e.deleteData(vmstest.Ada)
	e.runKind(vms.KindTerminate)
	e.wantState(v.ID, vms.StateTerminated)
	e.clock.Advance(6 * time.Minute)
	return e
}

// A hold that lands once the sync home's objects are being deleted
// doesn't stop them: the home was stamped first, and its deletion
// finishes, rows and all.
func TestSyncHomeDeletionFinishesThroughAHold(t *testing.T) {
	t.Parallel()
	e := syncHomeDue(t)
	var once sync.Once
	e.store.Fail = func(r *http.Request) int {
		if r.Method == http.MethodDelete {
			once.Do(func() {
				e.exec(`UPDATE users SET offboard_hold_reason = 'legal hold', offboard_hold_at = ? WHERE id = ?`, e.clock.Now().UTC(), vmstest.Ada)
			})
		}
		return 0
	}
	e.deleteData(vmstest.Ada)
	e.store.Fail = nil
	if keys := e.store.Keys("tp/homes/" + vmstest.Ada + "/"); len(keys) != 0 {
		t.Errorf("objects left = %v", keys)
	}
	if n := e.count(`SELECT count(*) FROM sync_homes WHERE user_id = ?`, vmstest.Ada); n != 0 {
		t.Errorf("rows left = %d", n)
	}
}

// A deletion that stops part way, as on a storage error, stays stamped:
// nothing can lease, snapshot or transfer the home, and a later sweep
// finishes it even with the user held or enabled again.
func TestSyncHomeDeletionStampedHome(t *testing.T) {
	t.Parallel()
	e := syncHomeDue(t)
	deletes := 0
	e.store.Fail = func(r *http.Request) int {
		if r.Method == http.MethodDelete {
			if deletes++; deletes > 1 {
				return http.StatusInternalServerError
			}
		}
		return 0
	}
	if _, err := e.svc.DeleteUserData(e.ctx, vmstest.Ada); err == nil {
		t.Fatal("deleted through a failing store")
	}
	if deleting, err := e.svc.SyncHomeDeleting(e.ctx, vmstest.Ada); err != nil || !deleting {
		t.Fatalf("deleting = %v, %v", deleting, err)
	}
	// The user is enabled again: the home still can't be moved or used.
	e.exec(`UPDATE users SET disabled_at = NULL, volumes_delete_after = NULL, offboard_warned = NULL WHERE id = ?`, vmstest.Ada)
	// Disabled once more, a transfer of it is refused.
	e.exec(`UPDATE users SET disabled_at = ? WHERE id = ?`, e.clock.Now().UTC(), vmstest.Ada)
	_, err := e.svc.TransferUserData(e.ctx, vmstest.Ada, vmstest.Bob, false)
	wantTransferErr(t, err, vms.TransferHomeDeleting)
	e.exec(`UPDATE users SET disabled_at = NULL WHERE id = ?`, vmstest.Ada)
	// A new server can't take the home.
	if _, _, err := e.svc.Create(e.ctx, e.ada, vms.CreateRequest{Template: e.tplID}); !errors.Is(err, vms.ErrVolumeState) {
		t.Errorf("create = %v", err)
	}
	// Still failing: the sweep reports it and keeps the stamp.
	if n, err := e.svc.FinishSyncHomeDeletes(e.ctx); err == nil || n != 0 {
		t.Errorf("finish failing = %d, %v", n, err)
	}
	e.store.Fail = nil
	if n, err := e.svc.FinishSyncHomeDeletes(e.ctx); err != nil || n != 1 {
		t.Fatalf("finish = %d, %v", n, err)
	}
	if n := e.count(`SELECT count(*) FROM sync_homes WHERE user_id = ? AND deleting_at IS NOT NULL`, vmstest.Ada); n != 0 {
		t.Errorf("still stamped = %d", n)
	}
	if n, err := e.svc.FinishSyncHomeDeletes(e.ctx); err != nil || n != 0 {
		t.Errorf("nothing left = %d, %v", n, err)
	}
	e.exec(`ALTER TABLE sync_homes RENAME TO away`)
	if _, err := e.svc.FinishSyncHomeDeletes(e.ctx); err == nil {
		t.Error("finished without the table")
	}
}

// The stamp failing deletes nothing.
func TestSyncHomeDeletionStampFails(t *testing.T) {
	t.Parallel()
	e := syncHomeDue(t)
	before := len(e.store.Keys("tp/homes/" + vmstest.Ada + "/"))
	e.exec(`CREATE TRIGGER fault BEFORE UPDATE OF deleting_at ON sync_homes BEGIN SELECT RAISE(ABORT, 'injected'); END`)
	if _, err := e.svc.DeleteUserData(e.ctx, vmstest.Ada); err == nil {
		t.Error("stamped through a failing update")
	}
	if after := len(e.store.Keys("tp/homes/" + vmstest.Ada + "/")); after != before {
		t.Errorf("objects = %d, were %d", after, before)
	}
}
