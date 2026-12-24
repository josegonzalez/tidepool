package vms_test

import (
	"errors"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/vms"
	"github.com/josegonzalez/tidepool/internal/vms/vmstest"
)

// Past the date, a transfer is refused until the data is held; a seed
// snapshot never moves.
func TestTransferRules(t *testing.T) {
	t.Parallel()
	e := snapEnv(t)
	v, data := e.withData()
	n := e.snapshot(data.ID)
	seed := e.snapshot(data.ID)
	e.template("seeded", `{"provider": "fake", "image": "x", "size": "small", "regions": ["local", "remote"],
		"data_seed": {"snapshot": "`+seed.ID+`"}}`)
	e.terminated(v.ID)
	e.disableDue(vmstest.Ada)
	_, err := e.svc.TransferUserData(e.ctx, vmstest.Ada, vmstest.Bob, false)
	wantTransferErr(t, err, vms.TransferPastDate)
	e.exec(`UPDATE users SET offboard_hold_reason = 'legal', offboard_hold_at = ? WHERE id = ?`, e.clock.Now().UTC(), vmstest.Ada)
	res, err := e.svc.TransferUserData(e.ctx, vmstest.Ada, vmstest.Bob, false)
	if err != nil || res.Snapshots != 1 {
		t.Fatalf("held = %+v, %v", res, err)
	}
	if got, _ := e.svc.GetSnapshot(e.ctx, n.ID); got.OwnerID != vmstest.Bob {
		t.Errorf("snapshot = %+v", got)
	}
	if got, _ := e.svc.GetSnapshot(e.ctx, seed.ID); got.OwnerID != vmstest.Ada {
		t.Errorf("the seed moved: %+v", got)
	}
	// A date still ahead allows it too.
	e2 := snapEnv(t)
	v2, _ := e2.withData()
	e2.terminated(v2.ID)
	e2.disable(vmstest.Ada)
	e2.exec(`UPDATE users SET volumes_delete_after = ? WHERE id = ?`, e2.clock.Now().UTC().Add(time.Hour), vmstest.Ada)
	if _, err := e2.svc.TransferUserData(e2.ctx, vmstest.Ada, vmstest.Bob, false); err != nil {
		t.Errorf("before the date = %v", err)
	}
}

func TestCreateRefusesDisabledOwners(t *testing.T) {
	t.Parallel()
	e := newEnvKnown(t)
	e.disable(vmstest.Ada)
	if _, _, err := e.svc.Create(e.ctx, e.ada, vms.CreateRequest{}); !errors.Is(err, vms.ErrOwnerDisabled) {
		t.Errorf("create = %v", err)
	}
}
