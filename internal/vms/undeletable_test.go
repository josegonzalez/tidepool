package vms_test

import (
	"testing"

	"github.com/josegonzalez/tidepool/internal/providers"
	"github.com/josegonzalez/tidepool/internal/vms"
	"github.com/josegonzalez/tidepool/internal/vms/vmstest"
)

// TestUndeletableVolumesCount covers a volume the provider can't delete,
// left lost after its name was reused: it still exists at the provider,
// so it counts toward storage.
func TestUndeletableVolumesCount(t *testing.T) {
	t.Parallel()
	e := snapEnv(t)
	v, data := e.withData()
	e.terminated(v.ID)
	if _, err := e.svc.DeleteVolume(e.ctx, data.ID); err != nil {
		t.Fatal(err)
	}
	_, job := e.create(vms.CreateRequest{Name: v.Name})
	e.runOK(job)
	before := e.storage(vmstest.Ada)
	e.fake.FailNext(providers.ModeVolumeDelete, unsupportedErr(providers.ModeVolumeDelete))
	e.runOK(e.pending(vms.KindVolumeDelete)[0])
	old, err := e.svc.GetVolume(e.ctx, data.ID)
	if err != nil || old.State != vms.VolumeLost || old.Error != vms.ErrorDeleteUnsupported {
		t.Fatalf("old = %+v, %v", old, err)
	}
	if got := e.storage(vmstest.Ada); got != before {
		t.Errorf("storage = %d, want %d (the undeletable volume still counts)", got, before)
	}
	// A lost volume for another reason doesn't.
	e.exec(`UPDATE volumes SET error = 'other' WHERE id = ?`, data.ID)
	if got := e.storage(vmstest.Ada); got != before-data.SizeBytes {
		t.Errorf("storage = %d, want %d", got, before-data.SizeBytes)
	}
}

// TestUndeletableVolumesDontExpire covers an expired data volume the
// provider can't delete: it loses its expiry, and isn't warned of or
// deleted again.
func TestUndeletableVolumesDontExpire(t *testing.T) {
	t.Parallel()
	e := snapEnv(t)
	data := e.unattachedData()
	e.exec(`UPDATE volumes SET delete_after = ?, expiry_warned = 86400, expiry_warned_at = ? WHERE id = ?`,
		e.clock.Now().UTC(), e.clock.Now().UTC().Add(-2*day), data.ID)
	if n, err := e.svc.CheckExpiry(e.t.Context()); err != nil || n != 1 {
		t.Fatalf("expired = %d, %v", n, err)
	}
	e.fake.FailNext(providers.ModeVolumeDelete, unsupportedErr(providers.ModeVolumeDelete))
	e.runKind(vms.KindVolumeDelete)
	got, err := e.svc.GetVolume(e.ctx, data.ID)
	if err != nil || got.State != vms.VolumeAvailable || got.Error != vms.ErrorDeleteUnsupported || !got.DeleteAfter.IsZero() {
		t.Fatalf("undeletable = %+v, %v", got, err)
	}
	warned := e.count(`SELECT count(*) FROM audit_events WHERE action = 'volume.expiry_warn' AND target_id = ?`, data.ID)
	for range 3 {
		if n, err := e.svc.CheckExpiry(e.t.Context()); err != nil || n != 0 {
			t.Fatalf("expired again = %d, %v", n, err)
		}
		e.clock.Advance(20 * day)
	}
	got, _ = e.svc.GetVolume(e.ctx, data.ID)
	if !got.DeleteAfter.IsZero() {
		t.Errorf("given an expiry: %v", got.DeleteAfter)
	}
	if c := e.count(`SELECT count(*) FROM audit_events WHERE action = 'volume.expiry_warn' AND target_id = ?`, data.ID); c != warned {
		t.Errorf("warnings = %d, want %d", c, warned)
	}
	if c := len(e.pending(vms.KindVolumeDelete)); c != 0 {
		t.Errorf("delete jobs = %d", c)
	}
	// Once a server takes it, it expires again when detached.
	e.exec(`UPDATE volumes SET error = NULL WHERE id = ?`, data.ID)
	if _, err := e.svc.CheckExpiry(e.t.Context()); err != nil {
		t.Fatal(err)
	}
	if got, _ := e.svc.GetVolume(e.ctx, data.ID); got.DeleteAfter.IsZero() {
		t.Error("a deletable volume got no expiry")
	}
}
