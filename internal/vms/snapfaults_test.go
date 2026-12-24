package vms_test

import (
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/vms"
)

// TestSnapshotFaults covers the database failing a snapshot's records:
// each change fails whole, and its job runs again.
func TestSnapshotFaults(t *testing.T) {
	t.Parallel()
	e := snapEnv(t)
	_, data := e.withData()
	for _, event := range []string{"INSERT ON snapshots", "INSERT ON audit_events", "INSERT ON jobs"} {
		drop := e.fault(event, "")
		if _, err := e.svc.TakeSnapshot(e.ctx, data.ID); err == nil {
			t.Errorf("took a snapshot with %s failing", event)
		}
		drop()
	}
	if c := e.count(`SELECT count(*) FROM snapshots`); c != 0 {
		t.Fatalf("snapshots = %d", c)
	}
	// The create job's records.
	for _, event := range []string{"UPDATE ON snapshots", "INSERT ON activity_events"} {
		if _, err := e.svc.TakeSnapshot(e.ctx, data.ID); err != nil {
			t.Fatal(err)
		}
		j := e.pending(vms.KindSnapshotCreate)[0]
		drop := e.fault(event, "")
		if err := e.run(j); err == nil {
			t.Errorf("recorded a snapshot with %s failing", event)
		}
		drop()
		e.runOK(j)
	}
	list, err := e.svc.VolumeSnapshots(e.ctx, data.ID)
	if err != nil || len(list) != 2 {
		t.Fatalf("snapshots = %+v, %v", list, err)
	}
	n := list[0]
	for _, event := range []string{"UPDATE ON snapshots", "INSERT ON audit_events", "INSERT ON jobs"} {
		drop := e.fault(event, "")
		if _, err := e.svc.DeleteSnapshot(e.ctx, n.ID); err == nil {
			t.Errorf("deleted a snapshot with %s failing", event)
		}
		drop()
	}
	if _, err := e.svc.DeleteSnapshot(e.ctx, n.ID); err != nil {
		t.Fatal(err)
	}
	j := e.pending(vms.KindSnapshotDelete)[0]
	drop := e.fault("DELETE ON snapshots", "")
	if err := e.run(j); err == nil {
		t.Error("removed a snapshot with its delete failing")
	}
	drop()
	e.runOK(j)

	// Restores.
	keep := list[1]
	for _, event := range []string{"INSERT ON volumes", "INSERT ON audit_events", "INSERT ON jobs"} {
		drop := e.fault(event, "")
		if _, err := e.svc.RestoreSnapshot(e.ctx, keep.ID, vms.RestoreRequest{Name: "copy"}); err == nil {
			t.Errorf("restored with %s failing", event)
		}
		drop()
	}
	vol, err := e.svc.RestoreSnapshot(e.ctx, keep.ID, vms.RestoreRequest{Name: "copy"})
	if err != nil {
		t.Fatal(err)
	}
	j = e.pending(vms.KindVolumeRestore)[0]
	drop = e.fault("UPDATE ON volumes", "NEW.state = 'available'")
	if err := e.run(j); err == nil {
		t.Error("recorded a restore with its update failing")
	}
	drop()
	e.runOK(j)
	if got, _ := e.svc.GetVolume(e.ctx, vol.ID); got.State != vms.VolumeAvailable {
		t.Errorf("restored = %+v", got)
	}

	// Volume deletes.
	for _, event := range []string{"UPDATE ON volumes", "INSERT ON audit_events", "INSERT ON jobs"} {
		drop := e.fault(event, "")
		if _, err := e.svc.DeleteVolume(e.ctx, vol.ID); err == nil {
			t.Errorf("deleted a volume with %s failing", event)
		}
		drop()
	}
	if _, err := e.svc.DeleteVolume(e.ctx, vol.ID); err != nil {
		t.Fatal(err)
	}
	j = e.pending(vms.KindVolumeDelete)[0]
	drop = e.fault("DELETE ON volumes", "")
	if err := e.run(j); err == nil {
		t.Error("removed a volume with its delete failing")
	}
	drop()
	e.runOK(j)
}

// TestExpiryFaults covers the database failing an expiry's records.
func TestExpiryFaults(t *testing.T) {
	t.Parallel()
	e := snapEnv(t)
	data := e.unattachedData()
	e.clock.Set(data.DeleteAfter.Add(-2 * day))
	for _, event := range []string{"UPDATE ON volumes", "INSERT ON audit_events", "INSERT ON activity_events"} {
		drop := e.fault(event, "")
		if _, err := e.svc.CheckExpiry(e.t.Context()); err == nil {
			t.Errorf("warned with %s failing", event)
		}
		drop()
	}
	e.exec(`UPDATE volumes SET delete_after = NULL WHERE id = ?`, data.ID)
	drop := e.fault("UPDATE ON volumes", "NEW.delete_after IS NOT NULL")
	if _, err := e.svc.CheckExpiry(e.t.Context()); err == nil {
		t.Error("set an expiry with its update failing")
	}
	drop()
	e.exec(`UPDATE volumes SET delete_after = ?, expiry_warned = 86400, expiry_warned_at = ? WHERE id = ?`,
		e.clock.Now().UTC(), e.clock.Now().UTC().Add(-2*day), data.ID)
	drop = e.fault("INSERT ON jobs", "")
	if _, err := e.svc.CheckExpiry(e.t.Context()); err == nil {
		t.Error("expired with its job failing")
	}
	drop()
	// The schedule's mark.
	tpl := e.template("hourly", `{"provider": "fake", "image": "x", "size": "small", "regions": ["local"],
		"snapshots": {"schedule": "@hourly"}}`)
	v, job := e.create(vms.CreateRequest{Template: tpl.ID, Name: "hourly"})
	e.runOK(job)
	drop = e.fault("UPDATE ON volumes", "NEW.last_scheduled_at IS NOT NULL")
	if _, err := e.svc.CheckSchedules(e.t.Context()); err == nil {
		t.Error("marked a schedule with its update failing")
	}
	drop()
	if _, err := e.svc.CheckSchedules(e.t.Context()); err != nil {
		t.Fatal(err)
	}
	e.clock.Advance(time.Hour)
	drop = e.fault("INSERT ON snapshots", "")
	if _, err := e.svc.CheckSchedules(e.t.Context()); err == nil {
		t.Error("took a scheduled snapshot with its insert failing")
	}
	drop()
	_ = v
}
