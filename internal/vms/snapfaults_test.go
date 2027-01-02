package vms_test

import (
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/jobs"
	"github.com/josegonzalez/tidepool/internal/providers"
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
	// A prune that can't enqueue its delete fails the snapshot's job.
	ptpl := e.template("keep1", `{"provider": "fake", "image": "x", "size": "small", "regions": ["local"],
		"snapshots": {"schedule": "@hourly", "keep": 1}}`)
	pv, job := e.create(vms.CreateRequest{Template: ptpl.ID, Name: "keep1"})
	e.runOK(job)
	pdata := e.volumesOf(pv.ID)[vms.VolumeData]
	for i := range 2 {
		if _, err := e.svc.TakeScheduled(e.ctx, pdata.ID, 1); err != nil {
			t.Fatal(err)
		}
		j := e.pending(vms.KindSnapshotCreate)[0]
		if i == 1 {
			drop := e.fault("INSERT ON jobs", "")
			if err := e.run(j); err == nil {
				t.Error("pruned with its delete's job failing")
			}
			drop()
		}
		e.runOK(j)
	}
	if c := e.count(`SELECT count(*) FROM snapshots WHERE volume_id = ? AND state = 'deleting'`, pdata.ID); c != 1 {
		t.Errorf("pruned = %d", c)
	}
	drop = e.fault("UPDATE ON volumes", "NEW.last_scheduled_at IS NOT NULL")
	if _, err := e.svc.TakeScheduled(e.ctx, pdata.ID, 1); err == nil {
		t.Error("took a scheduled snapshot with its mark failing")
	}
	drop()
	// A snapshot the provider can't delete, whose row can't be put back.
	list, _ := e.svc.VolumeSnapshots(e.ctx, pdata.ID)
	if _, err := e.svc.DeleteSnapshot(e.ctx, list[0].ID); err != nil {
		t.Fatal(err)
	}
	e.fake.FailNext(providers.ModeSnapshotDelete, &providers.Error{Provider: "fake", Mode: providers.ModeSnapshotDelete,
		Kind: providers.KindUnsupported, Err: providers.ErrUnsupported})
	drop = e.fault("UPDATE ON snapshots", "")
	failed := 0
	for _, j := range e.pending(vms.KindSnapshotDelete) {
		if e.run(j) != nil {
			failed++
		}
	}
	drop()
	if failed != 1 {
		t.Errorf("failed deletes = %d, want the unsupported one", failed)
	}
	_ = v
}

// TestSnapshotJobFaults covers bad payloads and the database failing the
// records of failed and pruning snapshot jobs: each job runs again.
func TestSnapshotJobFaults(t *testing.T) {
	t.Parallel()
	e := snapEnv(t)
	for _, kind := range []string{vms.KindSnapshotCreate, vms.KindSnapshotDelete, vms.KindVolumeRestore, vms.KindVolumeDelete} {
		if err := e.svc.RunJob(t.Context(), jobs.Job{Kind: kind, Payload: json.RawMessage(`[`)}); !jobs.IsPermanent(err) {
			t.Errorf("a bad %s payload = %v", kind, err)
		}
	}
	_, data := e.withData()
	timeout := &providers.Error{Provider: "fake", Mode: providers.ModeSnapshotCreate, Kind: providers.KindTimeout,
		Err: errors.New("timed out")}
	// A snapshot that failed: dropped, lost, and its audit.
	for _, c := range []struct {
		event string
		err   error
	}{{"DELETE ON snapshots", madeNothing(providers.ModeSnapshotCreate)}, {"UPDATE ON snapshots", timeout},
		{"INSERT ON audit_events", madeNothing(providers.ModeSnapshotCreate)}} {
		n, err := e.svc.TakeSnapshot(e.ctx, data.ID)
		if err != nil {
			t.Fatal(err)
		}
		j := e.pending(vms.KindSnapshotCreate)[0]
		j.Attempts = 3
		e.fake.FailNext(providers.ModeSnapshotCreate, c.err)
		when := ""
		if c.event == "UPDATE ON snapshots" {
			when = "NEW.state = 'lost'"
		}
		drop := e.fault(c.event, when)
		if err := e.svc.RunJob(t.Context(), j); err == nil {
			t.Errorf("recorded a failed snapshot with %s failing", c.event)
		}
		drop()
		// A call that succeeds keeps the provider healthy.
		_, _ = e.Providers.Call(t.Context(), "fake", "", providers.Request{Mode: providers.ModeRegions})
		e.exec(`DELETE FROM snapshots WHERE id = ?`, n.ID)
		e.exec(`DELETE FROM jobs WHERE id = ?`, j.ID)
	}
	// A restore that failed: dropped and lost.
	n := e.snapshot(data.ID)
	rtimeout := &providers.Error{Provider: "fake", Mode: providers.ModeVolumeFromSnapshot, Kind: providers.KindTimeout,
		Err: errors.New("timed out")}
	for _, c := range []struct {
		event string
		err   error
	}{{"DELETE ON volumes", madeNothing(providers.ModeVolumeFromSnapshot)}, {"UPDATE ON volumes", rtimeout}} {
		vol, err := e.svc.RestoreSnapshot(e.ctx, n.ID, vms.RestoreRequest{Name: "copy"})
		if err != nil {
			t.Fatal(err)
		}
		j := e.pending(vms.KindVolumeRestore)[0]
		j.Attempts = j.MaxAttempts
		e.fake.FailNext(providers.ModeVolumeFromSnapshot, c.err)
		when := ""
		if c.event == "UPDATE ON volumes" {
			when = "NEW.state = 'lost'"
		}
		drop := e.fault(c.event, when)
		if err := e.svc.RunJob(t.Context(), j); err == nil {
			t.Errorf("recorded a failed restore with %s failing", c.event)
		}
		drop()
		// A call that succeeds keeps the provider healthy.
		_, _ = e.Providers.Call(t.Context(), "fake", "", providers.Request{Mode: providers.ModeRegions})
		e.exec(`DELETE FROM volumes WHERE id = ?`, vol.ID)
		e.exec(`DELETE FROM jobs WHERE id = ?`, j.ID)
	}
	// A restore whose call can't be marked, or whose audit fails.
	for _, c := range []struct{ event, when string }{{"UPDATE ON volumes", "NEW.create_called_at IS NOT NULL"},
		{"INSERT ON audit_events", ""}} {
		vol, err := e.svc.RestoreSnapshot(e.ctx, n.ID, vms.RestoreRequest{Name: "copy"})
		if err != nil {
			t.Fatal(err)
		}
		j := e.pending(vms.KindVolumeRestore)[0]
		drop := e.fault(c.event, c.when)
		if err := e.run(j); err == nil {
			t.Errorf("restored with %s failing", c.event)
		}
		drop()
		e.runOK(j)
		if got, _ := e.svc.GetVolume(e.ctx, vol.ID); got.State != vms.VolumeAvailable {
			t.Errorf("restored = %+v", got)
		}
		if _, err := e.svc.DeleteVolume(e.ctx, vol.ID); err != nil {
			t.Fatal(err)
		}
		e.runKind(vms.KindVolumeDelete)
	}
}
