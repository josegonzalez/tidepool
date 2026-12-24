package vms_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/providers"
	"github.com/josegonzalez/tidepool/internal/vms"
	"github.com/josegonzalez/tidepool/internal/vms/vmstest"
)

const day = 24 * time.Hour

// unattachedData makes a server, terminates it, and returns its data
// volume, now unattached.
func (e *env) unattachedData() vms.Volume {
	e.t.Helper()
	v, data := e.withData()
	e.terminated(v.ID)
	got, err := e.svc.GetVolume(e.ctx, data.ID)
	if err != nil {
		e.t.Fatal(err)
	}
	return got
}

func TestDeleteVolume(t *testing.T) {
	t.Parallel()
	e := snapEnv(t)
	v, data := e.withData()
	if _, err := e.svc.DeleteVolume(e.ctx, data.ID); !errors.Is(err, vms.ErrVolumeState) {
		t.Errorf("attached = %v", err)
	}
	n := e.snapshot(data.ID)
	e.terminated(v.ID)
	creating, err := e.svc.TakeSnapshot(e.ctx, data.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.DeleteVolume(e.ctx, data.ID); !errors.Is(err, vms.ErrVolumeState) {
		t.Errorf("while snapshotting = %v", err)
	}
	e.runKind(vms.KindSnapshotCreate)
	before := e.storage(vmstest.Ada)
	got, err := e.svc.DeleteVolume(e.ctx, data.ID)
	if err != nil || got.State != vms.VolumeDeleting {
		t.Fatalf("delete = %+v, %v", got, err)
	}
	// Still counted until it is gone.
	if e.storage(vmstest.Ada) != before {
		t.Error("a deleting volume stopped counting")
	}
	if _, err := e.svc.DeleteVolume(e.ctx, data.ID); !errors.Is(err, vms.ErrVolumeState) {
		t.Errorf("deleting twice = %v", err)
	}
	// A create of the name meanwhile makes a new data volume.
	nv, job := e.create(vms.CreateRequest{Name: v.Name})
	e.runOK(job)
	if fresh := e.volumesOf(nv.ID)[vms.VolumeData]; fresh.ID == data.ID {
		t.Error("the create took a volume being deleted")
	}
	e.runKind(vms.KindVolumeDelete)
	if _, err := e.svc.GetVolume(e.ctx, data.ID); !errors.Is(err, vms.ErrVolumeNotFound) {
		t.Errorf("deleted = %v", err)
	}
	if _, ok := e.fake.Volume(data.ProviderVolumeID); ok {
		t.Error("the provider's volume is still there")
	}
	// Its snapshots are kept.
	for _, id := range []string{n.ID, creating.ID} {
		if _, err := e.svc.GetSnapshot(e.ctx, id); err != nil {
			t.Errorf("snapshot %s = %v", id, err)
		}
	}
	if c := e.count(`SELECT count(*) FROM audit_events WHERE action = 'volume.delete' AND target_id = ?`, data.ID); c != 1 {
		t.Errorf("audits = %d", c)
	}
	if _, err := e.svc.DeleteVolume(e.ctx, "nope"); !errors.Is(err, vms.ErrVolumeNotFound) {
		t.Errorf("unknown = %v", err)
	}
}

func TestDeleteLostAndHomeVolumes(t *testing.T) {
	t.Parallel()
	e := snapEnv(t)
	v, data := e.withData()
	home := e.volumesOf(v.ID)[vms.VolumeHome]
	e.terminated(v.ID)
	e.exec(`UPDATE volumes SET state = 'lost', provider_volume_id = NULL WHERE id = ?`, data.ID)
	for _, id := range []string{data.ID, home.ID} {
		if _, err := e.svc.DeleteVolume(e.ctx, id); err != nil {
			t.Fatal(err)
		}
	}
	e.runKind(vms.KindVolumeDelete)
	for _, id := range []string{data.ID, home.ID} {
		if _, err := e.svc.GetVolume(e.ctx, id); !errors.Is(err, vms.ErrVolumeNotFound) {
			t.Errorf("volume %s = %v", id, err)
		}
	}
	// The lost one was deleted at the provider by its labels.
	var lost bool
	for _, c := range e.fake.Calls() {
		if c.Mode == providers.ModeVolumeDelete && c.Labels[vms.LabelVolume] == data.ID && c.Volume.ID == "" {
			lost = true
		}
	}
	if !lost {
		t.Error("no volume-delete for the lost volume")
	}
}

func TestDeleteVolumeProviderFailures(t *testing.T) {
	t.Parallel()
	e := snapEnv(t)
	data := e.unattachedData()
	if _, err := e.svc.DeleteVolume(e.ctx, data.ID); err != nil {
		t.Fatal(err)
	}
	e.fake.FailNext(providers.ModeVolumeDelete, errors.New("busy"))
	j := e.pending(vms.KindVolumeDelete)[0]
	if err := e.run(j); err == nil {
		t.Error("a failed delete succeeded")
	}
	e.fake.FailNext(providers.ModeVolumeDelete, &providers.Error{Provider: "fake", Mode: providers.ModeVolumeDelete,
		Kind: providers.KindUnsupported, Err: providers.ErrUnsupported})
	e.runOK(j)
	got, err := e.svc.GetVolume(e.ctx, data.ID)
	if err != nil || got.State != vms.VolumeAvailable || got.Error != vms.ErrorDeleteUnsupported {
		t.Errorf("unsupported = %+v, %v", got, err)
	}
	// A job whose volume is gone does nothing.
	e.exec(`DELETE FROM volumes WHERE id = ?`, data.ID)
	j2, _, err := e.queue.Enqueue(e.t.Context(), vms.KindVolumeDelete, map[string]string{"volume_id": data.ID})
	if err != nil {
		t.Fatal(err)
	}
	e.runOK(j2)
}

func TestDeleteVolumeDegraded(t *testing.T) {
	t.Parallel()
	e := snapEnv(t)
	data := e.unattachedData()
	if _, err := e.svc.DeleteVolume(e.ctx, data.ID); err != nil {
		t.Fatal(err)
	}
	e.degrade()
	if err := e.Drain(); err != nil {
		t.Fatal(err)
	}
	if got, _ := e.svc.GetVolume(e.ctx, data.ID); got.State != vms.VolumeDeleting {
		t.Errorf("held = %+v", got)
	}
}

func TestDetachSetsExpiry(t *testing.T) {
	t.Parallel()
	e := snapEnv(t)
	tpl := e.template("short", `{"provider": "fake", "image": "x", "size": "small", "regions": ["local"], "data": {"expiry": "3d"}}`)
	v, job := e.create(vms.CreateRequest{Template: tpl.ID, Name: "short"})
	e.runOK(job)
	home := e.volumesOf(v.ID)[vms.VolumeHome]
	data := e.volumesOf(v.ID)[vms.VolumeData]
	e.terminated(v.ID)
	got, _ := e.svc.GetVolume(e.ctx, data.ID)
	if !got.DeleteAfter.Equal(vmstest.Start.Add(3 * day)) {
		t.Errorf("delete after = %v", got.DeleteAfter)
	}
	// A home never expires.
	if h, _ := e.svc.GetVolume(e.ctx, home.ID); !h.DeleteAfter.IsZero() {
		t.Errorf("home delete after = %v", h.DeleteAfter)
	}
	// Reattached, it no longer expires.
	nv, job := e.create(vms.CreateRequest{Template: tpl.ID, Name: "short"})
	e.runOK(job)
	if got := e.volumesOf(nv.ID)[vms.VolumeData]; !got.DeleteAfter.IsZero() {
		t.Errorf("reattached delete after = %v", got.DeleteAfter)
	}
}

func TestDetachAndAttachExpiry(t *testing.T) {
	t.Parallel()
	e := snapEnv(t)
	v, data := e.withData()
	_, job, err := e.svc.Stop(e.ctx, v.ID)
	if err != nil {
		t.Fatal(err)
	}
	e.runOK(job)
	got, err := e.svc.DetachVolume(e.ctx, data.ID)
	if err != nil || !got.DeleteAfter.Equal(vmstest.Start.Add(30*day)) {
		t.Fatalf("detach = %+v, %v", got, err)
	}
	if got, err = e.svc.AttachVolume(e.ctx, data.ID, v.ID); err != nil || !got.DeleteAfter.IsZero() {
		t.Errorf("attach = %+v, %v", got, err)
	}
}

func TestExpiry(t *testing.T) {
	t.Parallel()
	e := snapEnv(t)
	data := e.unattachedData()
	expires := data.DeleteAfter
	check := func(wantDeleted int) {
		t.Helper()
		n, err := e.svc.CheckExpiry(e.t.Context())
		if err != nil || n != wantDeleted {
			t.Fatalf("CheckExpiry = %d, %v; want %d", n, err, wantDeleted)
		}
	}
	warnings := func() int {
		return e.count(`SELECT count(*) FROM activity_events WHERE action = 'volume.expiry_warning' AND owner_id = ?`, vmstest.Ada)
	}
	check(0)
	if warnings() != 0 {
		t.Fatal("warned a month ahead")
	}
	e.clock.Set(expires.Add(-7*day + time.Minute))
	check(0)
	check(0)
	if warnings() != 1 {
		t.Fatalf("warnings at 7 days = %d", warnings())
	}
	e.clock.Set(expires.Add(-day + time.Minute))
	check(0)
	if warnings() != 2 {
		t.Fatalf("warnings at 1 day = %d", warnings())
	}
	e.clock.Set(expires.Add(time.Minute))
	check(1)
	got, err := e.svc.GetVolume(e.ctx, data.ID)
	if err != nil || got.State != vms.VolumeDeleting {
		t.Fatalf("expired = %+v, %v", got, err)
	}
	if c := e.count(`SELECT count(*) FROM audit_events WHERE action = 'volume.delete' AND details LIKE '%expiry%'`); c != 1 {
		t.Errorf("audits = %d", c)
	}
	if c := e.count(`SELECT count(*) FROM activity_events WHERE action = 'volume.expire'`); c != 1 {
		t.Errorf("feed = %d", c)
	}
	e.runKind(vms.KindVolumeDelete)
	if _, err := e.svc.GetVolume(e.ctx, data.ID); !errors.Is(err, vms.ErrVolumeNotFound) {
		t.Errorf("deleted = %v", err)
	}
}

func TestExpiryWaitsForItsLastWarning(t *testing.T) {
	t.Parallel()
	e := snapEnv(t)
	data := e.unattachedData()
	// The control server was down past the expiry: the last warning is
	// sent now, and the volume waits a day for it.
	late := data.DeleteAfter.Add(5 * day)
	e.clock.Set(late)
	if n, err := e.svc.CheckExpiry(e.t.Context()); err != nil || n != 0 {
		t.Fatalf("CheckExpiry = %d, %v", n, err)
	}
	got, _ := e.svc.GetVolume(e.ctx, data.ID)
	if got.State != vms.VolumeAvailable || !got.DeleteAfter.Equal(late.Add(day)) {
		t.Fatalf("put back = %+v", got)
	}
	e.clock.Set(late.Add(day - time.Minute))
	if n, _ := e.svc.CheckExpiry(e.t.Context()); n != 0 {
		t.Error("deleted before the warning had its day")
	}
	e.clock.Set(late.Add(day))
	if n, _ := e.svc.CheckExpiry(e.t.Context()); n != 1 {
		t.Error("not deleted after the warning's day")
	}
}

func TestExpiryOfVolumesWithoutOne(t *testing.T) {
	t.Parallel()
	e := snapEnv(t)
	data := e.unattachedData()
	// A volume from before expiry gets the global one from its detach.
	e.exec(`UPDATE volumes SET delete_after = NULL WHERE id = ?`, data.ID)
	(*e.cfg).Defaults.Data.Expiry = config.Duration(2 * day)
	if _, err := e.svc.CheckExpiry(e.t.Context()); err != nil {
		t.Fatal(err)
	}
	// Two days from its detach would skip the 7-day warning, so it gets
	// 7 days from now.
	got, _ := e.svc.GetVolume(e.ctx, data.ID)
	if want := e.clock.Now().UTC().Add(7 * day); !got.DeleteAfter.Equal(want) {
		t.Errorf("delete after = %v, want %v", got.DeleteAfter, want)
	}
	// A long expiry keeps its own date.
	(*e.cfg).Defaults.Data.Expiry = config.Duration(60 * day)
	e.exec(`UPDATE volumes SET delete_after = NULL WHERE id = ?`, data.ID)
	if _, err := e.svc.CheckExpiry(e.t.Context()); err != nil {
		t.Fatal(err)
	}
	if got, _ := e.svc.GetVolume(e.ctx, data.ID); !got.DeleteAfter.Equal(data.LastDetachedAt.Add(60 * day)) {
		t.Errorf("delete after = %v, want %v", got.DeleteAfter, data.LastDetachedAt.Add(60*day))
	}
	// The 7-day warning went out.
	if c := e.count(`SELECT count(*) FROM activity_events WHERE action = 'volume.expiry_warning'`); c != 1 {
		t.Errorf("warnings = %d", c)
	}
}

func TestRunExpiryAndSnapshots(t *testing.T) {
	t.Parallel()
	e := snapEnv(t)
	ctx, cancel := context.WithCancel(e.t.Context())
	done := make(chan struct{}, 2)
	go func() { e.svc.RunExpiry(ctx); done <- struct{}{} }()
	go func() { e.svc.RunSnapshots(ctx); done <- struct{}{} }()
	if err := e.clock.BlockUntil(e.t.Context(), 2); err != nil {
		t.Fatal(err)
	}
	e.clock.Advance(vms.ExpiryInterval)
	cancel()
	<-done
	<-done
}
