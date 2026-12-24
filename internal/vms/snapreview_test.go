package vms_test

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/jobs"
	"github.com/josegonzalez/tidepool/internal/providers"
	"github.com/josegonzalez/tidepool/internal/providers/providertest"
	"github.com/josegonzalez/tidepool/internal/vms"
	"github.com/josegonzalez/tidepool/internal/vms/vmstest"
)

// unsupportedErr is a provider's answer that it can't do mode.
func unsupportedErr(mode providers.Mode) error {
	return &providers.Error{Provider: "fake", Mode: mode, Kind: providers.KindUnsupported, Err: providers.ErrUnsupported}
}

func TestDataSeedRefusesAHomeSnapshot(t *testing.T) {
	t.Parallel()
	e := snapEnv(t)
	v, _ := e.withData()
	home := e.snapshot(e.volumesOf(v.ID)[vms.VolumeHome].ID)
	tpl := e.template("seeded", `{"provider": "fake", "image": "x", "size": "small", "regions": ["local"],
		"data_seed": {"snapshot": "`+home.ID+`"}}`)
	bob := vms.Creator{UserID: vmstest.Bob, Username: "bob", Perms: anyTemplate}
	var inv *vms.InvalidError
	if _, _, err := e.svc.Create(e.ctx, bob, vms.CreateRequest{Template: tpl.ID, Name: "bobs"}); !errors.As(err, &inv) ||
		inv.Field != "template" || !strings.Contains(inv.Problem, "home volume") {
		t.Errorf("a home snapshot as the seed = %v", err)
	}
	if c := e.count(`SELECT count(*) FROM volumes WHERE owner_id = ?`, vmstest.Bob); c != 0 {
		t.Errorf("bob's volumes = %d", c)
	}
}

// TestPruneKeepsSnapshotsBeingRestored covers retention while a restore
// and a snapshot_copy home are made from the snapshots it would prune:
// they are kept until a later prune.
func TestPruneKeepsSnapshotsBeingRestored(t *testing.T) {
	t.Parallel()
	e := snapEnv(t)
	tpl := e.template("nightly", `{"provider": "fake", "image": "x", "size": "small", "regions": ["local"],
		"snapshots": {"schedule": "@daily", "keep": 1}, "home": {"second_server": "snapshot_copy"}}`)
	v, job := e.create(vms.CreateRequest{Template: tpl.ID, Name: "nightly"})
	e.runOK(job)
	if err := e.Bootstrap(v.ID); err != nil {
		t.Fatal(err)
	}
	data, home := e.volumesOf(v.ID)[vms.VolumeData], e.volumesOf(v.ID)[vms.VolumeHome]
	nightly := func(at time.Time) {
		t.Helper()
		e.clock.Set(at)
		if _, err := e.svc.CheckSchedules(e.t.Context()); err != nil {
			t.Fatal(err)
		}
		e.runKind(vms.KindSnapshotCreate)
	}
	midnight := vmstest.Start.UTC().Truncate(24 * time.Hour).Add(24 * time.Hour)
	nightly(vmstest.Start)
	nightly(midnight)
	dlist, _ := e.svc.VolumeSnapshots(e.ctx, data.ID)
	hlist, _ := e.svc.VolumeSnapshots(e.ctx, home.ID)
	if len(dlist) != 1 || len(hlist) != 1 {
		t.Fatalf("snapshots = %d, %d", len(dlist), len(hlist))
	}
	oldData, oldHome := dlist[0], hlist[0]
	restored, err := e.svc.RestoreSnapshot(e.ctx, oldData.ID, vms.RestoreRequest{Name: "copy"})
	if err != nil {
		t.Fatal(err)
	}
	second, secondJob := e.create(vms.CreateRequest{Template: tpl.ID, Name: "second"})
	nightly(midnight.Add(24 * time.Hour))
	for _, n := range []vms.Snapshot{oldData, oldHome} {
		if got, _ := e.svc.GetSnapshot(e.ctx, n.ID); got.State != vms.SnapshotAvailable {
			t.Errorf("pruned while in use: %+v", got)
		}
	}
	e.runKind(vms.KindVolumeRestore)
	if got, err := e.svc.GetVolume(e.ctx, restored.ID); err != nil || got.State != vms.VolumeAvailable {
		t.Errorf("restored = %+v, %v", got, err)
	}
	e.runOK(secondJob)
	if cp := e.volumesOf(second.ID)[vms.VolumeHome]; cp.SourceSnapshotID != oldHome.ID || cp.ProviderVolumeID == "" {
		t.Errorf("copy = %+v", cp)
	}
	// The next prune takes them.
	nightly(midnight.Add(48 * time.Hour))
	for _, n := range []vms.Snapshot{oldData, oldHome} {
		if got, _ := e.svc.GetSnapshot(e.ctx, n.ID); got.State != vms.SnapshotDeleting {
			t.Errorf("kept after use: %+v", got)
		}
	}
}

// TestRestoreOfAGoneSnapshot covers volumes whose snapshot stopped being
// available before their job ran: a restore is dropped, and a
// snapshot_copy create fails for good.
func TestRestoreOfAGoneSnapshot(t *testing.T) {
	t.Parallel()
	e := snapEnv(t)
	tpl := e.template("copy", `{"provider": "fake", "image": "x", "size": "small", "regions": ["local"],
		"home": {"second_server": "snapshot_copy"}}`)
	first, job := e.create(vms.CreateRequest{Template: tpl.ID, Name: "first"})
	e.runOK(job)
	data, home := e.volumesOf(first.ID)[vms.VolumeData], e.volumesOf(first.ID)[vms.VolumeHome]
	n := e.snapshot(data.ID)
	vol, err := e.svc.RestoreSnapshot(e.ctx, n.ID, vms.RestoreRequest{Name: "copy"})
	if err != nil {
		t.Fatal(err)
	}
	e.exec(`UPDATE snapshots SET state = 'deleting' WHERE id = ?`, n.ID)
	e.runKind(vms.KindVolumeRestore)
	if _, err := e.svc.GetVolume(e.ctx, vol.ID); !errors.Is(err, vms.ErrVolumeNotFound) {
		t.Errorf("restore of a deleting snapshot = %v", err)
	}
	h := e.snapshot(home.ID)
	_, job = e.create(vms.CreateRequest{Template: tpl.ID, Name: "second"})
	e.exec(`UPDATE snapshots SET state = 'deleting' WHERE id = ?`, h.ID)
	if err := e.run(job); err == nil || !jobs.IsPermanent(errors.Unwrap(err)) || !strings.Contains(err.Error(), "is gone") {
		t.Errorf("copy from a deleting snapshot = %v", err)
	}
	if calls := e.fake.Calls(); len(calls) > 0 {
		for _, c := range calls {
			if c.Mode == providers.ModeVolumeFromSnapshot && c.SnapshotID == h.ProviderSnapshotID {
				t.Error("the provider was asked to copy a deleting snapshot")
			}
		}
	}
	// A clone whose snapshot was deleted outright.
	d2 := e.snapshot(data.ID)
	_, job = e.create(vms.CreateRequest{Template: tpl.ID, Name: "clone", DataSnapshot: d2.ID})
	e.exec(`DELETE FROM snapshots WHERE id = ?`, d2.ID)
	if err := e.run(job); err == nil || !jobs.IsPermanent(errors.Unwrap(err)) {
		t.Errorf("clone of a deleted snapshot = %v", err)
	}
}

func TestDeleteUnsupportedAfterTheNameIsReused(t *testing.T) {
	t.Parallel()
	e := snapEnv(t)
	v, data := e.withData()
	e.terminated(v.ID)
	if _, err := e.svc.DeleteVolume(e.ctx, data.ID); err != nil {
		t.Fatal(err)
	}
	nv, job := e.create(vms.CreateRequest{Name: v.Name})
	e.runOK(job)
	e.fake.FailNext(providers.ModeVolumeDelete, unsupportedErr(providers.ModeVolumeDelete))
	e.runOK(e.pending(vms.KindVolumeDelete)[0])
	old, err := e.svc.GetVolume(e.ctx, data.ID)
	if err != nil || old.State != vms.VolumeLost || old.Error != vms.ErrorDeleteUnsupported {
		t.Errorf("old = %+v, %v", old, err)
	}
	if got := e.volumesOf(nv.ID)[vms.VolumeData]; got.State != vms.VolumeAttached || got.ID == data.ID {
		t.Errorf("new = %+v", got)
	}
}

func TestCreateWhileTheHomeIsBusy(t *testing.T) {
	t.Parallel()
	e := snapEnv(t)
	v, _ := e.withData()
	home := e.volumesOf(v.ID)[vms.VolumeHome]
	n := e.snapshot(home.ID)
	e.terminated(v.ID)
	// A change to the unattached home.
	e.exec(`UPDATE volumes SET state = 'resizing' WHERE id = ?`, home.ID)
	if _, _, err := e.svc.Create(e.ctx, e.ada, vms.CreateRequest{Name: "other"}); !errors.Is(err, vms.ErrVolumeState) ||
		!strings.Contains(err.Error(), "resizing") {
		t.Errorf("create while the home resizes = %v", err)
	}
	e.exec(`UPDATE volumes SET state = 'available' WHERE id = ?`, home.ID)
	if _, err := e.svc.DeleteVolume(e.ctx, home.ID); err != nil {
		t.Fatal(err)
	}
	e.runKind(vms.KindVolumeDelete)
	restored, err := e.svc.RestoreSnapshot(e.ctx, n.ID, vms.RestoreRequest{Kind: vms.VolumeHome})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.svc.Create(e.ctx, e.ada, vms.CreateRequest{Name: "other"}); !errors.Is(err, vms.ErrVolumeState) ||
		!strings.Contains(err.Error(), "your home is being restored") {
		t.Errorf("create while the home is restored = %v", err)
	}
	// Nor can it be deleted while it is made.
	if _, err := e.svc.DeleteVolume(e.ctx, restored.ID); !errors.Is(err, vms.ErrVolumeState) ||
		!strings.Contains(err.Error(), "being made") {
		t.Errorf("delete while made = %v", err)
	}
	e.runKind(vms.KindVolumeRestore)
	if _, job, err := e.svc.Create(e.ctx, e.ada, vms.CreateRequest{Name: "other"}); err != nil {
		t.Fatal(err)
	} else {
		e.runOK(job)
	}
}

func TestShortExpiryWarnsOnce(t *testing.T) {
	t.Parallel()
	e := snapEnv(t)
	data := e.unattachedData()
	now := e.clock.Now().UTC()
	e.exec(`UPDATE volumes SET delete_after = ? WHERE id = ?`, now.Add(2*time.Hour), data.ID)
	if _, err := e.svc.CheckExpiry(e.t.Context()); err != nil {
		t.Fatal(err)
	}
	got, _ := e.svc.GetVolume(e.ctx, data.ID)
	if !got.DeleteAfter.Equal(now.Add(day)) {
		t.Errorf("delete after = %v, want %v", got.DeleteAfter, now.Add(day))
	}
	e.clock.Advance(day)
	if n, err := e.svc.CheckExpiry(e.t.Context()); err != nil || n != 1 {
		t.Fatalf("expired = %d, %v", n, err)
	}
	if c := e.count(`SELECT count(*) FROM audit_events WHERE action = 'volume.expiry_warn' AND target_id = ?`, data.ID); c != 1 {
		t.Errorf("warnings = %d", c)
	}
}

func TestExpiryThatMovedIsKept(t *testing.T) {
	t.Parallel()
	e := snapEnv(t)
	data := e.unattachedData()
	now := e.clock.Now().UTC()
	// Read as expired, with its last warning long sent; it has since
	// moved.
	deleted, err := e.svc.ExpireAsRead(e.ctx, data, now.Add(-time.Hour), now.Add(-2*day))
	if err != nil || deleted {
		t.Errorf("expire = %v, %v", deleted, err)
	}
	// Nor is it warned again.
	if deleted, err := e.svc.ExpireAsRead(e.ctx, data, now.Add(-time.Hour), now); err != nil || deleted {
		t.Errorf("warn = %v, %v", deleted, err)
	}
	if got, _ := e.svc.GetVolume(e.ctx, data.ID); got.State != vms.VolumeAvailable {
		t.Errorf("volume = %+v", got)
	}
	if c := e.count(`SELECT count(*) FROM audit_events WHERE action = 'volume.expiry_warn'`); c != 0 {
		t.Errorf("warnings = %d", c)
	}
	// One without a detach time counts from its last change.
	e.exec(`UPDATE volumes SET delete_after = NULL, last_detached_at = NULL WHERE id = ?`, data.ID)
	if _, err := e.svc.CheckExpiry(e.t.Context()); err != nil {
		t.Fatal(err)
	}
	if got, _ := e.svc.GetVolume(e.ctx, data.ID); !got.DeleteAfter.Equal(now.Add(30 * day)) {
		t.Errorf("delete after = %v", got.DeleteAfter)
	}
}

func TestTerminateBeforeTheCopyIsMade(t *testing.T) {
	t.Parallel()
	e := snapEnv(t)
	tpl := e.template("copy", `{"provider": "fake", "image": "x", "size": "small", "regions": ["local"],
		"home": {"second_server": "snapshot_copy"}}`)
	first, job := e.create(vms.CreateRequest{Template: tpl.ID, Name: "first"})
	e.runOK(job)
	e.snapshot(e.volumesOf(first.ID)[vms.VolumeHome].ID)
	second, _ := e.create(vms.CreateRequest{Template: tpl.ID, Name: "second"})
	cp := e.volumesOf(second.ID)[vms.VolumeHome]
	if !cp.Scratch {
		t.Fatalf("copy = %+v", cp)
	}
	_, tjob, err := e.svc.Terminate(e.ctx, second.ID)
	if err != nil {
		t.Fatal(err)
	}
	e.runOK(tjob)
	if _, err := e.svc.GetVolume(e.ctx, cp.ID); !errors.Is(err, vms.ErrVolumeNotFound) {
		t.Errorf("unmade copy = %v", err)
	}
}

// TestSnapshotJobsOfChangedRows covers jobs whose rows are gone or have
// changed state.
func TestSnapshotJobsOfChangedRows(t *testing.T) {
	t.Parallel()
	e := snapEnv(t)
	v, data := e.withData()
	// A snapshot create whose snapshot is gone, or already done.
	n, err := e.svc.TakeSnapshot(e.ctx, data.ID)
	if err != nil {
		t.Fatal(err)
	}
	j := e.pending(vms.KindSnapshotCreate)[0]
	e.exec(`UPDATE snapshots SET state = 'available' WHERE id = ?`, n.ID)
	e.runOK(j)
	e.exec(`DELETE FROM snapshots WHERE id = ?`, n.ID)
	e.runOK(j)
	// A snapshot delete whose snapshot is gone, or not deleting.
	n = e.snapshot(data.ID)
	if _, err := e.svc.DeleteSnapshot(e.ctx, n.ID); err != nil {
		t.Fatal(err)
	}
	j = e.pending(vms.KindSnapshotDelete)[0]
	e.exec(`UPDATE snapshots SET state = 'available' WHERE id = ?`, n.ID)
	e.runOK(j)
	if got, _ := e.svc.GetSnapshot(e.ctx, n.ID); got.State != vms.SnapshotAvailable {
		t.Errorf("snapshot = %+v", got)
	}
	e.exec(`DELETE FROM snapshots WHERE id = ?`, n.ID)
	e.runOK(j)
	// A restore whose volume is gone, or no longer being made.
	n = e.snapshot(data.ID)
	vol, err := e.svc.RestoreSnapshot(e.ctx, n.ID, vms.RestoreRequest{Name: "copy"})
	if err != nil {
		t.Fatal(err)
	}
	j = e.pending(vms.KindVolumeRestore)[0]
	e.exec(`UPDATE volumes SET state = 'available' WHERE id = ?`, vol.ID)
	e.runOK(j)
	e.exec(`DELETE FROM volumes WHERE id = ?`, vol.ID)
	e.runOK(j)
	// A volume delete whose volume is gone, or not deleting.
	e.terminated(v.ID)
	if _, err := e.svc.DeleteVolume(e.ctx, data.ID); err != nil {
		t.Fatal(err)
	}
	j = e.pending(vms.KindVolumeDelete)[0]
	e.exec(`UPDATE volumes SET state = 'available' WHERE id = ?`, data.ID)
	e.runOK(j)
	e.exec(`DELETE FROM snapshots WHERE volume_id = ?`, data.ID)
	e.exec(`DELETE FROM volumes WHERE id = ?`, data.ID)
	e.runOK(j)
	// A scheduled snapshot of a volume that vanished.
	if took, err := e.svc.TakeScheduled(e.ctx, "gone", 1); err != nil || took {
		t.Errorf("scheduled of a gone volume = %v, %v", took, err)
	}
}

func TestRestoreRetriesAndUnsupported(t *testing.T) {
	t.Parallel()
	e := snapEnv(t)
	_, data := e.withData()
	n := e.snapshot(data.ID)
	vol, err := e.svc.RestoreSnapshot(e.ctx, n.ID, vms.RestoreRequest{Name: "copy"})
	if err != nil {
		t.Fatal(err)
	}
	// A failure before the last attempt is tried again.
	e.fake.FailNext(providers.ModeVolumeFromSnapshot, errors.New("busy"))
	j := e.pending(vms.KindVolumeRestore)[0]
	if err := e.run(j); err == nil {
		t.Fatal("a failed first attempt succeeded")
	}
	if got, _ := e.svc.GetVolume(e.ctx, vol.ID); got.State != vms.VolumeCreating {
		t.Errorf("after a failed attempt = %+v", got)
	}
	// A degraded provider holds it.
	e.degrade()
	if err := e.run(j); err == nil {
		t.Fatal("ran against a degraded provider")
	} else if _, held := jobs.IsHold(errors.Unwrap(err)); !held {
		t.Errorf("err = %v", err)
	}
	// One that can't restore drops it at once.
	u := snapEnv(t)
	_, udata := u.withData()
	un := u.snapshot(udata.ID)
	uvol, err := u.svc.RestoreSnapshot(u.ctx, un.ID, vms.RestoreRequest{Name: "copy"})
	if err != nil {
		t.Fatal(err)
	}
	u.fake.FailNext(providers.ModeVolumeFromSnapshot, unsupportedErr(providers.ModeVolumeFromSnapshot))
	u.runKind(vms.KindVolumeRestore)
	if _, err := u.svc.GetVolume(u.ctx, uvol.ID); !errors.Is(err, vms.ErrVolumeNotFound) {
		t.Errorf("unsupported restore = %v", err)
	}
	if c := u.count(`SELECT count(*) FROM activity_events WHERE summary LIKE '%can''t make a volume from a snapshot%'`); c != 1 {
		t.Errorf("feed = %d", c)
	}
}

func TestCloneWithoutVolumes(t *testing.T) {
	t.Parallel()
	e := newEnvWith(t, &providertest.Fake{Name: "fake"})
	e.KnownWithoutVolumes()
	var inv *vms.InvalidError
	if _, _, err := e.svc.Create(e.ctx, e.ada, vms.CreateRequest{Name: "c", DataSnapshot: "any"}); !errors.As(err, &inv) ||
		inv.Field != "data_snapshot" || !strings.Contains(inv.Problem, "no volumes") {
		t.Errorf("clone without volumes = %v", err)
	}
}
