package vms_test

import (
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/vms"
	"github.com/josegonzalez/tidepool/internal/vms/vmstest"
)

func TestScheduledSnapshots(t *testing.T) {
	t.Parallel()
	e := snapEnv(t)
	tpl := e.template("nightly", `{"provider": "fake", "image": "x", "size": "small", "regions": ["local"],
		"snapshots": {"schedule": "@daily", "keep": 2}}`)
	v, job := e.create(vms.CreateRequest{Template: tpl.ID, Name: "nightly"})
	e.runOK(job)
	if err := e.Bootstrap(v.ID); err != nil {
		t.Fatal(err)
	}
	data := e.volumesOf(v.ID)[vms.VolumeData]
	// A server on the default template (schedule off) is never taken.
	other, ojob := e.create(vms.CreateRequest{Template: e.tpl.ID})
	e.runOK(ojob)
	check := func(want int) {
		t.Helper()
		n, err := e.svc.CheckSchedules(e.t.Context())
		if err != nil || n != want {
			t.Fatalf("CheckSchedules = %d, %v; want %d", n, err, want)
		}
		e.runKind(vms.KindSnapshotCreate)
	}
	// First seen: waits for the next midnight.
	check(0)
	check(0)
	midnight := vmstest.Start.UTC().Truncate(24 * time.Hour).Add(24 * time.Hour)
	e.clock.Set(midnight.Add(-time.Minute))
	check(0)
	e.clock.Set(midnight)
	check(2) // home and data
	check(0)
	// Three days down: one catch-up run, not three.
	e.clock.Set(midnight.Add(3*24*time.Hour + time.Hour))
	check(2)
	e.clock.Set(midnight.Add(4 * 24 * time.Hour))
	check(2)
	list, err := e.svc.VolumeSnapshots(e.ctx, data.ID)
	if err != nil {
		t.Fatal(err)
	}
	// keep 2: the oldest scheduled one was pruned.
	if len(list) != 3 || list[2].State != vms.SnapshotDeleting {
		t.Fatalf("snapshots = %+v", list)
	}
	for _, n := range list[:2] {
		if !n.Scheduled || n.CreatedBy != "" || n.State != vms.SnapshotAvailable {
			t.Errorf("scheduled = %+v", n)
		}
	}
	// On-demand snapshots aren't pruned.
	manual := e.snapshot(data.ID)
	e.runKind(vms.KindSnapshotDelete)
	e.clock.Set(midnight.Add(5 * 24 * time.Hour))
	check(2)
	e.runKind(vms.KindSnapshotDelete)
	if _, err := e.svc.GetSnapshot(e.ctx, manual.ID); err != nil {
		t.Errorf("on-demand snapshot = %v", err)
	}
	if list, _ := e.svc.VolumeSnapshots(e.ctx, data.ID); len(list) != 3 {
		t.Errorf("after prune = %d", len(list))
	}
	for _, vol := range e.volumesOf(other.ID) {
		if list, _ := e.svc.VolumeSnapshots(e.ctx, vol.ID); len(list) != 0 {
			t.Errorf("unscheduled volume %s has %d snapshots", vol.ID, len(list))
		}
	}
}

func TestScheduledSnapshotSkips(t *testing.T) {
	t.Parallel()
	e := snapEnv(t)
	tpl := e.template("hourly", `{"provider": "fake", "image": "x", "size": "small", "regions": ["local"],
		"snapshots": {"schedule": "@hourly"}}`)
	v, job := e.create(vms.CreateRequest{Template: tpl.ID, Name: "hourly"})
	e.runOK(job)
	if err := e.Bootstrap(v.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.CheckSchedules(e.t.Context()); err != nil {
		t.Fatal(err)
	}
	// Over quota: skipped, with a feed line.
	(*e.cfg).Quotas.Storage = config.SizeQuota{Limit: 1, Action: "block"}
	e.clock.Advance(time.Hour)
	if n, err := e.svc.CheckSchedules(e.t.Context()); err != nil || n != 0 {
		t.Fatalf("over quota = %d, %v", n, err)
	}
	if c := e.count(`SELECT count(*) FROM activity_events WHERE action = 'snapshot.skip'`); c != 2 {
		t.Errorf("skips = %d", c)
	}
	// A volume being changed, or still being snapshot, is skipped quietly.
	(*e.cfg).Quotas.Storage = config.SizeQuota{Limit: config.Unlimited, Action: "block"}
	home := e.volumesOf(v.ID)[vms.VolumeHome]
	e.exec(`UPDATE volumes SET state = 'resizing' WHERE id = ?`, home.ID)
	e.clock.Advance(time.Hour)
	if n, err := e.svc.CheckSchedules(e.t.Context()); err != nil || n != 1 {
		t.Fatalf("busy = %d, %v", n, err)
	}
	e.clock.Advance(time.Hour)
	if n, err := e.svc.CheckSchedules(e.t.Context()); err != nil || n != 0 {
		t.Fatalf("still taking = %d, %v", n, err)
	}
	// A template version that can't be read skips its servers.
	e.exec(`UPDATE vms SET template_version = 999 WHERE id = ?`, v.ID)
	e.clock.Advance(time.Hour)
	if n, err := e.svc.CheckSchedules(e.t.Context()); err != nil || n != 0 {
		t.Fatalf("no template = %d, %v", n, err)
	}
}
