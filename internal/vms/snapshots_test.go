package vms_test

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/jobs"
	"github.com/josegonzalez/tidepool/internal/providers"
	"github.com/josegonzalez/tidepool/internal/providers/providertest"
	"github.com/josegonzalez/tidepool/internal/quotas"
	"github.com/josegonzalez/tidepool/internal/vms"
	"github.com/josegonzalez/tidepool/internal/vms/vmstest"
)

// snapEnv is an env whose Fake has volumes and snapshots.
func snapEnv(t *testing.T) *env {
	t.Helper()
	return newEnvWith(t, &providertest.Fake{Name: "fake", Volumes: true, Snapshots: true})
}

// pending returns the pending jobs of kind, oldest first.
func (e *env) pending(kind string) []jobs.Job {
	e.t.Helper()
	rows, err := e.st.ReadDB().Query(`SELECT id FROM jobs WHERE kind = ? AND state = 'pending' ORDER BY created_at, rowid`, kind)
	if err != nil {
		e.t.Fatal(err)
	}
	var ids []string
	for rows.Next() {
		var id string
		_ = rows.Scan(&id)
		ids = append(ids, id)
	}
	_ = rows.Close()
	out := make([]jobs.Job, 0, len(ids))
	for _, id := range ids {
		j, err := e.queue.Get(e.t.Context(), id)
		if err != nil {
			e.t.Fatal(err)
		}
		out = append(out, j)
	}
	return out
}

// runKind runs each pending job of kind once, failing the test on an
// error.
func (e *env) runKind(kind string) {
	e.t.Helper()
	for _, j := range e.pending(kind) {
		e.runOK(j)
	}
}

// runRestoreLast runs each pending restore job of kind once, as its
// last attempt: restores retry forever and count their own attempts.
func (e *env) runRestoreLast(kind string) {
	e.t.Helper()
	for _, j := range e.pending(kind) {
		j.Attempts = 3
		if e.svc.RunJob(e.t.Context(), j) == nil {
			e.exec(`UPDATE jobs SET state = 'succeeded' WHERE id = ?`, j.ID)
		}
	}
}

// runKindAll runs each pending job of kind attempts times, the last as
// its last attempt, ignoring their errors, as the queue would; a job
// that succeeds is marked so.
func (e *env) runKindAll(kind string, attempts int) {
	e.t.Helper()
	for _, j := range e.pending(kind) {
		for i := 1; i <= attempts; i++ {
			j.Attempts = i
			if i == attempts {
				// Snapshots retry forever and count their own attempts.
				j.Attempts = max(i, j.MaxAttempts, 3)
			}
			if e.svc.RunJob(e.t.Context(), j) == nil {
				e.exec(`UPDATE jobs SET state = 'succeeded' WHERE id = ?`, j.ID)
				break
			}
		}
	}
}

// withData makes a running server with its volumes and returns it and
// its data volume.
func (e *env) withData() (vms.VM, vms.Volume) {
	e.t.Helper()
	v := e.running()
	return v, e.volumesOf(v.ID)[vms.VolumeData]
}

// snapshot takes a snapshot of the volume and runs its job.
func (e *env) snapshot(volID string) vms.Snapshot {
	e.t.Helper()
	n, err := e.svc.TakeSnapshot(e.ctx, volID)
	if err != nil {
		e.t.Fatal(err)
	}
	e.runKind(vms.KindSnapshotCreate)
	n, err = e.svc.GetSnapshot(e.ctx, n.ID)
	if err != nil {
		e.t.Fatal(err)
	}
	return n
}

// storage is what the owner's storage quota counts now.
func (e *env) storage(owner string) int64 {
	e.t.Helper()
	u, err := e.Quotas.Usage(e.t.Context(), e.st.ReadDB(), owner, "")
	if err != nil {
		e.t.Fatal(err)
	}
	return u.StorageBytes
}

func TestTakeSnapshot(t *testing.T) {
	t.Parallel()
	e := snapEnv(t)
	_, data := e.withData()
	before := e.storage(vmstest.Ada)
	n, err := e.svc.TakeSnapshot(e.ctx, data.ID)
	if err != nil {
		t.Fatal(err)
	}
	if n.State != vms.SnapshotCreating || n.SizeBytes != data.SizeBytes || n.CreatedBy != vmstest.Ada || n.Scheduled {
		t.Errorf("snapshot = %+v", n)
	}
	// It counts at the source's size from the start.
	if got := e.storage(vmstest.Ada); got != before+data.SizeBytes {
		t.Errorf("storage = %d, want %d", got, before+data.SizeBytes)
	}
	// Only one at a time per volume.
	if _, err := e.svc.TakeSnapshot(e.ctx, data.ID); !errors.Is(err, vms.ErrVolumeState) {
		t.Errorf("second snapshot = %v", err)
	}
	e.runKind(vms.KindSnapshotCreate)
	got, err := e.svc.GetSnapshot(e.ctx, n.ID)
	if err != nil || got.State != vms.SnapshotAvailable || got.ProviderSnapshotID == "" || got.SizeReported ||
		got.CreatedByName != "ada" || got.OwnerName != "ada" {
		t.Fatalf("snapshot = %+v, %v", got, err)
	}
	fs, ok := e.fake.Snapshot(got.ProviderSnapshotID)
	if !ok || fs.Volume != data.ProviderVolumeID || fs.Labels[vms.LabelSnapshot] != n.ID {
		t.Errorf("provider snapshot = %+v", fs)
	}
	if n := e.count(`SELECT count(*) FROM audit_events WHERE action = 'snapshot.create' AND target_id = ?`, n.ID); n != 1 {
		t.Errorf("audits = %d", n)
	}
	if n := e.count(`SELECT count(*) FROM activity_events WHERE action = 'snapshot.available' AND owner_id = ?`, vmstest.Ada); n != 1 {
		t.Errorf("feed = %d", n)
	}
	// A reported size counts instead of the source's.
	e.fake.SetSnapshotSize(1 << 20)
	small := e.snapshot(data.ID)
	if !small.SizeReported || small.SizeBytes != 1<<20 || small.SourceSizeBytes != data.SizeBytes {
		t.Errorf("reported = %+v", small)
	}
	if got := e.storage(vmstest.Ada); got != before+data.SizeBytes+1<<20 {
		t.Errorf("storage = %d", got)
	}
	list, err := e.svc.VolumeSnapshots(e.ctx, data.ID)
	if err != nil || len(list) != 2 || list[0].ID != small.ID {
		t.Errorf("volume snapshots = %+v, %v", list, err)
	}
	mine, err := e.svc.Snapshots(e.ctx, vmstest.Ada)
	if err != nil || len(mine) != 2 {
		t.Errorf("snapshots = %+v, %v", mine, err)
	}
	if _, err := e.svc.GetSnapshot(e.ctx, "nope"); !errors.Is(err, vms.ErrSnapshotNotFound) {
		t.Errorf("unknown = %v", err)
	}
}

func TestTakeSnapshotRefuses(t *testing.T) {
	t.Parallel()
	e := snapEnv(t)
	_, data := e.withData()
	(*e.cfg).Quotas.Storage = config.SizeQuota{Limit: config.SizeLimit(data.SizeBytes), Action: "block"}
	var exceeded *quotas.ExceededError
	if _, err := e.svc.TakeSnapshot(e.ctx, data.ID); !errors.As(err, &exceeded) {
		t.Errorf("over quota = %v", err)
	}
	(*e.cfg).Quotas.Storage = config.SizeQuota{Limit: config.Unlimited, Action: "block"}
	if _, err := e.svc.TakeSnapshot(e.ctx, "nope"); !errors.Is(err, vms.ErrVolumeNotFound) {
		t.Errorf("unknown volume = %v", err)
	}
	e.exec(`UPDATE volumes SET state = 'resizing' WHERE id = ?`, data.ID)
	if _, err := e.svc.TakeSnapshot(e.ctx, data.ID); !errors.Is(err, vms.ErrVolumeState) {
		t.Errorf("busy = %v", err)
	}
	e.exec(`UPDATE volumes SET state = 'lost', provider_volume_id = NULL WHERE id = ?`, data.ID)
	if _, err := e.svc.TakeSnapshot(e.ctx, data.ID); !errors.Is(err, vms.ErrVolumeState) {
		t.Errorf("lost = %v", err)
	}
	e.exec(`UPDATE volumes SET scratch = 1 WHERE id = ?`, data.ID)
	if _, err := e.svc.TakeSnapshot(e.ctx, data.ID); err == nil || !strings.Contains(err.Error(), "copy") {
		t.Errorf("scratch = %v", err)
	}
}

func TestSnapshotFailures(t *testing.T) {
	t.Parallel()
	e := snapEnv(t)
	_, data := e.withData()
	// A failure that made nothing drops it, with a feed line.
	// A failure is tried again until the last attempt.
	e.fake.FailNext(providers.ModeSnapshotCreate, errors.New("busy"))
	n, err := e.svc.TakeSnapshot(e.ctx, data.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.run(e.pending(vms.KindSnapshotCreate)[0]); err == nil {
		t.Fatal("a failed first attempt succeeded")
	}
	e.runKind(vms.KindSnapshotCreate)
	if got, _ := e.svc.GetSnapshot(e.ctx, n.ID); got.State != vms.SnapshotAvailable {
		t.Fatalf("retried = %+v", got)
	}
	e.fake.FailNext(providers.ModeSnapshotCreate, madeNothing(providers.ModeSnapshotCreate))
	n, err = e.svc.TakeSnapshot(e.ctx, data.ID)
	if err != nil {
		t.Fatal(err)
	}
	e.runKindAll(vms.KindSnapshotCreate, 1)
	if _, err := e.svc.GetSnapshot(e.ctx, n.ID); !errors.Is(err, vms.ErrSnapshotNotFound) {
		t.Errorf("failed snapshot = %v", err)
	}
	if n := e.count(`SELECT count(*) FROM activity_events WHERE action = 'snapshot.fail'`); n != 1 {
		t.Errorf("feed = %d", n)
	}
	// One whose answer never came is kept as lost, and not counted.
	before := e.storage(vmstest.Ada)
	timeout := &providers.Error{Provider: "fake", Mode: providers.ModeSnapshotCreate, Kind: providers.KindTimeout,
		Err: errors.New("timed out")}
	e.fake.FailNext(providers.ModeSnapshotCreate, timeout)
	n, err = e.svc.TakeSnapshot(e.ctx, data.ID)
	if err != nil {
		t.Fatal(err)
	}
	e.runKindAll(vms.KindSnapshotCreate, 1)
	lost, err := e.svc.GetSnapshot(e.ctx, n.ID)
	if err != nil || lost.State != vms.SnapshotLost || !strings.HasPrefix(lost.Error, vms.ErrorSnapshotLost) {
		t.Fatalf("lost = %+v, %v", lost, err)
	}
	if got := e.storage(vmstest.Ada); got != before {
		t.Errorf("storage = %d, want %d", got, before)
	}
	// Deleting a lost snapshot deletes whatever the provider made.
	if _, err := e.svc.DeleteSnapshot(e.ctx, lost.ID); err != nil {
		t.Fatal(err)
	}
	e.runKind(vms.KindSnapshotDelete)
	if _, err := e.svc.GetSnapshot(e.ctx, lost.ID); !errors.Is(err, vms.ErrSnapshotNotFound) {
		t.Errorf("deleted lost = %v", err)
	}
	// A volume gone before the job ran drops it.
	n, err = e.svc.TakeSnapshot(e.ctx, data.ID)
	if err != nil {
		t.Fatal(err)
	}
	e.exec(`UPDATE volumes SET provider_volume_id = NULL WHERE id = ?`, data.ID)
	e.runKind(vms.KindSnapshotCreate)
	if _, err := e.svc.GetSnapshot(e.ctx, n.ID); !errors.Is(err, vms.ErrSnapshotNotFound) {
		t.Errorf("snapshot of a gone volume = %v", err)
	}
}

func TestSnapshotUnsupportedAndDegraded(t *testing.T) {
	t.Parallel()
	e := newEnvWith(t, &providertest.Fake{Name: "fake", Volumes: true})
	_, data := e.withData()
	n, err := e.svc.TakeSnapshot(e.ctx, data.ID)
	if err != nil {
		t.Fatal(err)
	}
	e.runKind(vms.KindSnapshotCreate)
	if _, err := e.svc.GetSnapshot(e.ctx, n.ID); !errors.Is(err, vms.ErrSnapshotNotFound) {
		t.Errorf("unsupported = %v", err)
	}
	if n := e.count(`SELECT count(*) FROM audit_events WHERE action = 'snapshot.fail' AND details LIKE '%can''t take snapshots%'`); n != 1 {
		t.Errorf("fail audits = %d", n)
	}
	// A degraded provider holds the job.
	n, err = e.svc.TakeSnapshot(e.ctx, data.ID)
	if err != nil {
		t.Fatal(err)
	}
	e.degrade()
	j := e.pending(vms.KindSnapshotCreate)[0]
	if err := e.run(j); err == nil {
		t.Fatal("ran against a degraded provider")
	} else if _, held := jobs.IsHold(errors.Unwrap(err)); !held {
		t.Errorf("err = %v", err)
	}
	if got, _ := e.svc.GetSnapshot(e.ctx, n.ID); got.State != vms.SnapshotCreating {
		t.Errorf("held = %+v", got)
	}
}

func TestDeleteSnapshot(t *testing.T) {
	t.Parallel()
	e := snapEnv(t)
	_, data := e.withData()
	n := e.snapshot(data.ID)
	creating, err := e.svc.TakeSnapshot(e.ctx, data.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.DeleteSnapshot(e.ctx, creating.ID); !errors.Is(err, vms.ErrVolumeState) {
		t.Errorf("deleting a creating one = %v", err)
	}
	e.runKind(vms.KindSnapshotCreate)
	got, err := e.svc.DeleteSnapshot(e.ctx, n.ID)
	if err != nil || got.State != vms.SnapshotDeleting {
		t.Fatalf("delete = %+v, %v", got, err)
	}
	if _, err := e.svc.DeleteSnapshot(e.ctx, n.ID); !errors.Is(err, vms.ErrVolumeState) {
		t.Errorf("deleting twice = %v", err)
	}
	// A failed provider call retries.
	e.fake.FailNext(providers.ModeSnapshotDelete, errors.New("busy"))
	j := e.pending(vms.KindSnapshotDelete)[0]
	if err := e.run(j); err == nil {
		t.Error("a failed delete succeeded")
	}
	e.runOK(j)
	if _, err := e.svc.GetSnapshot(e.ctx, n.ID); !errors.Is(err, vms.ErrSnapshotNotFound) {
		t.Errorf("deleted = %v", err)
	}
	if _, ok := e.fake.Snapshot(n.ProviderSnapshotID); ok {
		t.Error("the provider's snapshot is still there")
	}
	if c := e.count(`SELECT count(*) FROM audit_events WHERE action = 'snapshot.delete' AND target_id = ?`, n.ID); c != 1 {
		t.Errorf("audits = %d", c)
	}
	if _, err := e.svc.DeleteSnapshot(e.ctx, "nope"); !errors.Is(err, vms.ErrSnapshotNotFound) {
		t.Errorf("unknown = %v", err)
	}
	// A job whose snapshot is gone, or no longer deleting, does nothing.
	j2, _, err := e.queue.Enqueue(e.t.Context(), vms.KindSnapshotDelete, map[string]string{"snapshot_id": creating.ID})
	if err != nil {
		t.Fatal(err)
	}
	e.runOK(j2)
	if got, _ := e.svc.GetSnapshot(e.ctx, creating.ID); got.State != vms.SnapshotAvailable {
		t.Errorf("untouched = %+v", got)
	}
}

func TestDeleteSnapshotUnsupported(t *testing.T) {
	t.Parallel()
	e := snapEnv(t)
	_, data := e.withData()
	n := e.snapshot(data.ID)
	if _, err := e.svc.DeleteSnapshot(e.ctx, n.ID); err != nil {
		t.Fatal(err)
	}
	e.fake.FailNext(providers.ModeSnapshotDelete, &providers.Error{Provider: "fake", Mode: providers.ModeSnapshotDelete,
		Kind: providers.KindUnsupported, Err: providers.ErrUnsupported})
	e.runKind(vms.KindSnapshotDelete)
	got, err := e.svc.GetSnapshot(e.ctx, n.ID)
	if err != nil || got.State != vms.SnapshotAvailable || got.Error == "" {
		t.Errorf("unsupported delete = %+v, %v", got, err)
	}
}

func TestRestoreSnapshot(t *testing.T) {
	t.Parallel()
	e := snapEnv(t)
	_, data := e.withData()
	n := e.snapshot(data.ID)
	for _, c := range []struct {
		r    vms.RestoreRequest
		want string
	}{
		{vms.RestoreRequest{Kind: "swap"}, "kind"},
		{vms.RestoreRequest{}, "name"},
		{vms.RestoreRequest{Kind: vms.VolumeHome, Name: "x"}, "name"},
		{vms.RestoreRequest{Name: "copy", Size: vms.MaxVolumeSize + 1}, "size"},
		{vms.RestoreRequest{Name: "copy", Size: 1 << 30}, "size"},
	} {
		var inv *vms.InvalidError
		if _, err := e.svc.RestoreSnapshot(e.ctx, n.ID, c.r); !errors.As(err, &inv) || inv.Field != c.want {
			t.Errorf("%+v = %v", c.r, err)
		}
	}
	// The server name's data volume is taken, and so is the home.
	if _, err := e.svc.RestoreSnapshot(e.ctx, n.ID, vms.RestoreRequest{Name: data.VMName}); !errors.Is(err, vms.ErrVolumeState) {
		t.Errorf("taken name = %v", err)
	}
	if _, err := e.svc.RestoreSnapshot(e.ctx, n.ID, vms.RestoreRequest{Kind: vms.VolumeHome}); !errors.Is(err, vms.ErrVolumeState) {
		t.Errorf("taken home = %v", err)
	}
	if _, err := e.svc.RestoreSnapshot(e.ctx, "nope", vms.RestoreRequest{Name: "copy"}); !errors.Is(err, vms.ErrSnapshotNotFound) {
		t.Errorf("unknown = %v", err)
	}
	vol, err := e.svc.RestoreSnapshot(e.ctx, n.ID, vms.RestoreRequest{Name: "copy", Size: 100 << 30})
	if err != nil {
		t.Fatal(err)
	}
	// Its expiry starts when it is made.
	if vol.State != vms.VolumeCreating || vol.SizeBytes != 100<<30 || vol.SourceSnapshotID != n.ID || vol.VMName != "copy" ||
		!vol.DeleteAfter.IsZero() {
		t.Errorf("restored = %+v", vol)
	}
	// A create of the name meanwhile is refused while it is made.
	if _, _, err := e.svc.Create(e.ctx, e.ada, vms.CreateRequest{Name: "copy"}); err == nil {
		t.Error("a create took a volume being restored")
	}
	// Its snapshot can't be deleted while it is made.
	if _, err := e.svc.DeleteSnapshot(e.ctx, n.ID); !errors.Is(err, vms.ErrVolumeState) {
		t.Errorf("deleting a snapshot being restored = %v", err)
	}
	e.clock.Advance(time.Hour)
	e.runKind(vms.KindVolumeRestore)
	vol, err = e.svc.GetVolume(e.ctx, vol.ID)
	if err != nil || vol.State != vms.VolumeAvailable || vol.ProviderVolumeID == "" ||
		!vol.DeleteAfter.Equal(vmstest.Start.Add(30*24*time.Hour+time.Hour)) {
		t.Fatalf("restored = %+v, %v", vol, err)
	}
	if fv, _ := e.fake.Volume(vol.ProviderVolumeID); fv.Snapshot != n.ProviderSnapshotID {
		t.Errorf("provider volume = %+v", fv)
	}
	// A create of the name now reattaches it.
	v, job := e.create(vms.CreateRequest{Name: "copy"})
	e.runOK(job)
	if got := e.volumesOf(v.ID)[vms.VolumeData]; got.ID != vol.ID || !got.DeleteAfter.IsZero() {
		t.Errorf("reattached = %+v", got)
	}
	if c := e.count(`SELECT count(*) FROM audit_events WHERE action = 'snapshot.restore'`); c != 1 {
		t.Errorf("audits = %d", c)
	}
}

func TestRestoreHomeAndFailures(t *testing.T) {
	t.Parallel()
	e := snapEnv(t)
	v, data := e.withData()
	home := e.volumesOf(v.ID)[vms.VolumeHome]
	n := e.snapshot(home.ID)
	e.terminated(v.ID)
	if _, err := e.svc.DeleteVolume(e.ctx, home.ID); err != nil {
		t.Fatal(err)
	}
	e.runKind(vms.KindVolumeDelete)
	vol, err := e.svc.RestoreSnapshot(e.ctx, n.ID, vms.RestoreRequest{Kind: vms.VolumeHome})
	if err != nil || vol.Kind != vms.VolumeHome || !vol.DeleteAfter.IsZero() {
		t.Fatalf("home restore = %+v, %v", vol, err)
	}
	// A restored home holds its files already, so it counts as seeded.
	if c := e.count(`SELECT count(*) FROM volumes WHERE id = ? AND seeded_at IS NOT NULL`, vol.ID); c != 1 {
		t.Error("a restored home isn't seeded")
	}
	// A failure that made nothing drops the volume.
	e.fake.FailNext(providers.ModeVolumeFromSnapshot, madeNothing(providers.ModeVolumeFromSnapshot))
	e.runRestoreLast(vms.KindVolumeRestore)
	if _, err := e.svc.GetVolume(e.ctx, vol.ID); !errors.Is(err, vms.ErrVolumeNotFound) {
		t.Errorf("failed restore = %v", err)
	}
	// One whose answer never came keeps it as lost.
	vol, err = e.svc.RestoreSnapshot(e.ctx, n.ID, vms.RestoreRequest{Name: "other"})
	if err != nil {
		t.Fatal(err)
	}
	rtimeout := &providers.Error{Provider: "fake", Mode: providers.ModeVolumeFromSnapshot, Kind: providers.KindTimeout,
		Err: errors.New("timed out")}
	e.fake.FailNext(providers.ModeVolumeFromSnapshot, rtimeout)
	e.runRestoreLast(vms.KindVolumeRestore)
	if got, _ := e.svc.GetVolume(e.ctx, vol.ID); got.State != vms.VolumeLost {
		t.Errorf("lost restore = %+v", got)
	}
	if c := e.count(`SELECT count(*) FROM activity_events WHERE action = 'volume.restore_fail'`); c != 2 {
		t.Errorf("feed = %d", c)
	}
	// A snapshot gone before the job ran drops the volume.
	vol, err = e.svc.RestoreSnapshot(e.ctx, n.ID, vms.RestoreRequest{Name: "third"})
	if err != nil {
		t.Fatal(err)
	}
	e.exec(`DELETE FROM snapshots WHERE id = ?`, n.ID)
	e.runKind(vms.KindVolumeRestore)
	if _, err := e.svc.GetVolume(e.ctx, vol.ID); !errors.Is(err, vms.ErrVolumeNotFound) {
		t.Errorf("restore of a gone snapshot = %v", err)
	}
	_ = data
}

func TestRestoreRefusesUnusableSnapshots(t *testing.T) {
	t.Parallel()
	e := snapEnv(t)
	_, data := e.withData()
	n := e.snapshot(data.ID)
	e.exec(`UPDATE snapshots SET state = 'lost' WHERE id = ?`, n.ID)
	if _, err := e.svc.RestoreSnapshot(e.ctx, n.ID, vms.RestoreRequest{Name: "copy"}); !errors.Is(err, vms.ErrVolumeState) {
		t.Errorf("lost = %v", err)
	}
	e.exec(`UPDATE snapshots SET state = 'available' WHERE id = ?`, n.ID)
	(*e.cfg).Quotas.Storage = config.SizeQuota{Limit: 1, Action: "block"}
	var exceeded *quotas.ExceededError
	if _, err := e.svc.RestoreSnapshot(e.ctx, n.ID, vms.RestoreRequest{Name: "copy"}); !errors.As(err, &exceeded) {
		t.Errorf("over quota = %v", err)
	}
}

func TestCloneAtCreate(t *testing.T) {
	t.Parallel()
	e := snapEnv(t)
	_, data := e.withData()
	n := e.snapshot(data.ID)
	v, job := e.create(vms.CreateRequest{Name: "clone", DataSnapshot: n.ID})
	e.runOK(job)
	got := e.volumesOf(v.ID)[vms.VolumeData]
	if got.SourceSnapshotID != n.ID || got.ProviderVolumeID == "" || got.SizeBytes != data.SizeBytes {
		t.Fatalf("clone = %+v", got)
	}
	if fv, _ := e.fake.Volume(got.ProviderVolumeID); fv.Snapshot != n.ProviderSnapshotID {
		t.Errorf("provider volume = %+v", fv)
	}
	var made bool
	for _, c := range e.fake.Calls() {
		if c.Mode == providers.ModeVolumeFromSnapshot && c.SnapshotID == n.ProviderSnapshotID {
			made = true
		}
	}
	if !made {
		t.Error("no volume-from-snapshot call")
	}
	e.terminated(v.ID)
	for _, c := range []struct {
		req  vms.CreateRequest
		want string
	}{
		{vms.CreateRequest{Name: "clone", DataSnapshot: n.ID}, "already has a data volume"},
		{vms.CreateRequest{Name: "far", DataSnapshot: n.ID, Region: "remote"}, "region local"},
		{vms.CreateRequest{Name: "ghost", DataSnapshot: "nope"}, "doesn't exist"},
	} {
		var inv *vms.InvalidError
		if _, _, err := e.svc.Create(e.ctx, e.ada, c.req); !errors.As(err, &inv) || inv.Field != "data_snapshot" ||
			!strings.Contains(inv.Problem, c.want) {
			t.Errorf("%+v = %v", c.req, err)
		}
	}
	// Another user can't clone ada's snapshot.
	bob := vms.Creator{UserID: vmstest.Bob, Username: "bob", Perms: anyTemplate}
	if _, _, err := e.svc.Create(e.ctx, bob, vms.CreateRequest{Name: "theirs", DataSnapshot: n.ID}); err == nil ||
		!strings.Contains(err.Error(), "isn't one you may use") {
		t.Errorf("bob's clone = %v", err)
	}
	// A home snapshot isn't a data volume to clone.
	home := e.volumesOf(v.ID)[vms.VolumeHome]
	_ = home
}

func TestCloneOfAHomeSnapshotAndUnsupported(t *testing.T) {
	t.Parallel()
	e := snapEnv(t)
	v, _ := e.withData()
	h := e.snapshot(e.volumesOf(v.ID)[vms.VolumeHome].ID)
	var inv *vms.InvalidError
	if _, _, err := e.svc.Create(e.ctx, e.ada, vms.CreateRequest{Name: "h", DataSnapshot: h.ID}); !errors.As(err, &inv) ||
		!strings.Contains(inv.Problem, "home volume") {
		t.Errorf("home clone = %v", err)
	}
	// A provider that can't restore fails the create's job for good.
	_, data := e.volumesOf(v.ID)[vms.VolumeHome], e.volumesOf(v.ID)[vms.VolumeData]
	n := e.snapshot(data.ID)
	e.fake.FailNext(providers.ModeVolumeFromSnapshot, &providers.Error{Provider: "fake", Mode: providers.ModeVolumeFromSnapshot,
		Kind: providers.KindUnsupported, Err: providers.ErrUnsupported})
	c, job := e.create(vms.CreateRequest{Name: "c2", DataSnapshot: n.ID})
	if err := e.run(job); err == nil || !jobs.IsPermanent(errors.Unwrap(err)) {
		t.Errorf("unsupported restore = %v", err)
	}
	_ = c
	// A provider without volumes can't clone.
	k := newEnvKnown(t)
	if _, _, err := k.svc.Create(k.ctx, k.ada, vms.CreateRequest{DataSnapshot: n.ID}); !errors.As(err, &inv) ||
		inv.Field != "data_snapshot" {
		t.Errorf("no volumes = %v", err)
	}
}

func TestDataSeed(t *testing.T) {
	t.Parallel()
	e := snapEnv(t)
	_, data := e.withData()
	n := e.snapshot(data.ID)
	tpl := e.template("seeded", `{"provider": "fake", "image": "x", "size": "small", "regions": ["local", "remote"],
		"data_seed": {"snapshot": "`+n.ID+`"}}`)
	v, job := e.create(vms.CreateRequest{Template: tpl.ID, Name: "seeded"})
	e.runOK(job)
	if got := e.volumesOf(v.ID)[vms.VolumeData]; got.SourceSnapshotID != n.ID {
		t.Errorf("seeded = %+v", got)
	}
	// Another region is refused, naming the snapshot's.
	var inv *vms.InvalidError
	if _, _, err := e.svc.Create(e.ctx, e.ada, vms.CreateRequest{Template: tpl.ID, Region: "remote"}); !errors.As(err, &inv) ||
		inv.Field != "template" || !strings.Contains(inv.Problem, "provider fake in region local") {
		t.Errorf("other region = %v", err)
	}
	// bob may use ada's (an admin's) seed.
	bob := vms.Creator{UserID: vmstest.Bob, Username: "bob", Perms: anyTemplate}
	bv, bjob, err := e.svc.Create(e.ctx, bob, vms.CreateRequest{Template: tpl.ID})
	if err != nil {
		t.Fatal(err)
	}
	e.runOK(bjob)
	if got := e.volumesOf(bv.ID)[vms.VolumeData]; got.SourceSnapshotID != n.ID || got.OwnerID != vmstest.Bob {
		t.Errorf("bob's seeded = %+v", got)
	}
	// A seed that isn't an admin's is refused.
	e.exec(`UPDATE users SET role = 'developer' WHERE id = ?`, vmstest.Ada)
	if _, _, err := e.svc.Create(e.ctx, bob, vms.CreateRequest{Template: tpl.ID, Name: "nope"}); !errors.As(err, &inv) ||
		!strings.Contains(inv.Problem, "data seed snapshot") {
		t.Errorf("non-admin seed = %v", err)
	}
}

func TestSnapshotCopyHome(t *testing.T) {
	t.Parallel()
	e := snapEnv(t)
	tpl := e.template("copy", `{"provider": "fake", "image": "x", "size": "small", "regions": ["local"],
		"home": {"second_server": "snapshot_copy"}}`)
	first, job := e.create(vms.CreateRequest{Template: tpl.ID, Name: "first"})
	e.runOK(job)
	home := e.volumesOf(first.ID)[vms.VolumeHome]
	// No snapshot yet: a fresh home, saying why.
	second, job := e.create(vms.CreateRequest{Template: tpl.ID, Name: "second"})
	e.runOK(job)
	if h, _ := e.svc.HomeOf(e.ctx, second.ID); h.Mode != vms.HomeFresh {
		t.Errorf("home = %+v", h)
	}
	if c := e.count(`SELECT count(*) FROM vm_events WHERE vm_id = ? AND detail LIKE '%no snapshot to copy yet%'`, second.ID); c != 1 {
		t.Errorf("fresh events = %d", c)
	}
	n := e.snapshot(home.ID)
	third, job := e.create(vms.CreateRequest{Template: tpl.ID, Name: "third"})
	e.runOK(job)
	h, _ := e.svc.HomeOf(e.ctx, third.ID)
	cp := e.volumesOf(third.ID)[vms.VolumeHome]
	if h.Mode != vms.HomeCopy || h.HolderID != first.ID || !cp.Scratch || cp.SourceSnapshotID != n.ID || cp.ProviderVolumeID == "" {
		t.Fatalf("copy = %+v, %+v", h, cp)
	}
	// A copy holds the home's files, so it counts as seeded, and the
	// run doesn't seed it.
	if c := e.count(`SELECT count(*) FROM volumes WHERE id = ? AND seeded_at IS NOT NULL`, cp.ID); c != 1 {
		t.Error("a copied home isn't seeded")
	}
	if c := e.count(`SELECT count(*) FROM vm_events WHERE vm_id = ? AND detail LIKE '%never written back%'`, third.ID); c != 1 {
		t.Errorf("copy events = %d", c)
	}
	// It is mounted as the home, and deleted at terminate.
	p := e.plan(third.ID)
	if len(p.Volumes) != 2 || p.Volumes[0].Kind != vms.VolumeHome {
		t.Errorf("plan = %+v", p.Volumes)
	}
	e.terminated(third.ID)
	got, err := e.svc.GetVolume(e.ctx, cp.ID)
	if err != nil || got.State != vms.VolumeDeleting {
		t.Fatalf("copy after terminate = %+v, %v", got, err)
	}
	e.runKind(vms.KindVolumeDelete)
	if _, err := e.svc.GetVolume(e.ctx, cp.ID); !errors.Is(err, vms.ErrVolumeNotFound) {
		t.Errorf("copy = %v", err)
	}
	if _, ok := e.fake.Volume(cp.ProviderVolumeID); ok {
		t.Error("the provider's copy is still there")
	}
}

// A server whose data volume the provider answers it can't make goes on
// without volumes. The copy of a home it got before that is deleted at the
// provider, also one that only may have been made; a home of its owner's
// stays.
func TestCopiedHomeWhenDataIsUnsupported(t *testing.T) {
	t.Parallel()
	for _, how := range []string{"copy", "copy that may exist", "own home"} {
		t.Run(how, func(t *testing.T) {
			t.Parallel()
			e := snapEnv(t)
			tpl := e.template("copy", `{"provider": "fake", "image": "x", "size": "small", "regions": ["local"],
				"home": {"second_server": "snapshot_copy"}}`)
			first, job := e.create(vms.CreateRequest{Template: tpl.ID, Name: "first"})
			e.runOK(job)
			if how == "own home" {
				e.terminated(first.ID) // The second server gets the home itself.
			} else {
				e.snapshot(e.volumesOf(first.ID)[vms.VolumeHome].ID)
			}
			v, job := e.create(vms.CreateRequest{Template: tpl.ID, Name: "second"})
			// The home is there, and the data volume isn't yet.
			e.fake.FailNext(providers.ModeVolumeCreate, errors.New("busy"))
			if err := e.run(job); err == nil {
				t.Fatal("the first attempt worked")
			}
			home := e.volumesOf(v.ID)[vms.VolumeHome]
			if home.ProviderVolumeID == "" || home.Scratch != (how != "own home") {
				t.Fatalf("home = %+v", home)
			}
			if how == "copy that may exist" {
				e.exec(`UPDATE volumes SET provider_volume_id = NULL WHERE id = ?`, home.ID)
			}
			e.fake.FailNext(providers.ModeVolumeCreate, &providers.Error{Provider: "fake", Mode: providers.ModeVolumeCreate,
				Kind: providers.KindUnsupported, Err: providers.ErrUnsupported})
			e.runOK(job)
			if n := len(e.volumesOf(v.ID)); n != 0 {
				t.Errorf("the server has %d volumes", n)
			}
			e.fake.ForgetCalls()
			e.terminated(v.ID)
			e.runKind(vms.KindVolumeDelete)
			deletes := 0
			for _, c := range e.fake.Calls() {
				if c.Mode == providers.ModeVolumeDelete && c.Labels[vms.LabelVolume] == home.ID {
					deletes++
				}
			}
			got, err := e.svc.GetVolume(e.ctx, home.ID)
			if how == "own home" {
				if err != nil || got.State != vms.VolumeAvailable || got.ProviderVolumeID != home.ProviderVolumeID || deletes != 0 {
					t.Errorf("own home = %+v, %v, %d deletes", got, err, deletes)
				}
				return
			}
			if !errors.Is(err, vms.ErrVolumeNotFound) || deletes != 1 {
				t.Errorf("copy = %+v, %v, %d deletes", got, err, deletes)
			}
		})
	}
}
