package providertest

import (
	"testing"

	"github.com/josegonzalez/tidepool/internal/providers"
)

func TestFakeSnapshotsConform(t *testing.T) {
	t.Parallel()
	Run(t, func(*testing.T) providers.Provider { return &Fake{Volumes: true, Snapshots: true} })
}

func TestFakeSnapshots(t *testing.T) {
	t.Parallel()
	f := &Fake{Volumes: true, Snapshots: true}
	ctx := t.Context()
	call := func(req providers.Request) (providers.Response, error) { return f.Call(ctx, req) }
	if _, err := call(providers.Request{Mode: providers.ModeSnapshotCreate}); err == nil {
		t.Error("snapshotted no volume")
	}
	resp, err := call(providers.Request{Mode: providers.ModeVolumeCreate, Volume: &providers.Volume{Kind: "data", SizeBytes: 10}})
	var vol providers.VolumeResult
	if err != nil || resp.Decode(&vol) != nil {
		t.Fatalf("volume = %+v, %v", resp, err)
	}
	f.SetSnapshotSize(4)
	resp, err = call(providers.Request{Mode: providers.ModeSnapshotCreate, Labels: map[string]string{"a": "b"},
		Volume: &providers.Volume{ID: vol.VolumeID}})
	var snap providers.SnapshotResult
	if err != nil || resp.Decode(&snap) != nil || snap.SnapshotID != "s-2" || snap.SizeBytes != 4 {
		t.Fatalf("snapshot = %+v, %v", resp, err)
	}
	if s, ok := f.Snapshot("s-2"); !ok || s.Volume != vol.VolumeID || s.SizeBytes != 10 || s.Labels["a"] != "b" {
		t.Errorf("snapshot = %+v", s)
	}
	if _, ok := f.Snapshot("s-9"); ok {
		t.Error("found a snapshot never made")
	}
	// A retried snapshot-create, handed the state, answers the same one.
	if resp, err := call(providers.Request{Mode: providers.ModeSnapshotCreate, State: volState("s-2")}); err != nil ||
		resp.Decode(&snap) != nil || snap.SnapshotID != "s-2" {
		t.Errorf("retried snapshot = %+v, %v", resp, err)
	}
	// A restore needs the snapshot and a volume at least its size.
	if _, err := call(providers.Request{Mode: providers.ModeVolumeFromSnapshot, SnapshotID: "s-9",
		Volume: &providers.Volume{SizeBytes: 10}}); err == nil {
		t.Error("restored a missing snapshot")
	}
	if _, err := call(providers.Request{Mode: providers.ModeVolumeFromSnapshot, SnapshotID: "s-2",
		Volume: &providers.Volume{SizeBytes: 5}}); err == nil {
		t.Error("restored into a smaller volume")
	}
	resp, err = call(providers.Request{Mode: providers.ModeVolumeFromSnapshot, SnapshotID: "s-2",
		Volume: &providers.Volume{SizeBytes: 20}})
	var restored providers.VolumeResult
	if err != nil || resp.Decode(&restored) != nil {
		t.Fatalf("restore = %+v, %v", resp, err)
	}
	if v, ok := f.Volume(restored.VolumeID); !ok || v.Snapshot != "s-2" || v.SizeBytes != 20 {
		t.Errorf("restored = %+v", v)
	}
	if resp, err := call(providers.Request{Mode: providers.ModeVolumeFromSnapshot, State: volState(restored.VolumeID)}); err != nil ||
		resp.Decode(&vol) != nil || vol.VolumeID != restored.VolumeID {
		t.Errorf("retried restore = %+v, %v", resp, err)
	}
	if _, err := call(providers.Request{Mode: providers.ModeSnapshotDelete, SnapshotID: "s-2"}); err != nil {
		t.Fatal(err)
	}
	if _, ok := f.Snapshot("s-2"); ok {
		t.Error("the snapshot is still there")
	}
	if _, err := call(providers.Request{Mode: providers.ModeSnapshotDelete, SnapshotID: "s-2"}); err != nil {
		t.Errorf("deleting a gone snapshot = %v", err)
	}
	// Without Snapshots, the modes are unsupported.
	plain := &Fake{Volumes: true}
	if _, err := plain.Call(ctx, providers.Request{Mode: providers.ModeSnapshotCreate}); err == nil {
		t.Error("a Fake without snapshots made one")
	}
}
