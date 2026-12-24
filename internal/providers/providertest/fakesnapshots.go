package providertest

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"

	"github.com/josegonzalez/tidepool/internal/providers"
)

// FakeSnapshot is a snapshot the Fake made.
type FakeSnapshot struct {
	ID string
	// Volume is the provider id of the volume it was taken of, and
	// SizeBytes that volume's size then.
	Volume    string
	SizeBytes int64
	Labels    map[string]string
}

// SetSnapshotSize makes snapshot-create report size bytes as the
// snapshot's size (§7.29); 0, the default, reports none.
func (f *Fake) SetSnapshotSize(size int64) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.snapSize = size
}

// Snapshot returns the snapshot with the provider id, and whether there
// is one.
func (f *Fake) Snapshot(id string) (FakeSnapshot, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	s := f.snapshots[id]
	if s == nil {
		return FakeSnapshot{}, false
	}
	return *s, true
}

// snapshotCall runs snapshot-create, snapshot-delete or
// volume-from-snapshot. A snapshot's state blob, like a volume's, is
// {"instance_id": its id}; a retried snapshot-create or
// volume-from-snapshot answers what the last one made.
func (f *Fake) snapshotCall(req providers.Request) (providers.Response, error) {
	if f.snapshots == nil {
		f.snapshots = map[string]*FakeSnapshot{}
	}
	if f.volumes == nil {
		f.volumes = map[string]*FakeVolume{}
	}
	var st fakeState
	if len(req.State) > 0 {
		_ = json.Unmarshal(req.State, &st)
	}
	switch req.Mode {
	case providers.ModeSnapshotCreate:
		if s := f.snapshots[st.InstanceID]; s != nil {
			return result(providers.SnapshotResult{SnapshotID: s.ID, SizeBytes: f.snapSize}, nil), nil
		}
		if req.Volume == nil || f.volumes[req.Volume.ID] == nil {
			return providers.Response{}, f.err(req.Mode, providers.KindExit, errors.New("no volume to snapshot"))
		}
		f.next++
		id := fmt.Sprintf("s-%d", f.next)
		f.snapshots[id] = &FakeSnapshot{ID: id, Volume: req.Volume.ID, SizeBytes: f.volumes[req.Volume.ID].SizeBytes,
			Labels: maps.Clone(req.Labels)}
		return result(providers.SnapshotResult{SnapshotID: id, SizeBytes: f.snapSize}, &id), nil
	case providers.ModeSnapshotDelete:
		if f.snapshots[req.SnapshotID] == nil {
			// Deleting what is gone succeeds.
			return result(struct{}{}, nil), nil
		}
		delete(f.snapshots, req.SnapshotID)
		gone := ""
		return result(struct{}{}, &gone), nil
	}
	// volume-from-snapshot.
	if v := f.volumes[st.InstanceID]; v != nil {
		return result(providers.VolumeResult{VolumeID: v.ID}, nil), nil
	}
	s := f.snapshots[req.SnapshotID]
	if s == nil || req.Volume == nil {
		return providers.Response{}, f.err(req.Mode, providers.KindExit, fmt.Errorf("no snapshot %q", req.SnapshotID))
	}
	if req.Volume.SizeBytes < s.SizeBytes {
		return providers.Response{}, f.err(req.Mode, providers.KindExit, errors.New("the volume is smaller than the snapshot"))
	}
	f.next++
	id := fmt.Sprintf("v-%d", f.next)
	f.volumes[id] = &FakeVolume{ID: id, SizeBytes: req.Volume.SizeBytes, Labels: maps.Clone(req.Labels), Snapshot: s.ID}
	return result(providers.VolumeResult{VolumeID: id}, &id), nil
}
