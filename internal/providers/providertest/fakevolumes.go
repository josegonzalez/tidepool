package providertest

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"

	"github.com/josegonzalez/tidepool/internal/providers"
)

// FakeVolume is a volume the Fake made.
type FakeVolume struct {
	ID        string
	SizeBytes int64
	// Instance is the instance it is attached to, "" for none.
	Instance string
	Labels   map[string]string
	// Snapshot is the snapshot it was restored from, "" for none.
	Snapshot string
}

// SetVolumeMonthlyCents makes volume-create and volume-resize report a
// monthly cost estimate of cents for the volume, keyed by its id
// (§7.21.2); 0, the default, reports none.
func (f *Fake) SetVolumeMonthlyCents(cents float64) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.monthly = cents
}

// ForgetCalls forgets the requests the Fake has been given so far.
func (f *Fake) ForgetCalls() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = nil
}

// Volume returns the volume with the provider id, and whether there is
// one.
func (f *Fake) Volume(id string) (FakeVolume, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	v := f.volumes[id]
	if v == nil {
		return FakeVolume{}, false
	}
	return *v, true
}

// volumeCall runs a volume mode. A volume's state blob is {"instance_id":
// its id}, which later calls must hand back; a retried create answers
// the volume the last one made.
func (f *Fake) volumeCall(req providers.Request) (providers.Response, error) {
	if f.volumes == nil {
		f.volumes = map[string]*FakeVolume{}
	}
	if req.Volume == nil {
		return providers.Response{}, f.err(req.Mode, providers.KindExit, errors.New("the request has no volume"))
	}
	costed := func(resp providers.Response, id string) providers.Response {
		if f.monthly != 0 {
			resp.CostEstimate, resp.CostProblem = providers.CheckEstimate(&providers.CostEstimate{
				MonthlyCents: map[string]float64{id: f.monthly}})
		}
		return resp
	}
	var st fakeState
	if len(req.State) > 0 {
		_ = json.Unmarshal(req.State, &st)
	}
	if req.Mode == providers.ModeVolumeCreate {
		if v := f.volumes[st.InstanceID]; v != nil {
			return costed(result(providers.VolumeResult{VolumeID: v.ID}, nil), v.ID), nil
		}
		f.next++
		id := fmt.Sprintf("v-%d", f.next)
		f.volumes[id] = &FakeVolume{ID: id, SizeBytes: req.Volume.SizeBytes, Labels: maps.Clone(req.Labels)}
		return costed(result(providers.VolumeResult{VolumeID: id}, &id), id), nil
	}
	v := f.volumes[req.Volume.ID]
	if v == nil {
		if req.Mode == providers.ModeVolumeDelete {
			return result(struct{}{}, nil), nil
		}
		return providers.Response{}, f.err(req.Mode, providers.KindExit, fmt.Errorf("no volume %q", req.Volume.ID))
	}
	if st.InstanceID != v.ID {
		return providers.Response{}, f.err(req.Mode, providers.KindExit,
			fmt.Errorf("the state names volume %q, not %q", st.InstanceID, v.ID))
	}
	switch req.Mode {
	case providers.ModeVolumeDelete:
		if v.Instance != "" {
			return providers.Response{}, f.err(req.Mode, providers.KindExit, fmt.Errorf("volume %q is attached", v.ID))
		}
		delete(f.volumes, v.ID)
		gone := ""
		return result(struct{}{}, &gone), nil
	case providers.ModeVolumeAttach:
		if f.instances[req.InstanceID] == nil {
			return providers.Response{}, f.err(req.Mode, providers.KindExit, fmt.Errorf("no instance %q", req.InstanceID))
		}
		if v.Instance != "" && v.Instance != req.InstanceID {
			return providers.Response{}, f.err(req.Mode, providers.KindExit, fmt.Errorf("volume %q is attached to %s", v.ID, v.Instance))
		}
		v.Instance = req.InstanceID
	case providers.ModeVolumeDetach:
		if v.Instance != "" && v.Instance != req.InstanceID {
			return providers.Response{}, f.err(req.Mode, providers.KindExit, fmt.Errorf("volume %q is attached to %s", v.ID, v.Instance))
		}
		if in := f.instances[v.Instance]; f.InUse && in != nil && in.state == providers.StateRunning {
			return providers.Response{}, f.err(req.Mode, providers.KindExit, fmt.Errorf("volume %q is in use", v.ID))
		}
		v.Instance = ""
	case providers.ModeVolumeResize:
		if req.Volume.SizeBytes < v.SizeBytes {
			return providers.Response{}, f.err(req.Mode, providers.KindExit, errors.New("a volume can't shrink"))
		}
		v.SizeBytes = req.Volume.SizeBytes
		return costed(result(struct{}{}, nil), v.ID), nil
	}
	return result(struct{}{}, nil), nil
}
