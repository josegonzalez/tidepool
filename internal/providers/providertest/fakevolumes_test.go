package providertest

import (
	"encoding/json"
	"errors"
	"testing"

	"github.com/josegonzalez/tidepool/internal/providers"
)

func TestFakeVolumesConform(t *testing.T) {
	t.Parallel()
	Run(t, func(*testing.T) providers.Provider { return &Fake{Volumes: true} })
	Run(t, func(*testing.T) providers.Provider { return &Fake{Volumes: true, NoAttach: true} })
}

// volState is the state blob of the volume with the id.
func volState(id string) json.RawMessage {
	b, _ := json.Marshal(fakeState{InstanceID: id})
	return b
}

func TestFakeVolumes(t *testing.T) {
	t.Parallel()
	f := &Fake{Name: "x", Volumes: true}
	f.SetVolumeMonthlyCents(300)
	ctx := t.Context()
	call := func(req providers.Request) (providers.Response, error) { return f.Call(ctx, req) }
	if _, err := call(providers.Request{Mode: providers.ModeVolumeCreate}); err == nil {
		t.Error("a volume call without a volume succeeded")
	}
	resp, err := call(providers.Request{Mode: providers.ModeVolumeCreate, Labels: map[string]string{"a": "b"},
		Volume: &providers.Volume{Kind: "data", SizeBytes: 10}})
	var made providers.VolumeResult
	if err != nil || resp.Decode(&made) != nil || made.VolumeID != "v-1" || resp.CostEstimate == nil ||
		resp.CostEstimate.MonthlyCents["v-1"] != 300 {
		t.Fatalf("create = %+v, %v", resp, err)
	}
	if v, ok := f.Volume("v-1"); !ok || v.SizeBytes != 10 || v.Labels["a"] != "b" {
		t.Errorf("volume = %+v", v)
	}
	if _, ok := f.Volume("v-9"); ok {
		t.Error("found a volume never made")
	}
	// A retried create, handed the state, answers the same volume.
	if resp, err := call(providers.Request{Mode: providers.ModeVolumeCreate, State: volState("v-1"),
		Volume: &providers.Volume{Kind: "data", SizeBytes: 10}}); err != nil || resp.Decode(&made) != nil || made.VolumeID != "v-1" {
		t.Errorf("retried create = %+v, %v", resp, err)
	}
	vol := &providers.Volume{ID: "v-1", Kind: "data", SizeBytes: 10}
	// Calls must hand back its state.
	if _, err := call(providers.Request{Mode: providers.ModeVolumeDetach, Volume: vol}); err == nil {
		t.Error("a call without the state succeeded")
	}
	if _, err := call(providers.Request{Mode: providers.ModeVolumeDetach, Volume: &providers.Volume{ID: "v-9"}}); err == nil {
		t.Error("detached a missing volume")
	}
	if _, err := call(providers.Request{Mode: providers.ModeVolumeDelete, Volume: &providers.Volume{ID: "v-9"}}); err != nil {
		t.Errorf("deleting a missing volume = %v", err)
	}
	if _, err := call(providers.Request{Mode: providers.ModeVolumeAttach, InstanceID: "i-9", State: volState("v-1"), Volume: vol}); err == nil {
		t.Error("attached to a missing instance")
	}
	// A create names it, and takes it; another create can't.
	resp, err = call(providers.Request{Mode: providers.ModeCreate, Volumes: []providers.Volume{*vol, {Kind: "home", SizeBytes: 5}}})
	if err != nil || resp.CostEstimate == nil || len(resp.CostEstimate.MonthlyCents) != 1 {
		t.Fatalf("create = %+v, %v", resp, err)
	}
	if v, _ := f.Volume("v-1"); v.Instance == "" {
		t.Errorf("volume after the create = %+v", v)
	}
	if _, err := call(providers.Request{Mode: providers.ModeCreate, Volumes: []providers.Volume{*vol}}); err == nil {
		t.Error("two instances took the volume")
	}
	if _, err := call(providers.Request{Mode: providers.ModeCreate, Volumes: []providers.Volume{{ID: "v-9"}}}); err == nil {
		t.Error("created with a missing volume")
	}
	if _, err := call(providers.Request{Mode: providers.ModeVolumeDelete, State: volState("v-1"), Volume: vol}); err == nil {
		t.Error("deleted an attached volume")
	}
	if _, err := call(providers.Request{Mode: providers.ModeCreate}); err != nil {
		t.Fatal(err)
	}
	// i-1 holds it; attaching to i-4 is refused.
	if _, err := call(providers.Request{Mode: providers.ModeVolumeAttach, InstanceID: "i-4", State: volState("v-1"), Volume: vol}); err == nil {
		t.Error("attached a volume held elsewhere")
	}
	if _, err := call(providers.Request{Mode: providers.ModeVolumeResize, State: volState("v-1"), Volume: &providers.Volume{ID: "v-1", SizeBytes: 5}}); err == nil {
		t.Error("shrank")
	}
	// Destroying the instance releases it.
	if _, err := call(providers.Request{Mode: providers.ModeDestroy, InstanceID: "i-2", State: volState("i-2")}); err != nil {
		t.Fatal(err)
	}
	if v, _ := f.Volume("v-1"); v.Instance != "" {
		t.Errorf("volume after the destroy = %+v", v)
	}
	f.ForgetCalls()
	if len(f.Calls()) != 0 {
		t.Error("calls remembered")
	}
}

func TestFakeWithoutVolumes(t *testing.T) {
	t.Parallel()
	for _, f := range []*Fake{{}, {Volumes: true, NoAttach: true}} {
		mode := providers.ModeVolumeAttach
		if !f.Volumes {
			mode = providers.ModeVolumeCreate
		}
		_, err := f.Call(t.Context(), providers.Request{Mode: mode, Volume: &providers.Volume{}})
		if !errors.Is(err, providers.ErrUnsupported) {
			t.Errorf("%+v: %s = %v", f, mode, err)
		}
	}
}
