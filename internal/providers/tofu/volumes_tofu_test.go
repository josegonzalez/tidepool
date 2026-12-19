package tofu

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/josegonzalez/tidepool/internal/providers"
)

// TestVolumesWithTofu runs the test module's volume, snapshot and catalog
// folders with the real OpenTofu: each volume and snapshot has its own
// encrypted state, attach, detach and resize apply a volume again, a
// server's destroy keeps its volumes, and the catalog keeps no state.
// Steps on different resources run side by side, since each OpenTofu run
// is slow and they share nothing but the store.
func TestVolumesWithTofu(t *testing.T) {
	t.Parallel()
	bin := tofuBinary(t)
	e := newEnv(t, bin, testKey(), true)
	r := e.runner(testModule(t))
	ctx := context.Background()
	call := func(t *testing.T, resource string, req providers.Request, out any) error {
		t.Helper()
		req.ProviderID, req.Resource = "p", resource
		resp, err := r.Call(ctx, req)
		if err != nil {
			return err
		}
		if err := providers.CheckResult(req.Mode, resp); err != nil {
			t.Fatalf("%s: %v", req.Mode, err)
		}
		if out != nil {
			if err := resp.Decode(out); err != nil {
				t.Fatal(err)
			}
		}
		return nil
	}
	must := func(t *testing.T, resource string, req providers.Request, out any) {
		t.Helper()
		if err := call(t, resource, req, out); err != nil {
			t.Fatalf("%s %s: %s", req.Mode, resource, describe(err))
		}
	}
	record := func(t *testing.T, resource string) *record {
		t.Helper()
		rec, err := loadRecord(ctx, e.st, testKey(), "p/"+resource)
		if err != nil {
			t.Fatal(err)
		}
		return rec
	}
	// together runs steps side by side as subtests of a step named name,
	// and stops the test when one fails.
	together := func(name string, steps map[string]func(t *testing.T)) {
		t.Helper()
		ok := t.Run(name, func(t *testing.T) {
			for n, step := range steps {
				t.Run(n, func(t *testing.T) {
					t.Parallel()
					step(t)
				})
			}
		})
		if !ok {
			t.FailNow()
		}
	}

	spec := &providers.Volume{Kind: "data", SizeBytes: 1 << 30, MountPath: "/workspace"}
	var vol providers.VolumeResult
	together("create", map[string]func(t *testing.T){
		"server": func(t *testing.T) {
			must(t, "vm:1", providers.Request{Mode: providers.ModeCreate, VM: &providers.VM{ID: "1"}, Labels: map[string]string{"a": "b"}}, nil)
		},
		"volume": func(t *testing.T) {
			must(t, "volume:v1", providers.Request{Mode: providers.ModeVolumeCreate, Region: "local", Labels: map[string]string{"a": "b"}, Volume: spec}, &vol)
			if !strings.HasPrefix(vol.VolumeID, "vol-") {
				t.Fatalf("volume id = %q", vol.VolumeID)
			}
			if s := storedState(t, e.st, "p/volume:v1"); !strings.Contains(s, "encrypted_data") {
				t.Errorf("the volume's state isn't encrypted: %.200s", s)
			}
			// A retried create applies to the same volume.
			var again providers.VolumeResult
			must(t, "volume:v1", providers.Request{Mode: providers.ModeVolumeCreate, Region: "local", Volume: spec}, &again)
			if again.VolumeID != vol.VolumeID {
				t.Errorf("retried create = %q, want %q", again.VolumeID, vol.VolumeID)
			}
		},
		"catalog": func(t *testing.T) {
			var regions providers.RegionsResult
			must(t, "", providers.Request{Mode: providers.ModeRegions}, &regions)
			var sizes providers.SizesResult
			must(t, "", providers.Request{Mode: providers.ModeSizes, Region: "remote"}, &sizes)
			if fmt.Sprint(regions.Regions) != "[local remote]" || fmt.Sprint(sizes.Sizes) != "[large]" {
				t.Errorf("regions = %v, sizes = %v", regions.Regions, sizes.Sizes)
			}
		},
	})

	withID := *spec
	withID.ID = vol.VolumeID
	var snap providers.SnapshotResult
	together("change", map[string]func(t *testing.T){
		"attach": func(t *testing.T) {
			must(t, "volume:v1", providers.Request{Mode: providers.ModeVolumeAttach, InstanceID: "i-1", Volume: &withID}, nil)
			if got := record(t, "volume:v1").Vars["tidepool_instance_id"]; got != "i-1" {
				t.Errorf("attached to %v", got)
			}
			bigger := withID
			bigger.SizeBytes = 2 << 30
			must(t, "volume:v1", providers.Request{Mode: providers.ModeVolumeResize, Volume: &bigger}, nil)
			rec := record(t, "volume:v1")
			if size := rec.Vars["tidepool_volume"].(map[string]any)["size_bytes"]; size != float64(2<<30) || rec.Vars["tidepool_instance_id"] != "i-1" {
				t.Errorf("resized record = %+v", rec.Vars)
			}
			if err := call(t, "volume:v1", providers.Request{Mode: providers.ModeVolumeDetach, InstanceID: "i-2", Volume: &withID}, nil); err == nil ||
				!strings.Contains(err.Error(), "attached to i-1, not i-2") {
				t.Errorf("detach from another instance: %v", err)
			}
			must(t, "volume:v1", providers.Request{Mode: providers.ModeVolumeDetach, InstanceID: "i-1", Volume: &withID}, nil)
			if got := record(t, "volume:v1").Vars["tidepool_instance_id"]; got != "" {
				t.Errorf("detached, still attached to %v", got)
			}

			// A resource keeps what it is.
			if err := call(t, "vm:1", providers.Request{Mode: providers.ModeVolumeAttach, InstanceID: "i-1", Volume: &withID}, nil); err == nil ||
				!strings.Contains(err.Error(), "is for a volume:<id> resource, not vm:1") {
				t.Errorf("volume mode on a server: %v", err)
			}
			if err := call(t, "volume:v1", providers.Request{Mode: providers.ModeStatus}, nil); err == nil ||
				!strings.Contains(err.Error(), "is for a vm:<id> resource, not volume:v1") {
				t.Errorf("server mode on a volume: %v", err)
			}
		},
		"snapshot": func(t *testing.T) {
			must(t, "snapshot:s1", providers.Request{Mode: providers.ModeSnapshotCreate, Volume: &withID}, &snap)
			if snap.SnapshotID != "snap-of-"+vol.VolumeID {
				t.Errorf("snapshot id = %q", snap.SnapshotID)
			}
			var restored providers.VolumeResult
			must(t, "volume:v2", providers.Request{Mode: providers.ModeVolumeFromSnapshot, SnapshotID: snap.SnapshotID, Volume: spec}, &restored)
			if restored.VolumeID == "" || restored.VolumeID == vol.VolumeID {
				t.Errorf("restored volume id = %q", restored.VolumeID)
			}
			if got := record(t, "volume:v2").Vars["tidepool_snapshot_id"]; got != snap.SnapshotID {
				t.Errorf("restored from %v", got)
			}
		},
	})

	// list reports only the server, and destroying it keeps the volumes.
	var list providers.ListResult
	must(t, "", providers.Request{Mode: providers.ModeList}, &list)
	if len(list.Instances) != 1 || list.Instances[0].InstanceID != "i-1" {
		t.Errorf("list = %+v", list.Instances)
	}
	must(t, "vm:1", providers.Request{Mode: providers.ModeDestroy}, nil)
	if record(t, "volume:v1") == nil || record(t, "volume:v2") == nil || record(t, "snapshot:s1") == nil {
		t.Error("destroying the server took its volumes")
	}

	deletes := map[string]func(t *testing.T){}
	for _, res := range []string{"snapshot:s1", "volume:v2", "volume:v1"} {
		mode := providers.ModeVolumeDelete
		if strings.HasPrefix(res, "snapshot:") {
			mode = providers.ModeSnapshotDelete
		}
		deletes[res] = func(t *testing.T) {
			must(t, res, providers.Request{Mode: mode, Volume: &withID, SnapshotID: snap.SnapshotID}, nil)
			// Deleting what is gone succeeds.
			must(t, res, providers.Request{Mode: mode, Volume: &withID, SnapshotID: snap.SnapshotID}, nil)
		}
	}
	together("delete", deletes)
	var n int
	if err := e.st.DB().QueryRow(`SELECT count(*) FROM provider_state WHERE kind IN (?, ?)`, StateKindTofu, StateKindInputs).Scan(&n); err != nil || n != 0 {
		t.Errorf("states left = %d, %v", n, err)
	}
}
