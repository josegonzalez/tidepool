//go:build tofudockere2e

package tofudocker

import (
	"context"
	"errors"
	"os/exec"
	"slices"
	"strings"
	"testing"

	"github.com/josegonzalez/tidepool/internal/providers"
)

// sweepVolumes removes, when the test ends, the volumes with the label,
// after the containers sweep registered later has run.
func sweepVolumes(t *testing.T, label string) {
	t.Helper()
	t.Cleanup(func() {
		out, err := exec.Command("docker", "volume", "ls", "--quiet", "--filter", "label="+label).Output()
		if err != nil {
			t.Logf("listing volumes: %v", err)
			return
		}
		if names := strings.Fields(string(out)); len(names) > 0 {
			_ = exec.Command("docker", append([]string{"volume", "rm", "--force"}, names...)...).Run()
		}
	})
}

func volumeExists(name string) bool {
	return exec.Command("docker", "volume", "inspect", name).Run() == nil
}

// mountedVolume is the name of the volume a container mounts at path.
func mountedVolume(t *testing.T, container, path string) string {
	t.Helper()
	out := dockerExec(t, "container", "inspect", "--format",
		`{{range .Mounts}}{{if eq .Destination "`+path+`"}}{{.Name}}{{end}}{{end}}`, container)
	return strings.TrimSpace(out)
}

// TestVolumesAndSnapshots runs a data volume through a server, a tar
// snapshot and a restore into a second server, then deletes it all: a
// named volume outlives its server, and the restored volume has its
// files.
func TestVolumesAndSnapshots(t *testing.T) {
	t.Parallel()
	s := newSetup(t, nil)
	label := "tidepool.installation=e2e-tofu-volumes"
	labels := map[string]string{"tidepool.installation": "e2e-tofu-volumes"}
	sweepVolumes(t, label)
	sweep(t, label)

	var vol providers.VolumeResult
	call(t, s.p, providers.Request{Mode: providers.ModeVolumeCreate, Resource: "volume:data", Region: "local", Labels: labels,
		Template: template(nil), Volume: &providers.Volume{Kind: "data", SizeBytes: 1 << 30, MountPath: "/workspace"}}, &vol)
	if !strings.HasPrefix(vol.VolumeID, "tpv-") || !volumeExists(vol.VolumeID) {
		t.Fatalf("volume-create = %+v", vol)
	}
	if got := dockerExec(t, "volume", "inspect", "--format", `{{index .Labels "tidepool.docker.kind"}}`, vol.VolumeID); strings.TrimSpace(got) != "volume" {
		t.Errorf("kind label = %q", got)
	}

	// A server mounts it, and scratch space beside it.
	var one providers.CreateResult
	call(t, s.p, providers.Request{Mode: providers.ModeCreate, Resource: "vm:1", Region: "local", Labels: labels, Template: template(nil),
		VM: &providers.VM{ID: "1"}, Volumes: []providers.Volume{
			{ID: vol.VolumeID, Kind: "data", MountPath: "/workspace"}, {Kind: "home", MountPath: "/home"},
		}}, &one)
	if got := mountedVolume(t, one.InstanceID, "/workspace"); got != vol.VolumeID {
		t.Fatalf("/workspace mounts %q, want %s", got, vol.VolumeID)
	}
	dockerExec(t, "exec", one.InstanceID, "sh", "-c", "mkdir -p /workspace/repo && echo hello > /workspace/repo/file")

	var snap providers.SnapshotResult
	call(t, s.p, providers.Request{Mode: providers.ModeSnapshotCreate, Resource: "snapshot:1", Region: "local", Labels: labels,
		Volume: &providers.Volume{ID: vol.VolumeID, Kind: "data", MountPath: "/workspace"}}, &snap)
	if !strings.HasPrefix(snap.SnapshotID, "tps-") || !volumeExists(snap.SnapshotID) {
		t.Fatalf("snapshot-create = %+v", snap)
	}

	// Destroying the server keeps its named volume.
	call(t, s.p, providers.Request{Mode: providers.ModeDestroy, Resource: "vm:1", InstanceID: one.InstanceID}, nil)
	if !volumeExists(vol.VolumeID) {
		t.Fatal("destroying the server removed its volume")
	}

	var restored providers.VolumeResult
	call(t, s.p, providers.Request{Mode: providers.ModeVolumeFromSnapshot, Resource: "volume:restored", Region: "local", Labels: labels,
		SnapshotID: snap.SnapshotID, Template: template(nil), Volume: &providers.Volume{Kind: "data", MountPath: "/workspace"}}, &restored)
	if !strings.HasPrefix(restored.VolumeID, "tpv-") || restored.VolumeID == vol.VolumeID {
		t.Fatalf("volume-from-snapshot = %+v", restored)
	}
	var two providers.CreateResult
	call(t, s.p, providers.Request{Mode: providers.ModeCreate, Resource: "vm:2", Region: "local", Labels: labels, Template: template(nil),
		VM: &providers.VM{ID: "2"}, Volumes: []providers.Volume{{ID: restored.VolumeID, Kind: "data", MountPath: "/workspace"}}}, &two)
	if got := dockerExec(t, "exec", two.InstanceID, "cat", "/workspace/repo/file"); got != "hello\n" {
		t.Errorf("restored file = %q", got)
	}

	// Attach, detach and resize aren't supported; regions and sizes are.
	for _, mode := range []providers.Mode{providers.ModeVolumeAttach, providers.ModeVolumeDetach, providers.ModeVolumeResize} {
		_, err := s.p.Call(context.Background(), providers.Request{Version: providers.ContractVersion, Provider: "tofu-docker",
			ProviderID: "p", Resource: "volume:data", Mode: mode, InstanceID: two.InstanceID,
			Volume: &providers.Volume{ID: vol.VolumeID, SizeBytes: 2 << 30}})
		if pe, ok := errors.AsType[*providers.Error](err); !ok || pe.Kind != providers.KindUnsupported {
			t.Errorf("%s: err = %v, want unsupported", mode, err)
		}
	}
	var regions providers.RegionsResult
	call(t, s.p, providers.Request{Mode: providers.ModeRegions, Resource: ""}, &regions)
	var sizes providers.SizesResult
	call(t, s.p, providers.Request{Mode: providers.ModeSizes, Resource: "", Region: "local"}, &sizes)
	if !slices.Equal(regions.Regions, []string{"local"}) || !slices.Equal(sizes.Sizes, []string{"small", "large"}) {
		t.Errorf("regions = %v, sizes = %v", regions.Regions, sizes.Sizes)
	}

	// TestVolumeInUse deletes a volume a server mounts; here the server
	// goes first.
	call(t, s.p, providers.Request{Mode: providers.ModeDestroy, Resource: "vm:2", InstanceID: two.InstanceID}, nil)
	for _, rq := range []providers.Request{
		{Mode: providers.ModeVolumeDelete, Resource: "volume:restored", Volume: &providers.Volume{ID: restored.VolumeID}},
		{Mode: providers.ModeSnapshotDelete, Resource: "snapshot:1", SnapshotID: snap.SnapshotID},
		{Mode: providers.ModeVolumeDelete, Resource: "volume:data", Volume: &providers.Volume{ID: vol.VolumeID}},
	} {
		call(t, s.p, rq, nil)
	}
	for _, name := range []string{vol.VolumeID, snap.SnapshotID, restored.VolumeID} {
		if volumeExists(name) {
			t.Errorf("%s is still there", name)
		}
	}
}

// TestVolumeInUse checks a volume a server mounts can't be deleted, and
// can once the server is gone. Docker's provider tries the delete for
// about 30 seconds before it gives up, so this runs beside
// TestVolumesAndSnapshots rather than inside it.
func TestVolumeInUse(t *testing.T) {
	t.Parallel()
	s := newSetup(t, nil)
	label := "tidepool.installation=e2e-tofu-volume-in-use"
	labels := map[string]string{"tidepool.installation": "e2e-tofu-volume-in-use"}
	sweepVolumes(t, label)
	sweep(t, label)

	var vol providers.VolumeResult
	call(t, s.p, providers.Request{Mode: providers.ModeVolumeCreate, Resource: "volume:busy", Region: "local", Labels: labels,
		Template: template(nil), Volume: &providers.Volume{Kind: "data", SizeBytes: 1 << 30, MountPath: "/workspace"}}, &vol)
	var server providers.CreateResult
	call(t, s.p, providers.Request{Mode: providers.ModeCreate, Resource: "vm:1", Region: "local", Labels: labels, Template: template(nil),
		VM: &providers.VM{ID: "1"}, Volumes: []providers.Volume{{ID: vol.VolumeID, Kind: "data", MountPath: "/workspace"}}}, &server)

	_, err := s.p.Call(context.Background(), providers.Request{Version: providers.ContractVersion, Provider: "tofu-docker",
		ProviderID: "p", Resource: "volume:busy", Mode: providers.ModeVolumeDelete, Volume: &providers.Volume{ID: vol.VolumeID}})
	if err == nil || !volumeExists(vol.VolumeID) {
		t.Errorf("deleting a mounted volume: err = %v", err)
	}
	call(t, s.p, providers.Request{Mode: providers.ModeDestroy, Resource: "vm:1", InstanceID: server.InstanceID}, nil)
	call(t, s.p, providers.Request{Mode: providers.ModeVolumeDelete, Resource: "volume:busy", Volume: &providers.Volume{ID: vol.VolumeID}}, nil)
	if volumeExists(vol.VolumeID) {
		t.Errorf("%s is still there", vol.VolumeID)
	}
}

// TestVolumeRefusals checks an id the provider didn't make is refused
// before OpenTofu runs, and that the module refuses a volume or snapshot
// it made that is gone, or that was replaced by one without its kind
// label, without Docker making an empty one in its place.
func TestVolumeRefusals(t *testing.T) {
	t.Parallel()
	s := newSetup(t, nil)
	label := "tidepool.installation=e2e-tofu-volume-refusals"
	labels := map[string]string{"tidepool.installation": "e2e-tofu-volume-refusals"}
	sweepVolumes(t, label)
	sweep(t, label)
	fail := func(req providers.Request, kind providers.Kind, want string) {
		t.Helper()
		req.Version, req.Provider, req.ProviderID, req.Region, req.Labels = providers.ContractVersion, "tofu-docker", "p", "local", labels
		_, err := s.p.Call(context.Background(), req)
		pe, ok := errors.AsType[*providers.Error](err)
		if !ok || pe.Kind != kind || !strings.Contains(strings.Join(strings.Fields(pe.Error()+" "+pe.Stderr), " "), want) {
			t.Errorf("%s: err = %v, want %q", req.Mode, err, want)
			if ok {
				t.Log(pe.Stderr)
			}
		}
	}
	server := func(id string) providers.Request {
		return providers.Request{Mode: providers.ModeCreate, Resource: "vm:1", VM: &providers.VM{ID: "1"}, Template: template(nil),
			Volumes: []providers.Volume{{ID: id, MountPath: "/workspace"}}}
	}
	snapshot := func(resource, id string) providers.Request {
		return providers.Request{Mode: providers.ModeSnapshotCreate, Resource: resource, Volume: &providers.Volume{ID: id}}
	}
	restore := func(resource, id string) providers.Request {
		return providers.Request{Mode: providers.ModeVolumeFromSnapshot, Resource: resource, SnapshotID: id,
			Volume: &providers.Volume{MountPath: "/workspace"}}
	}

	// Ids the provider didn't make.
	missing := "tpv-0123456789abcdef"
	fail(server(missing), providers.KindStart, "isn't one this provider made")
	fail(snapshot("snapshot:1", "/etc"), providers.KindStart, "isn't one this provider made")
	fail(restore("volume:1", "tps-0123456789abcdef"), providers.KindStart, "isn't one this provider made")

	// A volume and a snapshot the provider made, removed behind its back.
	var vol providers.VolumeResult
	call(t, s.p, providers.Request{Mode: providers.ModeVolumeCreate, Resource: "volume:data", Region: "local", Labels: labels,
		Template: template(nil), Volume: &providers.Volume{Kind: "data", MountPath: "/workspace"}}, &vol)
	var snap providers.SnapshotResult
	call(t, s.p, providers.Request{Mode: providers.ModeSnapshotCreate, Resource: "snapshot:data", Region: "local", Labels: labels,
		Volume: &providers.Volume{ID: vol.VolumeID}}, &snap)
	dockerExec(t, "volume", "rm", vol.VolumeID, snap.SnapshotID)
	fail(server(vol.VolumeID), providers.KindExit, "no such volume")
	fail(snapshot("snapshot:2", vol.VolumeID), providers.KindExit, "no such volume")
	fail(restore("volume:2", snap.SnapshotID), providers.KindExit, "no such volume")
	for _, name := range []string{vol.VolumeID, snap.SnapshotID} {
		if volumeExists(name) {
			t.Errorf("Docker made %s", name)
		}
	}

	// The same names, now volumes without the module's kind label.
	dockerExec(t, "volume", "create", "--label", label, vol.VolumeID)
	dockerExec(t, "volume", "create", "--label", label, "--label", "tidepool.docker.kind=volume", snap.SnapshotID)
	fail(server(vol.VolumeID), providers.KindExit, "index out of range")
	fail(snapshot("snapshot:3", vol.VolumeID), providers.KindExit, "index out of range")
	fail(restore("volume:3", snap.SnapshotID), providers.KindExit, "index out of range")
	if out := dockerExec(t, "container", "ls", "--all", "--quiet", "--filter", "label="+label); strings.TrimSpace(out) != "" {
		t.Errorf("a refused create made containers: %s", out)
	}
}
