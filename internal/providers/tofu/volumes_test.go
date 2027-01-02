package tofu

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/providers"
)

// bareModule is the test module's root alone: no tidepool.json and no
// volume, snapshot or catalog folders.
func bareModule(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	b, err := os.ReadFile(filepath.Join(testModule(t), "main.tf"))
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(dir, "main.tf"), string(b))
	return dir
}

// volumeOutputs answer every folder's outputs.
const volumeOutputs = `{"instance_id":{"value":"i-1"},"volume_id":{"value":"v-1"},"snapshot_id":{"value":"s-1"},` +
	`"regions":{"value":["a","b"]},"sizes":{"value":["x"]},"cost_estimate":{"value":{"hourly_cents":1}}}`

func volReq(mode providers.Mode, resource string) providers.Request {
	r := req(mode)
	r.Resource = resource
	r.Region, r.Labels = "local", map[string]string{"tidepool.vm": "1"}
	r.Volume = &providers.Volume{Kind: "data", SizeBytes: 1 << 30, MountPath: "/workspace"}
	return r
}

func TestFakeVolumeModes(t *testing.T) {
	t.Parallel()
	f := fake(t, nil, "ok", map[string]string{"FAKE_OUTPUTS": volumeOutputs})
	create := volReq(providers.ModeVolumeCreate, "volume:1")
	create.Template = &providers.Template{Image: "img", ProviderOptions: map[string]string{"storage": "volume"}}
	resp := must(t, f.r, create)
	var vr providers.VolumeResult
	if err := resp.Decode(&vr); err != nil || vr.VolumeID != "v-1" || resp.CostEstimate == nil {
		t.Fatalf("volume-create = %+v, %v", resp, err)
	}
	calls := f.calls(t)
	if len(calls) != 4 {
		t.Fatalf("%d calls", len(calls))
	}
	// A create is planned, and that plan applied.
	runDir := envOf(calls[1])["HOME"]
	plan := filepath.Join(runDir, "tidepool.tfplan")
	if calls[1].Args[0] != "-chdir="+filepath.Join(runDir, "module", "volume") || calls[1].Args[1] != "plan" ||
		!slices.Contains(calls[1].Args, "-out="+plan) {
		t.Errorf("plan = %v", calls[1].Args)
	}
	if calls[2].Args[1] != "apply" || calls[2].Args[len(calls[2].Args)-1] != plan {
		t.Errorf("apply = %v", calls[2].Args)
	}
	if !slices.Contains(calls[1].Files, BackendFile) || envOf(calls[1])["TF_HTTP_ADDRESS"] == "" || envOf(calls[1])["TF_ENCRYPTION"] == "" {
		t.Errorf("the volume's state isn't in the backend: files %v", calls[1].Files)
	}
	vars := calls[1].Vars
	vol := vars["tidepool_volume"].(map[string]any)
	if vol["kind"] != "data" || vol["mount_path"] != "/workspace" || vars["tidepool_region"] != "local" ||
		vars["tidepool_snapshot_id"] != "" || vars["tidepool_instance_id"] != "" ||
		vars["tidepool_provider_options"].(map[string]any)["storage"] != "volume" ||
		vars["tidepool_labels"].(map[string]any)["tidepool.vm"] != "1" || vars["tidepool_template"].(map[string]any)["image"] != "img" {
		t.Errorf("vars = %v", vars)
	}
	if _, ok := vars["tidepool_user_data"]; ok {
		t.Errorf("a volume got server inputs: %v", vars)
	}

	// A server, i-1, to attach to, which mounts the volume.
	server := createReq()
	server.Volumes = []providers.Volume{{ID: "v-1", MountPath: "/workspace"}}
	must(t, f.r, server)
	attach := volReq(providers.ModeVolumeAttach, "volume:1")
	attach.InstanceID = "i-1"
	must(t, f.r, attach)
	// Attaching again to the same instance runs nothing; to another is
	// refused.
	n := len(f.calls(t))
	must(t, f.r, attach)
	if len(f.calls(t)) != n {
		t.Error("attaching again ran OpenTofu")
	}
	other := attach
	other.InstanceID = "i-2"
	if pe := mustFail(t, f.r, other, providers.KindStart); !strings.Contains(pe.Error(), "attached to i-1; detach it first") {
		t.Errorf("attach to another: %v", pe)
	}
	detach := volReq(providers.ModeVolumeDetach, "volume:1")
	must(t, f.r, detach)
	resize := volReq(providers.ModeVolumeResize, "volume:1")
	resize.Volume.SizeBytes = 5 << 30
	must(t, f.r, resize)
	calls = f.calls(t)
	if got := calls[5].Vars["tidepool_volumes"].([]any)[0].(map[string]any)["id"]; got != "v-1" {
		t.Errorf("the server mounts %v", got)
	}
	if got := calls[8].Vars["tidepool_instance_id"]; got != "i-1" {
		t.Errorf("attach applied %v", got)
	}
	if got := calls[11].Vars["tidepool_instance_id"]; got != "" {
		t.Errorf("detach applied %v", got)
	}
	if got := calls[14].Vars["tidepool_volume"].(map[string]any)["size_bytes"]; got != float64(5<<30) {
		t.Errorf("resize applied %v", got)
	}

	snap := volReq(providers.ModeSnapshotCreate, "snapshot:1")
	snap.Volume.ID = "v-1"
	var sr providers.SnapshotResult
	if err := must(t, f.r, snap).Decode(&sr); err != nil || sr.SnapshotID != "s-1" {
		t.Errorf("snapshot-create = %+v, %v", sr, err)
	}
	calls = f.calls(t)
	last := calls[len(calls)-3]
	if !strings.HasSuffix(last.Args[0], filepath.Join("module", "snapshot")) || last.Vars["tidepool_volume"].(map[string]any)["id"] != "v-1" {
		t.Errorf("snapshot plan = %v %v", last.Args, last.Vars)
	}
	restore := volReq(providers.ModeVolumeFromSnapshot, "volume:2")
	restore.SnapshotID = "s-1"
	must(t, f.r, restore)
	calls = f.calls(t)
	if got := calls[len(calls)-3].Vars["tidepool_snapshot_id"]; got != "s-1" {
		t.Errorf("restore applied %v", got)
	}

	// Each delete is a destroy of its folder, and deletes the state.
	for _, rq := range []providers.Request{volReq(providers.ModeSnapshotDelete, "snapshot:1"), volReq(providers.ModeVolumeDelete, "volume:2")} {
		must(t, f.r, rq)
		calls = f.calls(t)
		if c := calls[len(calls)-1]; c.Args[1] != "destroy" {
			t.Errorf("%s: %v", rq.Mode, c.Args)
		}
		if rec, err := loadRecord(context.Background(), f.st, testKey(), rq.StateKey()); rec != nil || err != nil {
			t.Errorf("%s left %+v, %v", rq.Mode, rec, err)
		}
	}
	// Deleting what is gone runs nothing.
	n = len(f.calls(t))
	must(t, f.r, volReq(providers.ModeVolumeDelete, "volume:2"))
	if len(f.calls(t)) != n {
		t.Error("a delete of nothing ran OpenTofu")
	}

	// The catalog keeps no state: no backend and no record.
	var rr providers.RegionsResult
	regions := providers.Request{Mode: providers.ModeRegions, ProviderID: "pid"}
	if err := must(t, f.r, regions).Decode(&rr); err != nil || strings.Join(rr.Regions, ",") != "a,b" {
		t.Errorf("regions = %+v, %v", rr, err)
	}
	calls = f.calls(t)
	apply := calls[len(calls)-2]
	if slices.Contains(apply.Files, BackendFile) || envOf(apply)["TF_HTTP_ADDRESS"] != "" || envOf(apply)["PLUGIN_UNIX_SOCKET_DIR"] == "" {
		t.Errorf("catalog apply: files %v", apply.Files)
	}
	if len(apply.Vars) != 1 || apply.Vars["tidepool_region"] != "" {
		t.Errorf("catalog vars = %v", apply.Vars)
	}
	var sz providers.SizesResult
	if err := must(t, f.r, providers.Request{Mode: providers.ModeSizes, Region: "b"}).Decode(&sz); err != nil || strings.Join(sz.Sizes, ",") != "x" {
		t.Errorf("sizes = %+v, %v", sz, err)
	}
	calls = f.calls(t)
	if got := calls[len(calls)-2].Vars["tidepool_region"]; got != "b" {
		t.Errorf("sizes region = %v", got)
	}

	// list reports servers only.
	var list providers.ListResult
	if err := must(t, f.r, providers.Request{Mode: providers.ModeList, ProviderID: "pid"}).Decode(&list); err != nil ||
		len(list.Instances) != 1 || list.Instances[0].InstanceID != "i-1" {
		t.Errorf("list = %+v, %v", list, err)
	}
}

func TestFakeVolumeRefusals(t *testing.T) {
	t.Parallel()
	f := fake(t, nil, "ok", map[string]string{"FAKE_OUTPUTS": volumeOutputs})
	// No resource; the catalog needs none.
	_ = mustFail(t, f.r, volReq(providers.ModeVolumeCreate, ""), providers.KindStart)

	// What the calls need.
	noVolume := volReq(providers.ModeSnapshotCreate, "snapshot:1")
	_ = mustFail(t, f.r, noVolume, providers.KindStart)
	_ = mustFail(t, f.r, volReq(providers.ModeVolumeFromSnapshot, "volume:1"), providers.KindStart)
	_ = mustFail(t, f.r, volReq(providers.ModeVolumeAttach, "volume:1"), providers.KindStart)
	must(t, f.r, volReq(providers.ModeVolumeCreate, "volume:1"))
	_ = mustFail(t, f.r, volReq(providers.ModeVolumeAttach, "volume:1"), providers.KindStart)
	zero := volReq(providers.ModeVolumeResize, "volume:1")
	zero.Volume = nil
	_ = mustFail(t, f.r, zero, providers.KindStart)

	// A resource of another kind is refused before anything is recorded.
	n := len(f.calls(t))
	for _, c := range []struct {
		req  providers.Request
		want string
	}{
		{volReq(providers.ModeSnapshotDelete, "volume:1"), "snapshot-delete is for a snapshot:<id> resource, not volume:1"},
		{volReq(providers.ModeVolumeDelete, "vm:1"), "volume-delete is for a volume:<id> resource, not vm:1"},
		{volReq(providers.ModeVolumeCreate, "volume:"), "volume-create is for a volume:<id> resource"},
	} {
		if pe := mustFail(t, f.r, c.req, providers.KindStart); !strings.Contains(pe.Error(), c.want) {
			t.Errorf("%s %s: %v", c.req.Mode, c.req.Resource, pe)
		}
	}
	for _, res := range []string{"volume:1", "snapshot:1", "vm"} {
		rq := createReq()
		rq.Resource = res
		if pe := mustFail(t, f.r, rq, providers.KindStart); !strings.Contains(pe.Error(), "create is for a vm:<id> resource") {
			t.Errorf("create on %s: %v", res, pe)
		}
	}
	if len(f.calls(t)) != n {
		t.Error("a refused resource ran OpenTofu")
	}
	// A record of another kind under a key of the right shape, which only
	// a stored record could make.
	if _, err := nextRecord(volReq(providers.ModeVolumeDelete, "volume:9"), folderVolume, &record{Folder: folderSnapshot}); err == nil ||
		!strings.Contains(err.Error(), "is a snapshot, not a volume") {
		t.Errorf("volume record of a snapshot: %v", err)
	}
	stray := &record{Folder: folderVolume, Vars: map[string]any{}, InstanceID: "v-9"}
	if err := saveRecord(context.Background(), f.st, testKey(), "pid/vm:9", stray, time.Unix(0, 0)); err != nil {
		t.Fatal(err)
	}
	status := req(providers.ModeStatus)
	status.Resource = "vm:9"
	if pe := mustFail(t, f.r, status, providers.KindStart); !strings.Contains(pe.Error(), "is a volume, not a server") {
		t.Errorf("status of a volume record: %v", pe)
	}

	// Ids this provider didn't make.
	for _, c := range []struct {
		req  providers.Request
		want string
	}{
		{func() providers.Request {
			r := volReq(providers.ModeSnapshotCreate, "snapshot:1")
			r.Volume.ID = "v-other"
			return r
		}(), `the volume "v-other" isn't one this provider made`},
		{func() providers.Request {
			r := volReq(providers.ModeVolumeFromSnapshot, "volume:2")
			r.SnapshotID = "s-other"
			return r
		}(), `the snapshot "s-other" isn't one this provider made`},
		{func() providers.Request {
			r := volReq(providers.ModeVolumeAttach, "volume:1")
			r.InstanceID = "i-other"
			return r
		}(), `the instance "i-other" isn't one this provider made`},
		{func() providers.Request {
			r := createReq()
			r.Resource = "vm:2"
			r.Volumes = []providers.Volume{{ID: "/var/run/docker.sock", MountPath: "/x"}}
			return r
		}(), `the volume "/var/run/docker.sock" isn't one this provider made`},
	} {
		if pe := mustFail(t, f.r, c.req, providers.KindStart); !strings.Contains(pe.Error(), c.want) {
			t.Errorf("%s: %v", c.req.Mode, pe)
		}
	}
	// Another provider's volume isn't this one's.
	other := volReq(providers.ModeSnapshotCreate, "snapshot:1")
	other.ProviderID, other.Volume.ID = "other", "v-1"
	_ = mustFail(t, f.r, other, providers.KindStart)

	// A volume whose create didn't finish.
	g := fake(t, nil, "ok", map[string]string{"FAKE_OUTPUTS": `{}`})
	_ = mustFail(t, g.r, volReq(providers.ModeVolumeCreate, "volume:1"), providers.KindResponse)
	pe := mustFail(t, g.r, volReq(providers.ModeVolumeResize, "volume:1"), providers.KindStart)
	if !strings.Contains(pe.Error(), "didn't finish") {
		t.Errorf("resize of an unfinished volume: %v", pe)
	}
	_ = mustFail(t, g.r, providers.Request{Mode: providers.ModeRegions}, providers.KindResponse)
	_ = mustFail(t, g.r, providers.Request{Mode: providers.ModeSizes}, providers.KindResponse)
	g = fake(t, nil, "ok", map[string]string{"FAKE_OUTPUTS": `{"volume_id":{"value":"v-1"}}`})
	must(t, g.r, volReq(providers.ModeVolumeCreate, "volume:1"))
	snap := volReq(providers.ModeSnapshotCreate, "snapshot:1")
	snap.Volume.ID = "v-1"
	_ = mustFail(t, g.r, snap, providers.KindResponse)

	// Outputs of the wrong shape.
	for _, c := range []struct {
		out  string
		mode providers.Mode
	}{
		{`{"volume_id":{"value":1}}`, providers.ModeVolumeCreate},
		{`{"regions":{"value":"a"}}`, providers.ModeRegions},
		{`{"sizes":{"value":[""]}}`, providers.ModeSizes},
	} {
		h := fake(t, nil, "ok", map[string]string{"FAKE_OUTPUTS": c.out})
		rq := volReq(c.mode, "volume:1")
		if c.mode != providers.ModeVolumeCreate {
			rq = providers.Request{Mode: c.mode}
		}
		_ = mustFail(t, h.r, rq, providers.KindResponse)
	}
	// A folder reads only its own outputs: a server's module may have a
	// sizes output of any shape, and a volume's an instance_id.
	h := fake(t, nil, "ok", map[string]string{"FAKE_OUTPUTS": `{"instance_id":{"value":"i-1"},` +
		`"sizes":{"value":[{"name":"small"}]},"regions":{"value":7},"volume_id":{"value":[]}}`})
	var cr providers.CreateResult
	if err := must(t, h.r, createReq()).Decode(&cr); err != nil || cr.InstanceID != "i-1" {
		t.Errorf("create = %+v, %v", cr, err)
	}
	h = fake(t, nil, "ok", map[string]string{"FAKE_OUTPUTS": `{"volume_id":{"value":"v-1"},"instance_id":{"value":5},"addresses":{"value":"x"}}`})
	must(t, h.r, volReq(providers.ModeVolumeCreate, "volume:1"))
	h = fake(t, nil, "ok", map[string]string{"FAKE_OUTPUTS": `{"regions":{"value":null},"sizes":{"value":[]}}`})
	var sz providers.SizesResult
	if err := must(t, h.r, providers.Request{Mode: providers.ModeSizes}).Decode(&sz); err != nil || sz.Sizes == nil || len(sz.Sizes) != 0 {
		t.Errorf("empty sizes = %+v, %v", sz, err)
	}

	// A failed apply is the call's failure.
	h = fake(t, nil, "fail", nil)
	_ = mustFail(t, h.r, volReq(providers.ModeVolumeCreate, "volume:1"), providers.KindExit)
	_ = mustFail(t, h.r, providers.Request{Mode: providers.ModeRegions}, providers.KindExit)

	// Encryption without a key refuses a state, but not the catalog.
	h = fake(t, nil, "ok", map[string]string{"FAKE_OUTPUTS": volumeOutputs})
	h.r.opts.Key = nil
	_ = mustFail(t, h.r, volReq(providers.ModeVolumeCreate, "volume:1"), providers.KindStart)
	must(t, h.r, providers.Request{Mode: providers.ModeRegions})

	// A bad manifest fails the call; it isn't an unsupported mode.
	mod := bareModule(t)
	writeFile(t, filepath.Join(mod, ManifestFile), `{"modes":["volume-create"]}`)
	h = fake(t, nil, "ok", nil)
	h.r.decl.Module.Path = mod
	pe = mustFail(t, h.r, volReq(providers.ModeVolumeCreate, "volume:1"), providers.KindStart)
	if !strings.Contains(pe.Error(), "no volume folder") || !pe.Degrades() {
		t.Errorf("manifest without its folder: %v", pe)
	}
	// A strict module's tidepool.json can't be a link.
	linked := bareModule(t)
	if err := os.Symlink(filepath.Join(testModule(t), ManifestFile), filepath.Join(linked, ManifestFile)); err != nil {
		t.Fatal(err)
	}
	h = fake(t, nil, "ok", nil)
	h.r.decl.Module.Path, h.r.decl.Module.Strict = linked, true
	if pe = mustFail(t, h.r, volReq(providers.ModeVolumeCreate, "volume:1"), providers.KindStart); !strings.Contains(pe.Error(), "can't have links") {
		t.Errorf("linked manifest: %v", pe)
	}

	// A module.path module answers unsupported before anything is made,
	// even when nothing could be made.
	h = fake(t, nil, "ok", nil)
	h.r.decl.Module.Path, h.r.opts.Key = bareModule(t), nil
	h.r.opts.RunDir = filepath.Join(t.TempDir(), "missing", "runs")
	_ = mustFail(t, h.r, volReq(providers.ModeVolumeCreate, ""), providers.KindUnsupported)

	// A fetched module is read for its tidepool.json: the fake fetches
	// nothing, so it has none.
	h = fake(t, nil, "ok", nil)
	h.r.decl.Module = config.ProviderModule{Source: "example.com/mod", Timeout: h.decl.Module.Timeout}
	_ = mustFail(t, h.r, volReq(providers.ModeVolumeCreate, "volume:1"), providers.KindUnsupported)
}

// holding is readiness for a fake that then waits: its connection is kept
// until the test ends, which lets a fake that wasn't stopped go on.
func holding(t *testing.T) (path string, wait func()) {
	t.Helper()
	path = filepath.Join(shortDir(t), "s")
	l, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	return path, func() {
		t.Helper()
		_ = l.(*net.UnixListener).SetDeadline(clock.New().Now().Add(30 * time.Second))
		c, err := l.Accept()
		if err != nil {
			t.Fatalf("the fake never became ready: %v", err)
		}
		t.Cleanup(func() { _ = c.Close() })
	}
}

// A call that fails before the module's tidepool.json was read, for any of
// the ten modes, fails as a create's does and says that support isn't
// known.
func TestSupportUnknown(t *testing.T) {
	t.Parallel()
	source := func(t *testing.T, clk clock.Clock, behavior string, vars map[string]string) *fakeRig {
		f := fake(t, clk, behavior, vars)
		f.r.decl.Module = config.ProviderModule{Source: "example.com/mod", Timeout: f.decl.Module.Timeout}
		return f
	}
	failed, keyless := source(t, nil, "fail-init", nil), source(t, nil, "ok", nil)
	keyless.r.opts.Key = nil
	n := 0
	for _, m := range providers.Modes {
		folder := folderOf(m)
		if folder == "" {
			continue
		}
		n++
		rq := volReq(m, folder+":1")
		pe := mustFail(t, failed.r, rq, providers.KindExit)
		if !pe.SupportUnknown || !pe.Degrades() || pe.ExitCode != 1 || !strings.Contains(pe.Stderr, "init failed") {
			t.Errorf("%s: %+v", m, pe)
		}
		// The catalog has no state, so it needs no key.
		if folder != folderCatalog {
			pe = mustFail(t, keyless.r, rq, providers.KindStart)
			if !pe.SupportUnknown || !pe.Degrades() || !strings.Contains(pe.Error(), "started without a state key") {
				t.Errorf("%s without a key: %+v", m, pe)
			}
		}
	}
	if calls := failed.calls(t); n != 10 || len(calls) != 10 {
		t.Errorf("%d modes made %d runs", n, len(calls))
	}

	for name, c := range map[string]struct {
		stop func(cancel func(), clk *clock.Fake)
		kind providers.Kind
	}{
		"cancelled": {func(cancel func(), _ *clock.Fake) { cancel() }, providers.KindCancelled},
		"timed out": {func(_ func(), clk *clock.Fake) { clk.Advance(time.Minute) }, providers.KindTimeout},
	} {
		clk := clock.NewFake(time.Unix(0, 0))
		p, held := holding(t)
		f := source(t, clk, "hang-init", map[string]string{"FAKE_READY": p})
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		done := make(chan error, 1)
		go func() {
			_, err := f.r.Call(ctx, volReq(providers.ModeVolumeDetach, "volume:1"))
			done <- err
		}()
		held()
		c.stop(cancel, clk)
		select {
		case err := <-done:
			if pe, ok := errors.AsType[*providers.Error](err); !ok || pe.Kind != c.kind || !pe.SupportUnknown {
				t.Errorf("%s: %+v", name, pe)
			}
		case <-clock.New().After(30 * time.Second):
			t.Fatalf("%s: the call didn't end", name)
		}
	}

	// One cancelled before it was begun.
	gone, cancel := context.WithCancel(context.Background())
	cancel()
	for m, want := range map[providers.Mode]bool{providers.ModeVolumeCreate: true, providers.ModeCreate: false} {
		_, err := failed.r.Call(gone, volReq(m, "volume:1"))
		if pe, ok := errors.AsType[*providers.Error](err); !ok || pe.Kind != providers.KindCancelled || pe.SupportUnknown != want {
			t.Errorf("%s, cancelled before: %+v", m, pe)
		}
	}

	// A refusal once the file was read is an ordinary failure; a file that
	// isn't valid says nothing.
	f := fake(t, nil, "ok", nil)
	f.r.opts.Key = nil
	if pe := mustFail(t, f.r, volReq(providers.ModeVolumeDetach, "volume:1"), providers.KindStart); pe.SupportUnknown {
		t.Errorf("listed, without a key: %+v", pe)
	}
	f.r.decl.Module.Path = bareModule(t)
	writeFile(t, filepath.Join(f.r.decl.Module.Path, ManifestFile), `{`)
	if pe := mustFail(t, f.r, volReq(providers.ModeVolumeDetach, "volume:1"), providers.KindStart); !pe.SupportUnknown {
		t.Errorf("bad manifest: %+v", pe)
	}
}

// modes answers a server's own modes and the manifest's, without running
// OpenTofu for a module.path module.
func TestModes(t *testing.T) {
	t.Parallel()
	modes := func(f *fakeRig) []providers.Mode {
		t.Helper()
		resp := must(t, f.r, providers.Request{Mode: providers.ModeModes, ProviderID: "pid"})
		var r providers.ModesResult
		if err := resp.Decode(&r); err != nil {
			t.Fatal(err)
		}
		if err := providers.CheckResult(providers.ModeModes, resp); err != nil {
			t.Error(err)
		}
		return r.Modes
	}
	own := []providers.Mode{providers.ModeCreate, providers.ModeStart, providers.ModeStop, providers.ModeDestroy, providers.ModeStatus,
		providers.ModeList, providers.ModeModes}
	// The test module lists all ten.
	f := fake(t, nil, "ok", nil)
	if got := modes(f); !slices.Equal(got, providers.Modes) {
		t.Errorf("modes = %v", got)
	}
	dir := bareModule(t)
	f.r.decl.Module.Path, f.r.decl.Module.Strict = dir, true
	if got := modes(f); !slices.Equal(got, own) {
		t.Errorf("without a manifest: modes = %v", got)
	}
	writeFile(t, filepath.Join(dir, ManifestFile), `{"modes":["volume_detach"]}`)
	if pe := mustFail(t, f.r, providers.Request{Mode: providers.ModeModes}, providers.KindStart); !strings.Contains(pe.Error(), `lists "volume_detach"`) {
		t.Errorf("bad manifest: %v", pe)
	}
	// A fetched module is read after its fetch, the only run so far. A
	// fetch that fails is a failure.
	f.r.decl.Module = config.ProviderModule{Source: "example.com/mod", Timeout: f.decl.Module.Timeout}
	if got := modes(f); !slices.Equal(got, own) {
		t.Errorf("fetched without a manifest: modes = %v", got)
	}
	if calls := f.calls(t); len(calls) != 1 || calls[0].Args[1] != "init" {
		t.Errorf("calls = %+v", calls)
	}
	f = fake(t, nil, "ok", map[string]string{"FAKE_FETCHED": testModule(t)})
	f.r.decl.Module = config.ProviderModule{Source: "example.com/mod", Timeout: f.decl.Module.Timeout}
	if got := modes(f); !slices.Contains(got, providers.ModeVolumeDetach) || len(got) != len(providers.Modes) {
		t.Errorf("fetched: modes = %v", got)
	}
	f = fake(t, nil, "fail-init", nil)
	f.r.decl.Module = config.ProviderModule{Source: "example.com/mod", Timeout: f.decl.Module.Timeout}
	_ = mustFail(t, f.r, providers.Request{Mode: providers.ModeModes}, providers.KindExit)
}

func TestManifest(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	for _, sub := range []string{folderVolume, folderSnapshot, folderCatalog} {
		if err := os.Mkdir(filepath.Join(dir, sub), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	got, err := parseManifest(dir, []byte(`{"modes":["volume-create","regions"]} `))
	if err != nil || !got[providers.ModeVolumeCreate] || !got[providers.ModeRegions] || len(got) != 2 {
		t.Errorf("manifest = %v, %v", got, err)
	}
	if got, err := parseManifest(dir, []byte(`{}`)); err != nil || len(got) != 0 {
		t.Errorf("empty = %v, %v", got, err)
	}
	for _, bad := range []string{
		``, `[]`, `{"modes":"volume-create"}`, `{"modes":[],"extra":1}`, `{"modes":[]} {}`,
		`{"modes":["create"]}`, `{"modes":["nope"]}`, `{"modes":["sizes","sizes"]}`,
	} {
		if _, err := parseManifest(dir, []byte(bad)); err == nil {
			t.Errorf("%q: no error", bad)
		}
	}
	// A folder that is a file.
	file := t.TempDir()
	writeFile(t, filepath.Join(file, folderCatalog), "")
	if _, err := parseManifest(file, []byte(`{"modes":["sizes"]}`)); err == nil {
		t.Error("catalog file: no error")
	}

	// readManifest: none, too big, and unreadable.
	if got, err := readManifest(t.TempDir(), true); err != nil || len(got) != 0 {
		t.Errorf("no manifest = %v, %v", got, err)
	}
	big := t.TempDir()
	writeFile(t, filepath.Join(big, ManifestFile), `{"modes":[]}`+strings.Repeat(" ", maxManifest))
	if _, err := readManifest(big, false); err == nil || !strings.Contains(err.Error(), "KiB") {
		t.Errorf("big manifest: %v", err)
	}
	folder := t.TempDir()
	if err := os.Mkdir(filepath.Join(folder, ManifestFile), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := readManifest(folder, false); err == nil {
		t.Error("manifest folder: no error")
	}
	locked := t.TempDir()
	writeFile(t, filepath.Join(locked, ManifestFile), `{}`)
	if err := os.Chmod(filepath.Join(locked, ManifestFile), 0o000); err != nil {
		t.Fatal(err)
	}
	if _, err := readManifest(locked, false); err == nil && os.Geteuid() != 0 {
		t.Error("unreadable manifest: no error")
	}

	if folderOf(providers.ModeCreate) != "" || folderOf(providers.ModeVolumeFromSnapshot) != folderVolume {
		t.Error("folderOf")
	}
	if !strings.Contains(optionalModes(), `"volume-from-snapshot"`) || strings.Contains(optionalModes(), `"create"`) {
		t.Errorf("optionalModes = %s", optionalModes())
	}
}

func TestLockKeys(t *testing.T) {
	t.Parallel()
	if lockKey("p", "") != "p/" || lockKey("p", folderVolume) != "p/lock:volume" {
		t.Errorf("lock keys = %q, %q", lockKey("p", ""), lockKey("p", folderVolume))
	}
}
