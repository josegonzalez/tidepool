package vms_test

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/providers"
	"github.com/josegonzalez/tidepool/internal/providers/providertest"
	"github.com/josegonzalez/tidepool/internal/quotas"
	"github.com/josegonzalez/tidepool/internal/vms"
	"github.com/josegonzalez/tidepool/internal/vms/vmstest"
)

// volEnv is an env whose Fake has volumes; noAttach makes it refuse to
// attach, detach and resize them, as the Docker example does.
func volEnv(t *testing.T, noAttach bool) *env {
	t.Helper()
	return newEnvWith(t, &providertest.Fake{Name: "fake", Volumes: true, NoAttach: noAttach})
}

// lastCreate is the Fake's last create request.
func (e *env) lastCreate() providers.Request {
	e.t.Helper()
	var last providers.Request
	for _, c := range e.fake.Calls() {
		if c.Mode == providers.ModeCreate {
			last = c
		}
	}
	return last
}

// volumes are the server's volumes, by kind.
func (e *env) volumesOf(id string) map[string]vms.Volume {
	e.t.Helper()
	list, err := e.svc.VMVolumes(e.ctx, id)
	if err != nil {
		e.t.Fatal(err)
	}
	out := map[string]vms.Volume{}
	for _, v := range list {
		out[v.Kind] = v
	}
	return out
}

// terminated terminates the server and runs the job.
func (e *env) terminated(id string) {
	e.t.Helper()
	_, job, err := e.svc.Terminate(e.ctx, id)
	if err != nil {
		e.t.Fatal(err)
	}
	e.runOK(job)
	e.wantState(id, vms.StateTerminated)
}

func TestCreateMakesVolumes(t *testing.T) {
	t.Parallel()
	e := volEnv(t, false)
	e.fake.SetVolumeMonthlyCents(500)
	v, job := e.create(vms.CreateRequest{})
	e.runOK(job)
	p := e.plan(v.ID)
	if p.Steps[0] != vms.StepMounts || !slices.Equal(p.Volumes, []vms.PlanVolume{{Kind: "home", MountPath: "/home/ada"},
		{Kind: "data", MountPath: "/workspace"}}) {
		t.Errorf("plan = %+v", p)
	}
	if err := e.Bootstrap(v.ID); err != nil {
		t.Fatal(err)
	}
	vols := e.volumesOf(v.ID)
	home, data := vols[vms.VolumeHome], vols[vms.VolumeData]
	if home.State != vms.VolumeAttached || home.SizeBytes != 20<<30 || home.ProviderVolumeID == "" || home.VMName != "" {
		t.Errorf("home = %+v", home)
	}
	if data.State != vms.VolumeAttached || data.SizeBytes != 50<<30 || data.VMName != v.Name || !data.Cost.Known || data.Cost.MonthlyCents != 500 {
		t.Errorf("data = %+v", data)
	}
	req := e.lastCreate()
	want := []providers.Volume{
		{ID: home.ProviderVolumeID, Kind: "home", SizeBytes: 20 << 30, MountPath: "/home/ada"},
		{ID: data.ProviderVolumeID, Kind: "data", SizeBytes: 50 << 30, MountPath: "/workspace"},
	}
	if !slices.Equal(req.Volumes, want) {
		t.Errorf("create volumes = %+v", req.Volumes)
	}
	if fv, _ := e.fake.Volume(data.ProviderVolumeID); fv.Instance != req.VM.ID && fv.Instance == "" {
		t.Errorf("fake volume = %+v", fv)
	}
	if d, actor := e.lastAudit(data.ID, "volume.create"); d["provider_volume_id"] != data.ProviderVolumeID || actor != "system" {
		t.Errorf("audit = %v %s", d, actor)
	}
	if home, err := e.svc.HomeOf(e.ctx, v.ID); err != nil || home.Mode != vms.HomeVolume {
		t.Errorf("home = %+v, %v", home, err)
	}
	if log := e.eventLog(v.ID); !strings.Contains(log, "home volume v-") || !strings.Contains(log, "data volume v-") {
		t.Errorf("events = %s", log)
	}
	// Storage counts both, and their cost counts in the month's.
	st, err := e.Quotas.Status(e.ctx, vmstest.Ada)
	if err != nil || st.Usage.StorageBytes != 70<<30 || !st.Usage.CostKnown {
		t.Errorf("status = %+v, %v", st.Usage, err)
	}
	if list, err := e.svc.Volumes(e.ctx, vmstest.Ada); err != nil || len(list) != 2 || list[0].Kind != vms.VolumeHome {
		t.Errorf("volumes = %+v, %v", list, err)
	}
	if got, err := e.svc.GetVolume(e.ctx, data.ID); err != nil || got.AttachedVMName != v.Name {
		t.Errorf("volume = %+v, %v", got, err)
	}
	if _, err := e.svc.GetVolume(e.ctx, "nope"); !errors.Is(err, vms.ErrVolumeNotFound) {
		t.Errorf("missing volume = %v", err)
	}
}

func TestRecreateReattachesVolumes(t *testing.T) {
	t.Parallel()
	e := volEnv(t, false)
	v, job := e.create(vms.CreateRequest{Name: "keep", DataSize: 80 << 30})
	e.runOK(job)
	first := e.volumesOf(v.ID)
	if first[vms.VolumeData].SizeBytes != 80<<30 {
		t.Errorf("data = %+v", first[vms.VolumeData])
	}
	e.terminated(v.ID)
	// Terminate detached both and kept them.
	if n := e.count(`SELECT count(*) FROM volumes WHERE state = 'available' AND attached_vm_id IS NULL AND last_detached_at IS NOT NULL`); n != 2 {
		t.Errorf("%d volumes available", n)
	}
	detaches := 0
	for _, c := range e.fake.Calls() {
		if c.Mode == providers.ModeVolumeDetach {
			detaches++
		}
	}
	if detaches != 2 {
		t.Errorf("%d detaches", detaches)
	}
	if d, _ := e.lastAudit(first[vms.VolumeHome].ID, "volume.detach"); d["reason"] != "terminate" {
		t.Errorf("audit = %v", d)
	}
	// The recreate's estimate gives the volumes a new rate.
	e.fake.SetVolumeMonthlyCents(700)
	v2, job := e.create(vms.CreateRequest{Name: "keep"})
	e.runOK(job)
	second := e.volumesOf(v2.ID)
	if c := second[vms.VolumeData].Cost; !c.Known || c.MonthlyCents != 700 {
		t.Errorf("data cost = %+v", c)
	}
	for _, k := range []string{vms.VolumeHome, vms.VolumeData} {
		if second[k].ID != first[k].ID || second[k].State != vms.VolumeAttached {
			t.Errorf("%s = %+v, want %s again", k, second[k], first[k].ID)
		}
	}
	if second[vms.VolumeData].SizeBytes != 80<<30 {
		t.Errorf("the reattached data volume = %+v", second[vms.VolumeData])
	}
	if d, _ := e.lastAudit(first[vms.VolumeData].ID, "volume.attach"); d["vm"] != v2.ID {
		t.Errorf("audit = %v", d)
	}
	if !strings.Contains(e.eventLog(v2.ID), "data volume (80G) is reattached") {
		t.Errorf("events = %s", e.eventLog(v2.ID))
	}
	// Another name gets a data volume of its own, and the home is taken.
	v3, job := e.create(vms.CreateRequest{Name: "other"})
	e.runOK(job)
	third := e.volumesOf(v3.ID)
	if third[vms.VolumeData].ID == first[vms.VolumeData].ID || len(third) != 1 {
		t.Errorf("other's volumes = %+v", third)
	}
}

func TestSecondServerGetsAFreshHome(t *testing.T) {
	t.Parallel()
	e := volEnv(t, false)
	first := e.running()
	v, job := e.create(vms.CreateRequest{Name: "second"})
	e.runOK(job)
	home, err := e.svc.HomeOf(e.ctx, v.ID)
	if err != nil || home.Mode != vms.HomeFresh || home.HolderID != first.ID || home.HolderName != first.Name {
		t.Fatalf("home = %+v, %v", home, err)
	}
	req := e.lastCreate()
	if len(req.Volumes) != 2 || req.Volumes[1] != (providers.Volume{Kind: "home", SizeBytes: 20 << 30, MountPath: "/home/ada"}) {
		t.Errorf("create volumes = %+v", req.Volumes)
	}
	if !strings.Contains(e.eventLog(v.ID), "a fresh home: your home volume is on "+first.Name) {
		t.Errorf("events = %s", e.eventLog(v.ID))
	}
	if p := e.plan(v.ID); len(p.Volumes) != 2 || p.Volumes[1].Kind != "home" {
		t.Errorf("plan volumes = %+v", p.Volumes)
	}
	// The fresh home isn't a volume: storage counts the first server's
	// two volumes and the second's data.
	if st, _ := e.Quotas.Status(e.ctx, vmstest.Ada); st.Usage.StorageBytes != 120<<30 {
		t.Errorf("storage = %d", st.Usage.StorageBytes)
	}
}

func TestSecondServerRefused(t *testing.T) {
	t.Parallel()
	e := volEnv(t, false)
	e.template("strict", `{"provider": "fake", "image": "img", "regions": ["local"], "home": {"second_server": "refuse"}}`)
	first, job := e.create(vms.CreateRequest{Template: "strict", Name: "one"})
	e.runOK(job)
	_, _, err := e.svc.Create(e.ctx, e.ada, vms.CreateRequest{Template: "strict", Name: "two"})
	var ue *vms.VolumeInUseError
	if !errors.As(err, &ue) || ue.Kind != vms.VolumeHome || ue.VMID != first.ID || !strings.Contains(ue.Message(), "one") {
		t.Fatalf("err = %v", err)
	}
	if !strings.Contains(err.Error(), "home volume is attached to your server one") {
		t.Errorf("message = %v", err)
	}
	// A failed server holds its volumes until its cleanup destroys its
	// instance.
	if _, err := e.st.DB().Exec(`UPDATE vms SET state = 'failed' WHERE id = ?`, first.ID); err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.svc.Create(e.ctx, e.ada, vms.CreateRequest{Template: "strict", Name: "two"}); !errors.As(err, &ue) {
		t.Fatalf("err = %v", err)
	}
	e.runOK(e.enqueue(vms.KindCleanup, first.ID))
	if _, _, err := e.svc.Create(e.ctx, e.ada, vms.CreateRequest{Template: "strict", Name: "two"}); err != nil {
		t.Fatalf("after the cleanup: %v", err)
	}
}

func TestDataVolumeInUse(t *testing.T) {
	t.Parallel()
	e := volEnv(t, false)
	a, job := e.create(vms.CreateRequest{Name: "a"})
	e.runOK(job)
	data := e.volumesOf(a.ID)[vms.VolumeData]
	e.terminated(a.ID)
	b := e.stopped()
	if _, err := e.svc.DetachVolume(e.ctx, e.volumesOf(b.ID)[vms.VolumeData].ID); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.AttachVolume(e.ctx, data.ID, b.ID); err != nil {
		t.Fatal(err)
	}
	_, _, err := e.svc.Create(e.ctx, e.ada, vms.CreateRequest{Name: "a"})
	var ue *vms.VolumeInUseError
	if !errors.As(err, &ue) || ue.Kind != vms.VolumeData || ue.VMID != b.ID || !strings.Contains(ue.Message(), "data volume") {
		t.Fatalf("err = %v", err)
	}
}

func TestCreateDataSize(t *testing.T) {
	t.Parallel()
	e := volEnv(t, false)
	for _, size := range []int64{1 << 30, vms.MaxVolumeSize + 1} {
		_, _, err := e.svc.Create(e.ctx, e.ada, vms.CreateRequest{DataSize: size})
		var ie *vms.InvalidError
		if !errors.As(err, &ie) || ie.Field != "data_size" {
			t.Errorf("%d: err = %v", size, err)
		}
	}
}

func TestStorageQuotaCountsVolumes(t *testing.T) {
	t.Parallel()
	e := volEnv(t, false)
	(*e.cfg).Quotas.Storage = config.SizeQuota{Limit: 100 << 30, Action: "block"}
	e.running()
	// A second create adds a 50G data volume to the 70G: past 100G.
	_, _, err := e.svc.Create(e.ctx, e.ada, vms.CreateRequest{Name: "two"})
	var qe *quotas.ExceededError
	if !errors.As(err, &qe) || qe.Quota.Name != quotas.Storage || qe.Used != 70<<30 {
		t.Fatalf("err = %v", err)
	}
	// Growing past it is refused too.
	data := e.svc
	vols, _ := data.Volumes(e.ctx, vmstest.Ada)
	if _, err := e.svc.GrowVolume(e.ctx, vols[1].ID, 90<<30); !errors.As(err, &qe) {
		t.Errorf("grow = %v", err)
	}
	if got, _ := e.svc.GetVolume(e.ctx, vols[1].ID); got.State != vms.VolumeAttached {
		t.Errorf("after a refused grow: %+v", got)
	}
}

func TestVolumeChanges(t *testing.T) {
	t.Parallel()
	e := volEnv(t, false)
	e.fake.SetVolumeMonthlyCents(100)
	a := e.stopped()
	data := e.volumesOf(a.ID)[vms.VolumeData]
	home := e.volumesOf(a.ID)[vms.VolumeHome]
	if _, err := e.svc.DetachVolume(e.ctx, home.ID); !errors.Is(err, vms.ErrVolumeState) {
		t.Errorf("detach a home = %v", err)
	}
	got, err := e.svc.DetachVolume(e.ctx, data.ID)
	if err != nil || got.State != vms.VolumeAvailable || got.AttachedVMID != "" || got.LastDetachedAt.IsZero() {
		t.Fatalf("detach = %+v, %v", got, err)
	}
	if fv, _ := e.fake.Volume(data.ProviderVolumeID); fv.Instance != "" {
		t.Errorf("fake = %+v", fv)
	}
	if d, _ := e.lastAudit(data.ID, "volume.detach"); d["reason"] != "user" {
		t.Errorf("audit = %v", d)
	}
	if _, err := e.svc.DetachVolume(e.ctx, data.ID); !errors.Is(err, vms.ErrVolumeState) {
		t.Errorf("detach again = %v", err)
	}
	// A running server can't take it, a server elsewhere neither.
	run := e.running()
	if _, err := e.svc.AttachVolume(e.ctx, data.ID, run.ID); !errors.Is(err, vms.ErrVolumeState) {
		t.Errorf("attach to running = %v", err)
	}
	if _, err := e.svc.AttachVolume(e.ctx, data.ID, "nope"); !errors.Is(err, vms.ErrNotFound) {
		t.Errorf("attach to missing = %v", err)
	}
	if _, err := e.svc.AttachVolume(e.ctx, data.ID, a.ID); err != nil {
		t.Fatalf("attach back = %v", err)
	}
	b := e.stopped()
	if _, err := e.svc.AttachVolume(e.ctx, data.ID, b.ID); !errors.Is(err, vms.ErrVolumeState) {
		t.Errorf("attach an attached volume = %v", err)
	}
	if _, err := e.svc.DetachVolume(e.ctx, data.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.AttachVolume(e.ctx, data.ID, b.ID); !errors.Is(err, vms.ErrVolumeState) {
		t.Errorf("attach to a server with a data volume = %v", err)
	}
	// Growing records the size and the new rate, closing the old one's
	// period.
	e.clock.Advance(time.Hour)
	e.fake.SetVolumeMonthlyCents(200)
	if _, err := e.svc.GrowVolume(e.ctx, data.ID, 40<<30); err == nil {
		t.Error("shrank")
	}
	g, err := e.svc.GrowVolume(e.ctx, data.ID, 60<<30)
	if err != nil || g.SizeBytes != 60<<30 || g.State != vms.VolumeAvailable || g.Cost.MonthlyCents != 200 {
		t.Fatalf("grow = %+v, %v", g, err)
	}
	if d, _ := e.lastAudit(data.ID, "volume.resize"); d["to"] != "60G" {
		t.Errorf("audit = %v", d)
	}
	if n := e.count(`SELECT count(*) FROM cost_ledger WHERE volume_id = ?`, data.ID); n != 1 {
		t.Errorf("%d ledger rows", n)
	}
	// A failed provider call leaves the volume as it was, with the error.
	e.fake.FailNext(providers.ModeVolumeResize, errors.New("boom"))
	if _, err := e.svc.GrowVolume(e.ctx, data.ID, 70<<30); err == nil {
		t.Error("a failed resize succeeded")
	}
	if got, _ := e.svc.GetVolume(e.ctx, data.ID); got.State != vms.VolumeAvailable || !strings.Contains(got.Error, "volume-resize") {
		t.Errorf("after a failure: %+v", got)
	}
}

func TestVolumeChangesUnsupported(t *testing.T) {
	t.Parallel()
	e := volEnv(t, true)
	a := e.stopped()
	data := e.volumesOf(a.ID)[vms.VolumeData]
	if _, err := e.svc.DetachVolume(e.ctx, data.ID); !errors.Is(err, vms.ErrVolumeUnsupported) {
		t.Errorf("detach = %v", err)
	}
	if _, err := e.svc.GrowVolume(e.ctx, data.ID, 60<<30); !errors.Is(err, vms.ErrVolumeUnsupported) {
		t.Errorf("grow = %v", err)
	}
	if got, _ := e.svc.GetVolume(e.ctx, data.ID); got.State != vms.VolumeAttached || got.SizeBytes != 50<<30 || got.Error != "" {
		t.Errorf("volume = %+v", got)
	}
	// Terminate goes on without a detach; the instance takes it along.
	e.terminated(a.ID)
	if got, _ := e.svc.GetVolume(e.ctx, data.ID); got.State != vms.VolumeAvailable {
		t.Errorf("after terminate = %+v", got)
	}
}

func TestProviderWithoutVolumes(t *testing.T) {
	t.Parallel()
	e := newEnvWith(t, &providertest.Fake{Name: "fake"})
	v := e.running()
	if vols := e.volumesOf(v.ID); len(vols) != 0 {
		t.Errorf("volumes = %+v", vols)
	}
	if n := e.count(`SELECT count(*) FROM volumes`); n != 0 {
		t.Errorf("%d volume rows", n)
	}
	if !strings.Contains(e.eventLog(v.ID), "the provider has no volumes") {
		t.Errorf("events = %s", e.eventLog(v.ID))
	}
	if len(e.lastCreate().Volumes) != 0 {
		t.Errorf("create volumes = %+v", e.lastCreate().Volumes)
	}
	// Later creates know it and don't ask.
	before := len(e.fake.Calls())
	e.running()
	for _, c := range e.fake.Calls()[before:] {
		if c.Mode == providers.ModeVolumeCreate {
			t.Error("asked for a volume again")
		}
	}
}

func TestRecoverVolumes(t *testing.T) {
	t.Parallel()
	e := volEnv(t, false)
	v := e.running()
	data := e.volumesOf(v.ID)[vms.VolumeData]
	if _, err := e.st.DB().Exec(`UPDATE volumes SET state = 'resizing' WHERE id = ?`, data.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.GrowVolume(e.ctx, data.ID, 60<<30); !errors.Is(err, vms.ErrVolumeState) {
		t.Errorf("grow while busy = %v", err)
	}
	if err := e.svc.RecoverVolumes(e.ctx); err != nil {
		t.Fatal(err)
	}
	if got, _ := e.svc.GetVolume(e.ctx, data.ID); got.State != vms.VolumeAttached || !strings.Contains(got.Error, "interrupted") {
		t.Errorf("recovered = %+v", got)
	}
}

func TestPoolClaimAttachesVolumes(t *testing.T) {
	t.Parallel()
	e := volEnv(t, false)
	tpl := e.warm(`{"mode": "fixed", "size": 1}`)
	e.fill(tpl.ID)
	e.beatPool(tpl.ID)
	v, job, err := e.svc.Create(e.ctx, e.ada, vms.CreateRequest{Template: "warm", Name: "quick"})
	if err != nil || v.Pool != vms.PoolClaimed {
		t.Fatalf("claim %+v, %v", v, err)
	}
	e.runOK(job)
	vols := e.volumesOf(v.ID)
	if len(vols) != 2 {
		t.Fatalf("volumes = %+v", vols)
	}
	for _, vol := range vols {
		fv, _ := e.fake.Volume(vol.ProviderVolumeID)
		if fv.Instance != v.InstanceID {
			t.Errorf("%s isn't attached to %s: %+v", vol.Kind, v.InstanceID, fv)
		}
	}
	if p := e.plan(v.ID); len(p.Volumes) != 2 || p.Steps[0] != vms.StepMounts {
		t.Errorf("plan = %+v", p)
	}
}

func TestPoolClaimReprovisionsWithoutAttach(t *testing.T) {
	t.Parallel()
	e := volEnv(t, true)
	tpl := e.warm(`{"mode": "fixed", "size": 1}`)
	pooled := e.fill(tpl.ID)[0]
	e.beatPool(tpl.ID)
	v, job, err := e.svc.Create(e.ctx, e.ada, vms.CreateRequest{Template: "warm", Name: "quick"})
	if err != nil || v.ID != pooled.ID {
		t.Fatalf("claim %+v, %v", v, err)
	}
	e.runOK(job)
	e.wantState(v.ID, vms.StateProvisioning)
	if !strings.Contains(e.eventLog(v.ID), "can't attach volumes to a running server") {
		t.Errorf("events = %s", e.eventLog(v.ID))
	}
	e.RunAll()
	got, _ := e.svc.Get(e.ctx, v.ID)
	if got.InstanceID == pooled.InstanceID || got.InstanceID == "" || got.State != vms.StateBootstrapping {
		t.Fatalf("reprovisioned = %+v", got)
	}
	if req := e.lastCreate(); req.VM.ID != v.ID || len(req.Volumes) != 2 {
		t.Errorf("create = %+v", req)
	}
	// From now creates of the template provision fresh, and the pool
	// doesn't fill.
	e.refill()
	e.beatPool(tpl.ID)
	v2, _, err := e.svc.Create(e.ctx, e.ada, vms.CreateRequest{Template: "warm", Name: "slow"})
	if err != nil || v2.Pool == vms.PoolClaimed {
		t.Errorf("second create %+v, %v", v2, err)
	}
}
