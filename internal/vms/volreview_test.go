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
	"github.com/josegonzalez/tidepool/internal/vms"
	"github.com/josegonzalez/tidepool/internal/vms/vmstest"
)

// coldRestart replaces the env's providers and service with new ones on
// the same database, as a restarted control server has: nothing learned
// in memory survives.
func (e *env) coldRestart() {
	e.t.Helper()
	conf := func() *config.Config { return e.Config }
	p := providers.Provider(e.fake)
	e.Providers = providers.New(providers.Options{Store: e.st, Recorder: e.Recorder, Config: conf, Clock: e.clock,
		New: func(config.Provider) (providers.Provider, error) { return p, nil }})
	e.queue = jobs.New(e.st, jobs.Options{Clock: e.clock})
	svc, err := vms.New(e.t.Context(), vms.Options{Store: e.st, Recorder: e.Recorder, Feed: e.Feed, Queue: e.queue,
		Providers: e.Providers, Templates: e.tpls, Enroll: e.enroll, Quotas: e.Quotas, Config: conf,
		SSHCAKey: e.PKI.SSHCAPublicKey, Clock: e.clock})
	if err != nil {
		e.t.Fatal(err)
	}
	e.svc = svc
}

// asked reports whether the fake got a call of mode since call number
// from.
func (e *env) asked(from int, mode providers.Mode) bool {
	for _, c := range e.fake.Calls()[from:] {
		if c.Mode == mode {
			return true
		}
	}
	return false
}

// TestColdStartWithoutVolumes: a provider without volumes, never asked
// before, has a create's volumes counted against the storage quota until
// a create asks it, and what it answers outlives a restart until it is
// asked again a day later.
func TestColdStartWithoutVolumes(t *testing.T) {
	t.Parallel()
	e := newEnvWith(t, &providertest.Fake{Name: "fake"})
	(*e.cfg).Quotas.Storage = config.SizeQuota{Limit: 50 << 30, Action: "block"}
	if _, _, err := e.svc.Create(e.ctx, e.ada, vms.CreateRequest{}); !isQuota(err) {
		t.Fatalf("create on a cold start = %v", err)
	}
	// Within the quota, the create asks, and learns.
	(*e.cfg).Quotas.Storage = config.SizeQuota{Limit: config.Unlimited, Action: "block"}
	v := e.running()
	if n := e.count(`SELECT count(*) FROM volumes`); n != 0 {
		t.Errorf("%d volume rows for %s", n, v.Name)
	}
	if n := e.count(`SELECT count(*) FROM provider_volume_modes WHERE provider = 'fake' AND mode = 'volume-create' AND supported = 0`); n != 1 {
		t.Fatalf("learned %d modes", n)
	}
	// A restart remembers it: the storage quota doesn't refuse, and the
	// provider isn't asked.
	e.coldRestart()
	(*e.cfg).Quotas.Storage = config.SizeQuota{Limit: 1 << 30, Action: "block"}
	before := len(e.fake.Calls())
	e.running()
	if e.asked(before, providers.ModeVolumeCreate) {
		t.Error("asked for a volume after the restart")
	}
	if n := e.count(`SELECT count(*) FROM volumes`); n != 0 {
		t.Errorf("%d volume rows", n)
	}
	// A day later it is asked again.
	e.clock.Advance(25 * time.Hour)
	(*e.cfg).Quotas.Storage = config.SizeQuota{Limit: config.Unlimited, Action: "block"}
	before = len(e.fake.Calls())
	e.running()
	if !e.asked(before, providers.ModeVolumeCreate) {
		t.Error("didn't ask again after a day")
	}
	// The answer isn't an error in the progress log.
	if log := e.eventLog(v.ID); strings.Contains(log, "unsupported") {
		t.Errorf("events = %s", log)
	}
}

// TestCapabilityFaults: a capability that can't be read fails the
// create, and one that can't be written is logged.
func TestCapabilityFaults(t *testing.T) {
	t.Parallel()
	e := newEnvWith(t, &providertest.Fake{Name: "fake"})
	e.exec(`ALTER TABLE provider_volume_modes RENAME TO away`)
	if _, _, err := e.svc.Create(e.ctx, e.ada, vms.CreateRequest{}); err == nil {
		t.Error("created without reading the provider's modes")
	}
	if err := e.svc.Refill(e.ctx); err != nil {
		t.Errorf("refill without pools = %v", err)
	}
	e.exec(`ALTER TABLE away RENAME TO provider_volume_modes`)
	v, job := e.create(vms.CreateRequest{})
	drop := e.fault("INSERT ON provider_volume_modes", "")
	e.runOK(job)
	drop()
	if !strings.Contains(e.Logs.String(), "recording a provider's volume mode") {
		t.Errorf("logs = %s", e.Logs.String())
	}
	e.wantState(v.ID, vms.StateBootstrapping)
}

// TestRefillAfterRestartWithoutAttach: a provider that can't attach to a
// running server isn't filled after a restart either.
func TestRefillAfterRestartWithoutAttach(t *testing.T) {
	t.Parallel()
	e := volEnv(t, true)
	tpl := e.warm(`{"mode": "fixed", "size": 1}`)
	e.fill(tpl.ID)
	e.beatPool(tpl.ID)
	_, job, err := e.svc.Create(e.ctx, e.ada, vms.CreateRequest{Template: "warm", Name: "quick"})
	if err != nil {
		t.Fatal(err)
	}
	e.runOK(job)
	e.RunAll()
	e.coldRestart()
	e.refill()
	if live := e.live(tpl.ID); len(live) != 0 {
		t.Errorf("pool after the restart = %+v", live)
	}
}

// TestConcurrentGrowsKeepTheQuota: a grow at the provider counts its new
// size, so a second grow, or a create, can't pass the storage quota with
// it; a failed grow gives the room back.
func TestConcurrentGrowsKeepTheQuota(t *testing.T) {
	t.Parallel()
	e := volEnv(t, false)
	a, b := e.running(), e.running()
	da, db := e.volumesOf(a.ID)[vms.VolumeData], e.volumesOf(b.ID)[vms.VolumeData]
	// 20G home and two 50G data volumes.
	(*e.cfg).Quotas.Storage = config.SizeQuota{Limit: 160 << 30, Action: "block"}
	h := e.fake.HangNext()
	done := make(chan error, 1)
	go func() {
		_, err := e.svc.GrowVolume(e.ctx, da.ID, 85<<30)
		done <- err
	}()
	<-h.Started
	if st, _ := e.Quotas.Status(e.ctx, vmstest.Ada); st.Usage.StorageBytes != 155<<30 {
		t.Errorf("storage during the grow = %d", st.Usage.StorageBytes)
	}
	if _, err := e.svc.GrowVolume(e.ctx, db.ID, 85<<30); !isQuota(err) {
		t.Errorf("second grow = %v", err)
	}
	if _, _, err := e.svc.Create(e.ctx, e.ada, vms.CreateRequest{Name: "more"}); !isQuota(err) {
		t.Errorf("create during the grow = %v", err)
	}
	h.Release()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if got, _ := e.svc.GetVolume(e.ctx, da.ID); got.SizeBytes != 85<<30 || got.State != vms.VolumeAttached {
		t.Errorf("grown = %+v", got)
	}
	// A grow the provider fails gives its room back.
	(*e.cfg).Quotas.Storage = config.SizeQuota{Limit: config.Unlimited, Action: "block"}
	e.fake.FailNext(providers.ModeVolumeResize, errors.New("boom"))
	if _, err := e.svc.GrowVolume(e.ctx, db.ID, 90<<30); err == nil {
		t.Fatal("the failed grow succeeded")
	}
	if st, _ := e.Quotas.Status(e.ctx, vmstest.Ada); st.Usage.StorageBytes != 155<<30 {
		t.Errorf("storage after a failed grow = %d", st.Usage.StorageBytes)
	}
}

func isQuota(err error) bool {
	return err != nil && strings.Contains(err.Error(), "storage quota")
}

// detachedData returns a stopped server's data volume, detached.
func (e *env) detachedData() (vms.VM, vms.Volume) {
	e.t.Helper()
	s := e.stopped()
	vol, err := e.svc.DetachVolume(e.ctx, e.volumesOf(s.ID)[vms.VolumeData].ID)
	if err != nil {
		e.t.Fatal(err)
	}
	return s, vol
}

// TestVolumeChangesHoldWhatTheyChange covers a change at the provider
// meeting another: two attaches to one server, a create reusing a volume
// being attached or grown, and a terminate during an attach.
func TestVolumeChangesHoldWhatTheyChange(t *testing.T) {
	t.Parallel()
	e := volEnv(t, false)
	a, da := e.detachedData()
	_, db := e.detachedData()
	c, _ := e.detachedData()
	e.terminated(a.ID)

	// Two attaches to one server: the second finds it taken.
	h := e.fake.HangNext()
	done := make(chan error, 1)
	go func() {
		_, err := e.svc.AttachVolume(e.ctx, da.ID, c.ID)
		done <- err
	}()
	<-h.Started
	var se *vms.VolumeStateError
	if _, err := e.svc.AttachVolume(e.ctx, db.ID, c.ID); !errors.As(err, &se) || !strings.Contains(se.Problem, "has a data volume") {
		t.Errorf("second attach = %v", err)
	}
	// A create of the attaching volume's name finds it held by c.
	var ue *vms.VolumeInUseError
	if _, _, err := e.svc.Create(e.ctx, e.ada, vms.CreateRequest{Name: a.Name}); !errors.As(err, &ue) || ue.VMID != c.ID {
		t.Errorf("create reusing an attaching volume = %v", err)
	}
	h.Release()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if got, _ := e.svc.GetVolume(e.ctx, da.ID); got.State != vms.VolumeAttached || got.AttachedVMID != c.ID {
		t.Errorf("attached = %+v", got)
	}
	if _, err := e.svc.DetachVolume(e.ctx, da.ID); err != nil {
		t.Fatal(err)
	}

	// A create reusing a volume being grown is refused.
	h = e.fake.HangNext()
	go func() {
		_, err := e.svc.GrowVolume(e.ctx, da.ID, 60<<30)
		done <- err
	}()
	<-h.Started
	if _, _, err := e.svc.Create(e.ctx, e.ada, vms.CreateRequest{Name: a.Name}); !errors.As(err, &ue) || ue.Change != vms.VolumeResizing ||
		!strings.Contains(ue.Message(), "resizing") {
		t.Errorf("create reusing a growing volume = %v", err)
	}
	h.Release()
	if err := <-done; err != nil {
		t.Fatal(err)
	}

	// A terminate during an attach waits for the provider's call, which
	// holds the volume, and then releases it: it isn't left attached to
	// the terminated server.
	h = e.fake.HangNext()
	go func() {
		_, err := e.svc.AttachVolume(e.ctx, da.ID, c.ID)
		done <- err
	}()
	<-h.Started
	_, tjob, err := e.svc.Terminate(e.ctx, c.ID)
	if err != nil {
		t.Fatal(err)
	}
	terminated := make(chan error, 1)
	go func() { terminated <- e.run(tjob) }()
	h.Release()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if err := <-terminated; err != nil {
		t.Fatal(err)
	}
	e.wantState(c.ID, vms.StateTerminated)
	if got, _ := e.svc.GetVolume(e.ctx, da.ID); got.State != vms.VolumeAvailable || got.AttachedVMID != "" {
		t.Errorf("after the attach = %+v", got)
	}
	// An attach whose volume was released before it recorded the outcome
	// leaves it free.
	d, _ := e.detachedData()
	h = e.fake.HangNext()
	go func() {
		_, err := e.svc.AttachVolume(e.ctx, da.ID, d.ID)
		done <- err
	}()
	<-h.Started
	e.exec(`UPDATE volumes SET attached_vm_id = NULL WHERE id = ?`, da.ID)
	h.Release()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if got, _ := e.svc.GetVolume(e.ctx, da.ID); got.State != vms.VolumeAvailable || got.AttachedVMID != "" {
		t.Errorf("after a released attach = %+v", got)
	}
}

// TestFailedChangesGiveBack: an attach the provider fails frees the
// server, and a detach whose volume was released isn't audited twice.
func TestFailedChangesGiveBack(t *testing.T) {
	t.Parallel()
	e := volEnv(t, false)
	_, da := e.detachedData()
	c, _ := e.detachedData()
	e.fake.FailNext(providers.ModeVolumeAttach, errors.New("boom"))
	if _, err := e.svc.AttachVolume(e.ctx, da.ID, c.ID); err == nil {
		t.Fatal("the failed attach succeeded")
	}
	if got, _ := e.svc.GetVolume(e.ctx, da.ID); got.State != vms.VolumeAvailable || got.AttachedVMID != "" || got.Error == "" {
		t.Errorf("after a failed attach = %+v", got)
	}
	if _, err := e.svc.AttachVolume(e.ctx, da.ID, c.ID); err != nil {
		t.Fatal(err)
	}
	h := e.fake.HangOn(providers.ModeVolumeDetach)
	done := make(chan error, 1)
	go func() {
		_, err := e.svc.DetachVolume(e.ctx, da.ID)
		done <- err
	}()
	<-h.Started
	// A detach whose volume a terminate released during the call isn't
	// audited again.
	e.exec(`UPDATE volumes SET attached_vm_id = NULL WHERE id = ?`, da.ID)
	h.Release()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if n := e.count(`SELECT count(*) FROM audit_events WHERE action = 'volume.detach' AND target_id = ?`, da.ID); n != 1 {
		t.Errorf("%d detaches audited", n)
	}
}

// TestFailedCreateDropsUnmadeVolumes: of a failed create's volumes the
// provider never reported making, one never asked for is dropped, and
// one whose volume-create was called is kept as lost, without counting
// against storage or being used again.
func TestFailedCreateDropsUnmadeVolumes(t *testing.T) {
	t.Parallel()
	e := volEnv(t, false)
	v, job := e.create(vms.CreateRequest{})
	// The home's volume-create times out: the provider may have made it.
	h := e.fake.HangNext()
	job.Attempts = job.MaxAttempts
	ran := make(chan error, 1)
	go func() { ran <- e.svc.RunJob(e.t.Context(), job) }()
	<-h.Started
	h.Expire()
	if err := <-ran; err == nil {
		t.Fatal("the create succeeded")
	}
	e.wantState(v.ID, vms.StateFailed)
	e.exec(`UPDATE jobs SET state = 'failed' WHERE id = ?`, job.ID)
	e.runOK(e.jobsOf(v.ID, vms.KindCleanup)[0])
	list, err := e.svc.Volumes(e.ctx, vmstest.Ada)
	if err != nil || len(list) != 1 || list[0].Kind != vms.VolumeHome || list[0].State != vms.VolumeLost ||
		list[0].Error != vms.ErrorVolumeLost || list[0].AttachedVMID != "" {
		t.Fatalf("volumes = %+v, %v", list, err)
	}
	log := e.eventLog(v.ID)
	if !strings.Contains(log, "data volume was never made") || !strings.Contains(log, "kept as lost") {
		t.Errorf("events = %s", log)
	}
	if st, _ := e.Quotas.Status(e.ctx, vmstest.Ada); st.Usage.StorageBytes != 0 {
		t.Errorf("storage = %d", st.Usage.StorageBytes)
	}
	// The next create makes a new home.
	w := e.running()
	if home := e.volumesOf(w.ID)[vms.VolumeHome]; home.ID == list[0].ID || home.ProviderVolumeID == "" {
		t.Errorf("new home = %+v", home)
	}
	if n := e.count(`SELECT count(*) FROM volumes WHERE state = 'lost'`); n != 1 {
		t.Errorf("%d lost volumes", n)
	}
}

// TestDefiniteVolumeFailureIsDropped: when the provider says that a
// failed volume-create made nothing, the failed create's volume is
// dropped, not lost, and its name stays unambiguous for the CLI. One
// called before with no answer stays lost after a later definite
// failure.
func TestDefiniteVolumeFailureIsDropped(t *testing.T) {
	t.Parallel()
	e := volEnv(t, false)
	v, job := e.create(vms.CreateRequest{Name: "quota"})
	e.fake.FailNext(providers.ModeVolumeCreate, madeNothing(providers.ModeVolumeCreate))
	job.Attempts = job.MaxAttempts
	if err := e.svc.RunJob(e.t.Context(), job); err == nil {
		t.Fatal("the create succeeded")
	}
	e.exec(`UPDATE jobs SET state = 'failed' WHERE id = ?`, job.ID)
	e.runOK(e.jobsOf(v.ID, vms.KindCleanup)[0])
	if n := e.count(`SELECT count(*) FROM volumes`); n != 0 {
		t.Errorf("%d volume rows after a definite failure", n)
	}
	// A timeout, then a definite failure on the retry: still lost.
	w, wjob := e.create(vms.CreateRequest{Name: "again"})
	h := e.fake.HangNext()
	ran := make(chan error, 1)
	go func() { ran <- e.svc.RunJob(e.t.Context(), wjob) }()
	<-h.Started
	h.Expire()
	if err := <-ran; err == nil {
		t.Fatal("the timed-out create succeeded")
	}
	e.fake.FailNext(providers.ModeVolumeCreate, madeNothing(providers.ModeVolumeCreate))
	wjob.Attempts = wjob.MaxAttempts
	if err := e.svc.RunJob(e.t.Context(), wjob); err == nil {
		t.Fatal("the create succeeded")
	}
	e.exec(`UPDATE jobs SET state = 'failed' WHERE id = ?`, wjob.ID)
	e.runOK(e.jobsOf(w.ID, vms.KindCleanup)[0])
	if n := e.count(`SELECT count(*) FROM volumes WHERE state = 'lost'`); n != 1 {
		t.Errorf("%d lost volumes", n)
	}
}

// TestClaimTakenOnce: a claim job's retry that runs while a start is
// attaching the claimed server's volumes waits for it, so only one job
// attaches them; a claim a crash left taken is given back at startup.
func TestClaimTakenOnce(t *testing.T) {
	t.Parallel()
	e := volEnv(t, false)
	tpl := e.warm(`{"mode": "fixed", "size": 1}`)
	pooled := e.fill(tpl.ID)[0]
	e.beatPool(tpl.ID)
	v, claim, err := e.svc.Create(e.ctx, e.ada, vms.CreateRequest{Template: "warm", Name: "quick"})
	if err != nil || v.ID != pooled.ID {
		t.Fatalf("claim = %+v, %v", v, err)
	}
	_, stop, err := e.svc.Stop(e.ctx, v.ID)
	if err != nil {
		t.Fatal(err)
	}
	e.runOK(claim)
	e.runOK(stop)
	_, start, err := e.svc.Start(e.ctx, v.ID)
	if err != nil {
		t.Fatal(err)
	}
	// The start hangs making the first volume; the claim job's retry
	// finds the claim taken.
	h := e.fake.HangNext()
	ran := make(chan error, 1)
	go func() { ran <- e.run(start) }()
	<-h.Started
	if err := e.svc.RunJob(e.ctx, claim); err == nil || !strings.Contains(err.Error(), "another job") {
		t.Errorf("claim retry during the start = %v", err)
	}
	h.Release()
	if err := <-ran; err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, c := range e.fake.Calls() {
		if c.Mode == providers.ModeVolumeCreate {
			n++
		}
	}
	if n != 2 {
		t.Errorf("%d volume-create calls", n)
	}
	if err := e.svc.RunJob(e.ctx, claim); err != nil {
		t.Errorf("claim retry after the start = %v", err)
	}
	// A claim taken when the control server stopped is given back.
	e.exec(`UPDATE vms SET claim_pending = 2 WHERE id = ?`, v.ID)
	if p := e.plan(v.ID); p.Bootstrap {
		t.Errorf("plan while taken = %+v", p)
	}
	e.coldRestart()
	if n := e.count(`SELECT count(*) FROM vms WHERE claim_pending = 1`); n != 1 {
		t.Errorf("%d claims given back", n)
	}
}

// TestColdStartWithVolumes: a provider with volumes, never asked before,
// has a create's volumes counted: past the storage quota the create is
// refused, not made without them.
func TestColdStartWithVolumes(t *testing.T) {
	t.Parallel()
	e := volEnv(t, false)
	(*e.cfg).Quotas.Storage = config.SizeQuota{Limit: 50 << 30, Action: "block"}
	for range 2 {
		if _, _, err := e.svc.Create(e.ctx, e.ada, vms.CreateRequest{}); !isQuota(err) {
			t.Fatalf("create past the quota = %v", err)
		}
	}
	if n := e.count(`SELECT count(*) FROM vms`); n != 0 {
		t.Errorf("%d servers made", n)
	}
	(*e.cfg).Quotas.Storage = config.SizeQuota{Limit: config.Unlimited, Action: "block"}
	if v := e.running(); len(e.volumesOf(v.ID)) != 2 {
		t.Errorf("volumes = %+v", e.volumesOf(v.ID))
	}
}

// claimThenStop claims the warm template's pool server and stops it
// before its claim job runs, then runs both jobs.
func (e *env) claimThenStop(pooledID string) vms.VM {
	e.t.Helper()
	v, claim, err := e.svc.Create(e.ctx, e.ada, vms.CreateRequest{Template: "warm", Name: "quick"})
	if err != nil || v.ID != pooledID {
		e.t.Fatalf("claim = %+v, %v", v, err)
	}
	_, stop, err := e.svc.Stop(e.ctx, v.ID)
	if err != nil {
		e.t.Fatal(err)
	}
	e.runOK(claim)
	e.runOK(stop)
	e.wantState(v.ID, vms.StateStopped)
	_, start, err := e.svc.Start(e.ctx, v.ID)
	if err != nil {
		e.t.Fatal(err)
	}
	e.runOK(start)
	return v
}

// TestClaimStoppedBeforeItsJob: a claimed server stopped before its claim
// job ran keeps its claim pending, and its start attaches the volumes to
// the stopped instance before it boots, so its run mounts them.
func TestClaimStoppedBeforeItsJob(t *testing.T) {
	t.Parallel()
	e := volEnv(t, false)
	tpl := e.warm(`{"mode": "fixed", "size": 1}`)
	pooled := e.fill(tpl.ID)[0]
	e.beatPool(tpl.ID)
	v := e.claimThenStop(pooled.ID)
	got, _ := e.svc.Get(e.ctx, v.ID)
	vols := e.volumesOf(v.ID)
	if len(vols) != 2 {
		t.Fatalf("volumes = %+v", vols)
	}
	for _, vol := range vols {
		if fv, _ := e.fake.Volume(vol.ProviderVolumeID); fv.Instance != got.InstanceID {
			t.Errorf("%s isn't attached to %s: %+v", vol.Kind, got.InstanceID, fv)
		}
	}
	p := e.plan(v.ID)
	if !p.Bootstrap || len(p.Steps) == 0 || p.Steps[0] != vms.StepMounts || len(p.Volumes) != 2 {
		t.Errorf("plan after the start = %+v", p)
	}
	if err := e.Bootstrap(v.ID); err != nil {
		t.Fatal(err)
	}
	e.wantState(v.ID, vms.StateRunning)
}

// TestClaimStoppedWithoutAttach: where the provider can't attach, the
// start of a claimed server stopped before its claim job provisions it
// again with its volumes.
func TestClaimStoppedWithoutAttach(t *testing.T) {
	t.Parallel()
	e := volEnv(t, true)
	tpl := e.warm(`{"mode": "fixed", "size": 1}`)
	pooled := e.fill(tpl.ID)[0]
	e.beatPool(tpl.ID)
	v := e.claimThenStop(pooled.ID)
	e.wantState(v.ID, vms.StateProvisioning)
	e.RunAll()
	if got, _ := e.svc.Get(e.ctx, v.ID); got.InstanceID == pooled.InstanceID || got.State != vms.StateBootstrapping {
		t.Errorf("reprovisioned = %+v", got)
	}
}

// TestPoolClaimWithAFreshHomeProvisions: a create whose home would be
// fresh, as the home volume is on another server, doesn't claim: a pool
// server can't mount a home nothing made.
func TestPoolClaimWithAFreshHomeProvisions(t *testing.T) {
	t.Parallel()
	e := volEnv(t, false)
	first := e.running()
	tpl := e.warm(`{"mode": "fixed", "size": 1}`)
	e.fill(tpl.ID)
	e.beatPool(tpl.ID)
	v, job, err := e.svc.Create(e.ctx, e.ada, vms.CreateRequest{Template: "warm", Name: "quick"})
	if err != nil || v.Pool != "" || job.Kind != vms.KindCreate {
		t.Fatalf("create = %+v, %s, %v", v, job.Kind, err)
	}
	e.runOK(job)
	if home, _ := e.svc.HomeOf(e.ctx, v.ID); home.Mode != vms.HomeFresh || home.HolderName != first.Name {
		t.Errorf("home = %+v", home)
	}
	if p := e.plan(v.ID); len(p.Volumes) != 2 || len(e.live(tpl.ID)) != 1 {
		t.Errorf("plan = %+v", p)
	}
	// Once the holder is terminated, the fresh home names it no more.
	e.terminated(first.ID)
	if home, _ := e.svc.HomeOf(e.ctx, v.ID); home.Mode != vms.HomeFresh || home.HolderName != "" || home.HolderID != "" {
		t.Errorf("home after the holder = %+v", home)
	}
}

// TestClaimPlanWaitsForAttach: the agent of a claimed server gets no
// bootstrap run until the claim job has attached its volumes, so its
// run mounts them.
func TestClaimPlanWaitsForAttach(t *testing.T) {
	t.Parallel()
	e := volEnv(t, false)
	tpl := e.warm(`{"mode": "fixed", "size": 1}`)
	e.fill(tpl.ID)
	e.beatPool(tpl.ID)
	v, job, err := e.svc.Create(e.ctx, e.ada, vms.CreateRequest{Template: "warm", Name: "quick"})
	if err != nil || v.Pool != vms.PoolClaimed {
		t.Fatalf("claim = %+v, %v", v, err)
	}
	if p := e.plan(v.ID); p.Bootstrap || len(p.Steps) != 0 {
		t.Errorf("plan before the claim job = %+v", p)
	}
	e.runOK(job)
	p := e.plan(v.ID)
	if !p.Bootstrap || len(p.Steps) == 0 || p.Steps[0] != vms.StepMounts || len(p.Volumes) != 2 {
		t.Errorf("plan after the claim job = %+v", p)
	}
}

// TestRecoverAnAttach: an attach interrupted by a restart keeps the
// volume on its server, with an error saying what to do.
func TestRecoverAnAttach(t *testing.T) {
	t.Parallel()
	e := volEnv(t, false)
	_, da := e.detachedData()
	c, _ := e.detachedData()
	e.exec(`UPDATE volumes SET state = 'attaching', attached_vm_id = ? WHERE id = ?`, c.ID, da.ID)
	e.exec(`UPDATE volumes SET state = 'resizing', resize_bytes = ? WHERE id <> ? AND kind = 'data' AND attached_vm_id IS NULL`,
		int64(900<<30), da.ID)
	if err := e.svc.RecoverVolumes(e.ctx); err != nil {
		t.Fatal(err)
	}
	if got, _ := e.svc.GetVolume(e.ctx, da.ID); got.State != vms.VolumeAttached || got.AttachedVMID != c.ID ||
		got.Error != vms.ErrorAttachInterrupted {
		t.Errorf("recovered = %+v", got)
	}
	if n := e.count(`SELECT count(*) FROM volumes WHERE resize_bytes IS NOT NULL`); n != 0 {
		t.Errorf("%d grows still held", n)
	}
}
