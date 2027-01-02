package reconcile

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/exectest"
	"github.com/josegonzalez/tidepool/internal/jobs"
	"github.com/josegonzalez/tidepool/internal/providers"
	"github.com/josegonzalez/tidepool/internal/vms"
)

// adoptReq is an adoption of the orphan resource for bob.
func (e *env) adoptReq(it Item, name string) vms.AdoptRequest {
	return vms.AdoptRequest{ProviderID: it.ProviderID, InstanceID: it.InstanceID, Running: true, LabelVM: it.Labels[vms.LabelVM],
		Owner: "bob", Template: "go-dev", Name: name}
}

func (e *env) exists(instance string) bool {
	e.t.Helper()
	resp, err := e.Providers.Call(e.Ctx, "fake", "", providers.Request{Mode: providers.ModeList})
	check(e.t, err)
	var res providers.ListResult
	check(e.t, resp.Decode(&res))
	for _, in := range res.Instances {
		if in.InstanceID == instance && in.State != providers.StateGone {
			return true
		}
	}
	return false
}

func TestRelinkWaitsForADestroy(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	v := e.running("one")
	e.call(v.ID, providers.Request{Mode: providers.ModeDestroy, InstanceID: v.InstanceID})
	other := e.orphan(ghost)
	items := e.checkNow()
	if _, err := e.svc.Destroy(e.Ctx, items[0].ID); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Relink(e.Ctx, items[1].ID, other); !errors.Is(err, ErrBusy) {
		t.Errorf("Relink to an instance being destroyed = %v", err)
	}
	if _, err := e.svc.Adopt(e.Ctx, items[0].ID, AdoptInput{Owner: "bob", Template: "go-dev", Name: "x"}); !errors.Is(err, ErrBusy) {
		t.Errorf("Adopt of an instance being destroyed = %v", err)
	}
}

func TestDestroyLeavesAnAdoptedInstance(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	inst := e.orphan(ghost)
	items := e.checkNow()
	job, err := e.svc.Destroy(e.Ctx, items[0].ID)
	check(t, err)
	// The instance is adopted meanwhile, by a path that skipped the
	// item's check: the job gives up for good, the instance stays and the
	// item goes.
	if _, err := e.Service.Adopt(e.Ctx, e.adoptReq(items[0], "kept")); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.runDestroy(e.Ctx, job); err != nil {
		t.Fatalf("runDestroy of an adopted instance = %v", err)
	}
	if !e.exists(inst) {
		t.Fatal("the adopted instance was destroyed")
	}
	if _, err := e.svc.Get(e.Ctx, items[0].ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("item kept: %v", err)
	}
}

func TestDestroyRefusesARecordedInstance(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	e.orphan(ghost)
	items := e.checkNow()
	if _, err := e.Service.Adopt(e.Ctx, e.adoptReq(items[0], "kept")); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Destroy(e.Ctx, items[0].ID); !errors.Is(err, ErrRecorded) {
		t.Errorf("Destroy of a recorded instance = %v", err)
	}
	e.exec(`ALTER TABLE vms RENAME TO vms_away`)
	if _, err := e.svc.Destroy(e.Ctx, items[0].ID); err == nil || errors.Is(err, ErrRecorded) {
		t.Errorf("Destroy without servers = %v", err)
	}
	job := jobs.Job{Kind: KindDestroy, Payload: []byte(fmt.Sprintf(`{"item_id": %q, "provider_id": %q, "instance_id": "i-1"}`,
		items[0].ID, items[0].ProviderID))}
	if err := e.svc.runDestroy(e.Ctx, job); err == nil || jobs.IsPermanent(err) {
		t.Errorf("runDestroy without servers = %v", err)
	}
}

func TestDestroyNeedsAnInstanceID(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	pid, err := e.Providers.ID(e.Ctx, "fake")
	check(t, err)
	now := e.Clock.Now()
	e.exec(`INSERT INTO needs_attention (id, kind, provider_id, first_seen_at, last_seen_at) VALUES ('x', ?, ?, ?, ?)`,
		OrphanResource, pid, now, now)
	if _, err := e.svc.Destroy(e.Ctx, "x"); !errors.Is(err, ErrNoInstance) {
		t.Errorf("Destroy without an instance id = %v", err)
	}
}

func TestDestroyTakesNoRegionFromAnotherProvidersServer(t *testing.T) {
	t.Parallel()
	p := &stubborn{}
	e := newEnv(t, p)
	w := e.running("one")
	// The instance is labelled for a server of another provider.
	e.exec(`UPDATE vms SET provider_id = 'config:other' WHERE id = ?`, w.ID)
	inst := e.orphan(w.ID)
	items := e.checkNow()
	// Its own instance is listed too, as the server records it at
	// another provider now.
	wantKinds(t, items, "orphan_resource "+w.InstanceID+" "+w.ID, "orphan_resource "+inst+" "+w.ID)
	job, err := e.svc.Destroy(e.Ctx, items[1].ID)
	check(t, err)
	check(t, e.svc.runDestroy(e.Ctx, job))
	for _, c := range p.Calls() {
		if c.Mode == providers.ModeDestroy && c.InstanceID == inst && c.Region != "" {
			t.Errorf("destroy took the region %q from another provider's server", c.Region)
		}
	}
}

func TestCompareKeepsUnlabelledInstancesLive(t *testing.T) {
	t.Parallel()
	started := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	rows := map[string]row{
		"x": {id: "x", provider: "p", instance: "i-x", state: vms.StateRunning, updated: started.Add(-time.Hour)},
	}
	// The instance's labels were stripped; its server isn't an orphan row.
	got := compare("I", "p", started, []providers.Instance{{InstanceID: "i-x", State: providers.StateRunning}}, rows)
	if len(got) != 0 {
		t.Fatalf("compare = %+v", got)
	}
}

func TestListIsCut(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	now := e.Clock.Now()
	for i := range ListLimit + 1 {
		e.exec(`INSERT INTO needs_attention (id, kind, provider_id, instance_id, first_seen_at, last_seen_at)
			VALUES (?, ?, 'config:fake', ?, ?, ?)`, fmt.Sprint(i), OrphanResource, fmt.Sprint("i-", i), now, now)
	}
	items, _, err := e.svc.List(e.Ctx)
	check(t, err)
	n, err := e.svc.Count(e.Ctx)
	check(t, err)
	if len(items) != ListLimit || n != ListLimit+1 {
		t.Fatalf("List = %d items, Count = %d", len(items), n)
	}
}

// databaseOrphan makes a provider in the database with an instance that no
// server records, and returns both.
func (e *env) databaseOrphan(t *testing.T) (providers.Info, Item) {
	t.Helper()
	e.Config.Storage.DataDir = t.TempDir()
	dir := providers.ScriptDir(e.Config.Storage.DataDir)
	check(t, os.MkdirAll(dir, 0o700))
	exectest.Write(t, filepath.Join(dir, "p.sh"), "#!/bin/sh\n")
	p, err := e.Providers.Create(e.Ctx, providers.Input{Name: new("aws"), Script: new("p.sh")})
	check(t, err)
	_, err = e.Providers.Call(e.Ctx, "aws", "vm:"+ghost, providers.Request{Mode: providers.ModeCreate,
		Labels: map[string]string{vms.LabelInstallation: e.Service.Installation(), vms.LabelVM: ghost}})
	check(t, err)
	for _, i := range e.checkNow() {
		if i.ProviderID == p.ID {
			return p, i
		}
	}
	t.Fatal("the instance isn't listed")
	return p, Item{}
}

// A provider of the database can't be deleted while a job is to destroy an
// instance at it, which the refusal names.
func TestQueuedDestroyKeepsItsProvider(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	p, it := e.databaseOrphan(t)
	job, err := e.svc.Destroy(e.Ctx, it.ID)
	check(t, err)
	ue, ok := errors.AsType[*providers.InUseError](e.Providers.Delete(e.Ctx, p.ID))
	if !ok || len(ue.Instances) != 1 || ue.Instances[0] != it.InstanceID {
		t.Errorf("delete during the destroy = %v, want %s named", ue, it.InstanceID)
	}
	check(t, e.svc.runDestroy(e.Ctx, job))
	e.finish(job)
	if err := e.Providers.Delete(e.Ctx, p.ID); err != nil {
		t.Errorf("delete after the destroy = %v", err)
	}
}

// An instance that is still listed when its provider is deleted can't be
// destroyed: the admin is told why, and no job is queued.
func TestNoDestroyAtADeletedProvider(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	p, it := e.databaseOrphan(t)
	check(t, e.Providers.Delete(e.Ctx, p.ID))
	if _, err := e.svc.Destroy(e.Ctx, it.ID); !errors.Is(err, ErrProviderGone) {
		t.Errorf("destroy = %v, want %v", err, ErrProviderGone)
	}
	var n int
	check(t, e.Store.ReadDB().QueryRow(`SELECT count(*) FROM jobs WHERE kind = ? AND state = 'pending'`, vms.KindInstanceDestroy).Scan(&n))
	if n != 0 {
		t.Errorf("%d destroys queued", n)
	}
}
