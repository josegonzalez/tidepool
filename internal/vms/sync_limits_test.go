package vms_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/homesync"
	"github.com/josegonzalez/tidepool/internal/providers"
	"github.com/josegonzalez/tidepool/internal/vms"
	"github.com/josegonzalez/tidepool/internal/vms/vmstest"
)

// syncLifeSpec is syncSpec with a 2h lifetime that terminates.
const syncLifeSpec = `{"provider": "fake", "image": "img", "regions": ["local"], "max_lifetime": "2h",
	"lifetime_action": "terminate", "home": {"mode": "sync", "size": "10M"}, "sync": {"push_interval": "5m"}}`

// write presigns a delete for the server, as a push's cleanup would,
// which counts as a write since the home's last measure.
func (e *syncEnv) write(id string) {
	e.t.Helper()
	if _, err := e.svc.PresignSync(e.ctx, id, "", []homesync.Op{{Op: "DELETE", Key: homesync.BlobKey(strings.Repeat("d", 64))}}); err != nil {
		e.t.Fatal(err)
	}
}

// pushed reports a push that succeeded.
func (e *syncEnv) pushed(id string) error {
	return e.svc.ReportSync(e.ctx, id, vms.SyncReport{Kind: homesync.OpPush, OK: true})
}

// failPushes makes every final push fail.
func (e *syncEnv) failPushes() {
	e.SyncPush = func(context.Context, string) error { return errors.New("agent gone") }
}

// stopUnpushed stops the server with a final push that fails, so it
// keeps the lease, unpushed.
func (e *syncEnv) stopUnpushed(id string) {
	e.t.Helper()
	e.failPushes()
	_, job, err := e.svc.Stop(e.ctx, id)
	if err != nil {
		e.t.Fatal(err)
	}
	e.exec(`UPDATE jobs SET max_attempts = 1 WHERE id = ?`, job.ID)
	e.runOK(job)
	e.wantState(id, vms.StateStopped)
}

func (e *syncEnv) unpushed() bool {
	e.t.Helper()
	var u bool
	if err := e.st.ReadDB().QueryRow(`SELECT unpushed FROM sync_homes WHERE user_id = ?`, vmstest.Ada).Scan(&u); err != nil {
		e.t.Fatal(err)
	}
	return u
}

func TestSyncReportsMeasureSparingly(t *testing.T) {
	t.Parallel()
	e := newSyncEnv(t)
	v := e.writer()
	r := e.server()
	if l := e.lease(r.ID, true); l.Role != vms.SyncReader {
		t.Fatalf("lease = %+v", l)
	}
	gets := func() int { return e.store.Count("GET") }
	// A reader's push report is refused before anything is listed.
	before := gets()
	if err := e.pushed(r.ID); !errors.Is(err, vms.ErrNotLeaseHolder) {
		t.Errorf("reader = %v", err)
	}
	// The holder's report measures only after writes, at most once a
	// minute.
	if err := e.pushed(v.ID); err != nil || gets() != before {
		t.Errorf("without writes: %v, %d GETs", err, gets()-before)
	}
	e.write(v.ID)
	if err := e.pushed(v.ID); err != nil || gets() == before {
		t.Errorf("after a write: %v, %d GETs", err, gets()-before)
	}
	before = gets()
	e.clock.Advance(time.Second)
	e.write(v.ID)
	if err := e.pushed(v.ID); err != nil || gets() != before {
		t.Errorf("within the minute: %v, %d GETs", err, gets()-before)
	}
	e.clock.Advance(time.Minute)
	if err := e.pushed(v.ID); err != nil || gets() == before {
		t.Errorf("a minute on: %v, %d GETs", err, gets()-before)
	}
}

func TestSyncMeasurePastTheObjectCap(t *testing.T) {
	t.Parallel()
	e := newSyncEnv(t)
	v := e.writer()
	e.svc.SetMaxSyncObjects(100)
	pfx := homesync.Prefix("tp", vmstest.Ada)
	for i := range 100 + vms.MaxSyncBatch + 1 {
		e.store.Put(pfx+homesync.BlobKey(fmt.Sprintf("%064x", i)), nil)
	}
	e.write(v.ID)
	if err := e.pushed(v.ID); err != nil {
		t.Fatal(err)
	}
	// Recorded at the cap: no more objects, but deletes go on.
	_, err := e.svc.PresignSync(e.ctx, v.ID, "", []homesync.Op{{Op: "PUT", Key: homesync.BlobKey(strings.Repeat("e", 64)), Size: 0}})
	if le, ok := errors.AsType[*vms.SyncLimitError](err); !ok || !strings.Contains(le.Message, "objects") {
		t.Errorf("put = %v", err)
	}
	e.write(v.ID)
}

func TestSyncReportChecksTheStoredManifest(t *testing.T) {
	t.Parallel()
	e := newSyncEnv(t)
	v := e.writer()
	m := homesync.Manifest{Version: homesync.ManifestVersion, PushedAt: e.clock.Now(), Entries: []homesync.Entry{
		{Path: "big", Type: homesync.TypeFile, Mode: 0o644, Size: 12 << 20, Hash: strings.Repeat("f", 64)}}}
	b, _ := json.Marshal(m)
	e.store.Put(homesync.Prefix("tp", vmstest.Ada)+homesync.ManifestKey, b)
	e.write(v.ID)
	if err := e.pushed(v.ID); err != nil {
		t.Fatal(err)
	}
	if st, _ := e.svc.SyncStatusOf(e.ctx, v); !strings.Contains(st.Error, "holds 12M, over its 10M size") || !st.PushedAt.IsZero() {
		t.Errorf("status = %+v", st)
	}
}

func TestSyncReplacingTheHome(t *testing.T) {
	t.Parallel()
	e := newSyncEnv(t)
	v := e.writer()
	root := t.TempDir()
	for _, c := range "xy" {
		writeFile(t, filepath.Join(root, "data.bin"), strings.Repeat(string(c), 6<<20))
		if _, err := e.syncOp(v.ID, homesync.OpPush, root); err != nil {
			t.Fatalf("push of %c: %v", c, err)
		}
		e.clock.Advance(time.Minute)
	}
}

func TestSyncOfflineStopKeepsTheChanges(t *testing.T) {
	t.Parallel()
	e := newSyncEnv(t)
	v := e.writer()
	e.exec(`UPDATE vms SET agent_missing_at = ? WHERE id = ?`, e.clock.Now(), v.ID)
	if _, err := e.Providers.Call(e.t.Context(), "fake", "vm:"+v.ID, providers.Request{Mode: providers.ModeStop,
		InstanceID: v.InstanceID}); err != nil {
		t.Fatal(err)
	}
	e.runOK(e.enqueue(vms.KindOfflineCheck, v.ID))
	e.wantState(v.ID, vms.StateStopped)
	if e.holder(vmstest.Ada) != v.ID || !e.unpushed() {
		t.Fatalf("holder = %q, unpushed = %v", e.holder(vmstest.Ada), e.unpushed())
	}
	// A terminate is refused at once, rather than pushing to a server
	// with no agent.
	if _, _, err := e.svc.Terminate(e.ctx, v.ID); !errors.As(err, new(*vms.SyncUnpushedError)) {
		t.Errorf("terminate = %v", err)
	}
	// A holder whose restore never finished releases the lease instead.
	n := e.server()
	e.exec(`UPDATE sync_homes SET lease_vm_id = ?, lease_ready = 0, unpushed = 0 WHERE user_id = ?`, n.ID, vmstest.Ada)
	if err := e.Bootstrap(n.ID); err != nil {
		t.Fatal(err)
	}
	n, _ = e.svc.Get(e.ctx, n.ID)
	e.exec(`UPDATE vms SET agent_missing_at = ? WHERE id = ?`, e.clock.Now(), n.ID)
	if _, err := e.Providers.Call(e.t.Context(), "fake", "vm:"+n.ID, providers.Request{Mode: providers.ModeStop,
		InstanceID: n.InstanceID}); err != nil {
		t.Fatal(err)
	}
	e.runOK(e.enqueue(vms.KindOfflineCheck, n.ID))
	if e.holder(vmstest.Ada) != "" {
		t.Errorf("holder = %q", e.holder(vmstest.Ada))
	}
}

func TestSyncDeadlineCountsTheRestore(t *testing.T) {
	t.Parallel()
	set := config.TemplateSettings{}
	set.Retries.Attempts = 1
	plain := vms.BootstrapDeadline(set, true)
	set.Home.Mode = "sync"
	if d := vms.BootstrapDeadline(set, true) - plain; d < 30*time.Minute {
		t.Errorf("sync_restore adds %s", d)
	}
}

func TestSyncSystemTerminateSkipsAnUnpushedHolder(t *testing.T) {
	t.Parallel()
	e := newSyncEnv(t)
	e.tplID = e.template("synced-life", syncLifeSpec).ID
	a := e.writer()
	e.stopUnpushed(a.ID)
	// Another of the user's servers whose lifetime ends later.
	e.clock.Advance(time.Minute)
	b := e.server()
	if err := e.Bootstrap(b.ID); err != nil {
		t.Fatal(err)
	}
	e.stop(b.ID)
	for range 20 {
		e.clock.Advance(10 * time.Minute)
		if _, _, err := e.svc.CheckTimers(e.ctx); err != nil {
			t.Fatal(err)
		}
	}
	e.wantState(a.ID, vms.StateStopped)
	if e.state(b.ID) != vms.StateTerminating {
		t.Errorf("b = %s", e.state(b.ID))
	}
	if n := strings.Count(e.eventLog(a.ID), "lifetime terminate was skipped"); n != 1 {
		t.Errorf("%d warnings: %s", n, e.eventLog(a.ID))
	}
}

func TestSyncSystemTerminateStopsWhenThePushFails(t *testing.T) {
	t.Parallel()
	e := newSyncEnv(t)
	v := e.writer()
	e.failPushes()
	_, job, err := e.svc.TerminateFor(e.ctx, v.ID, vms.ReasonLifetime)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.run(job); err == nil {
		t.Fatal("the first attempt finished")
	}
	e.clock.Advance(vms.FinalPushLimit + time.Second)
	e.runOK(job)
	e.wantState(v.ID, vms.StateStopped)
	v, _ = e.svc.Get(e.ctx, v.ID)
	st, _ := e.svc.SyncStatusOf(e.ctx, v)
	if !strings.Contains(st.Attention, "stopped the server instead") || e.holder(vmstest.Ada) != v.ID || !e.unpushed() {
		t.Errorf("status = %+v, holder = %q", st, e.holder(vmstest.Ada))
	}
	if _, _, err := e.svc.TerminateFor(e.ctx, v.ID, vms.ReasonLifetime); err != nil {
		t.Errorf("a skipped terminate = %v", err)
	}
	e.wantState(v.ID, vms.StateStopped)
}

func TestSyncFailedHolderKeepsItsChanges(t *testing.T) {
	t.Parallel()
	e := newSyncEnv(t)
	v := e.writer()
	e.stopUnpushed(v.ID)
	e.exec(`UPDATE vms SET state = 'failed' WHERE id = ?`, v.ID)
	e.runOK(e.enqueue(vms.KindCleanup, v.ID))
	e.wantState(v.ID, vms.StateStopped)
	got, _ := e.svc.Get(e.ctx, v.ID)
	st, _ := e.svc.SyncStatusOf(e.ctx, got)
	if got.InstanceID != v.InstanceID || e.holder(vmstest.Ada) != v.ID || !strings.Contains(st.Attention, "instance kept") {
		t.Errorf("instance = %q, holder = %q, status = %+v", got.InstanceID, e.holder(vmstest.Ada), st)
	}
}

func TestSyncTerminateOfAFailedHolder(t *testing.T) {
	t.Parallel()
	e := newSyncEnv(t)
	v := e.writer()
	e.exec(`UPDATE vms SET state = 'failed' WHERE id = ?`, v.ID)
	e.failPushes()
	_, job, err := e.svc.Terminate(e.ctx, v.ID)
	if err != nil {
		t.Fatal(err)
	}
	_ = e.run(job)
	e.clock.Advance(vms.FinalPushLimit + time.Second)
	e.runOK(job)
	// Back to failed, keeping its changes, with its cleanup queued
	// again, which keeps the instance.
	e.wantState(v.ID, vms.StateFailed)
	if !e.unpushed() {
		t.Error("not unpushed")
	}
	jobs := e.pending(vms.KindCleanup)
	if len(jobs) != 1 {
		t.Fatalf("cleanups = %d", len(jobs))
	}
	e.runOK(jobs[0])
	e.wantState(v.ID, vms.StateStopped)
	if e.holder(vmstest.Ada) != v.ID {
		t.Errorf("holder = %q", e.holder(vmstest.Ada))
	}
}
