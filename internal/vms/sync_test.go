package vms_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/homesync"
	"github.com/josegonzalez/tidepool/internal/objstore/objstoretest"
	"github.com/josegonzalez/tidepool/internal/quotas"
	"github.com/josegonzalez/tidepool/internal/vms"
	"github.com/josegonzalez/tidepool/internal/vms/vmstest"
)

// syncSpec is a sync home template: a 10M home that leaves out caches.
const syncSpec = `{"provider": "fake", "image": "img", "regions": ["local"],
	"home": {"mode": "sync", "size": "10M", "excludes": ["node_modules/"]}, "sync": {"push_interval": "5m"}}`

// syncEnv is an env with a fake object store and a sync home template.
type syncEnv struct {
	*env
	store *objstoretest.Fake
	tplID string
	// http makes the agents' presigned requests on connections of its
	// own: every fake's httptest.Server closes http.DefaultTransport's
	// idle connections as its test ends, which can fail a request of
	// another test on that transport (#248).
	http *http.Client
}

func newSyncEnv(t *testing.T) *syncEnv {
	t.Helper()
	e := newEnvKnown(t)
	f := objstoretest.New(t, e.clock.Now)
	e.ObjectStorage(f.Config(), "tp")
	tpl := e.template("synced", syncSpec)
	tr := &http.Transport{}
	t.Cleanup(tr.CloseIdleConnections)
	return &syncEnv{env: e, store: f, tplID: tpl.ID, http: &http.Client{Transport: tr}}
}

// server makes a sync home server and takes it to bootstrapping, with
// its plan read.
func (e *syncEnv) server() vms.VM {
	e.t.Helper()
	v, job := e.create(vms.CreateRequest{Template: e.tplID})
	e.runOK(job)
	e.wantState(v.ID, vms.StateBootstrapping)
	v, _ = e.svc.Get(e.ctx, v.ID)
	return v
}

// broker presigns for the server's agent through the Service.
func (e *syncEnv) broker(id string) homesync.Broker {
	return homesync.BrokerFunc(func(ctx context.Context, ops []homesync.Op) ([]homesync.Signed, error) {
		return e.svc.PresignSync(ctx, id, "", ops)
	})
}

// syncOp runs a restore or push of root as the server's agent would, and
// reports it.
func (e *syncEnv) syncOp(id, op, root string) (homesync.Result, error) {
	e.t.Helper()
	return e.syncOpWith(e.broker(id), id, op, root)
}

// syncOpWith is syncOp with the URLs b presigns.
func (e *syncEnv) syncOpWith(b homesync.Broker, id, op, root string) (homesync.Result, error) {
	e.t.Helper()
	en := &homesync.Engine{Job: homesync.Job{Op: op, Root: root, Excludes: []string{"node_modules/"}, MaxBytes: 10 << 20, VMID: id},
		Broker: b, HTTP: e.http, Now: e.clock.Now}
	res, err := en.Run(e.ctx)
	rep := vms.SyncReport{Kind: op, OK: err == nil, Result: res, Warnings: res.Warnings}
	if err != nil {
		rep.Error = err.Error()
	}
	if rerr := e.svc.ReportSync(e.ctx, id, rep); rerr != nil {
		e.t.Fatal(rerr)
	}
	return res, err
}

// lease reads or takes the server's lease.
func (e *syncEnv) lease(id string, take bool) vms.SyncLease {
	e.t.Helper()
	l, err := e.svc.SyncLeaseOf(e.ctx, id, "", take)
	if err != nil {
		e.t.Fatal(err)
	}
	return l
}

// writer makes a server that holds the lease, restored and running.
func (e *syncEnv) writer() vms.VM {
	e.t.Helper()
	return e.written(e.server())
}

// written takes a bootstrapping server to running, holding the lease with
// the home restored.
func (e *syncEnv) written(v vms.VM) vms.VM {
	e.t.Helper()
	if l := e.lease(v.ID, true); l.Role != vms.SyncWriter {
		e.t.Fatalf("lease = %+v", l)
	}
	if _, err := e.syncOp(v.ID, homesync.OpRestore, e.t.TempDir()); err != nil {
		e.t.Fatal(err)
	}
	if err := e.Bootstrap(v.ID); err != nil {
		e.t.Fatal(err)
	}
	e.wantState(v.ID, vms.StateRunning)
	v, _ = e.svc.Get(e.ctx, v.ID)
	return v
}

func writeFile(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func (e *syncEnv) holder(userID string) string {
	e.t.Helper()
	var h *string
	_ = e.st.ReadDB().QueryRow(`SELECT lease_vm_id FROM sync_homes WHERE user_id = ?`, userID).Scan(&h)
	if h == nil {
		return ""
	}
	return *h
}

func TestSyncNeedsObjectStorage(t *testing.T) {
	t.Parallel()
	e := newEnvKnown(t)
	tpl := e.template("synced", syncSpec)
	_, _, err := e.svc.Create(e.ctx, e.ada, vms.CreateRequest{Template: tpl.ID})
	if ie, ok := errors.AsType[*vms.InvalidError](err); !ok || ie.Field != "template" || !strings.Contains(ie.Problem, "object storage") {
		t.Fatalf("err = %v", err)
	}
	// Without object storage, the server's helpers say so.
	if _, err := e.svc.SyncHomeIsNew(e.ctx, vmstest.Ada); !errors.Is(err, vms.ErrNoObjectStorage) {
		t.Errorf("is new = %v", err)
	}
}

func TestSyncPlanAndPushRestore(t *testing.T) {
	t.Parallel()
	e := newSyncEnv(t)
	e.exec(`UPDATE users SET home_excludes = '["~/.cache/"]' WHERE id = ?`, vmstest.Ada)
	v := e.server()
	p := e.plan(v.ID)
	if p.Sync == nil || p.Sync.Home != "/home/ada" || p.Sync.PushInterval != 5*time.Minute || p.Sync.MaxBytes != 10<<20 ||
		!slices.Contains(p.Sync.Excludes, "node_modules/") || !slices.Contains(p.Sync.Excludes, "~/.cache/") ||
		p.Steps[len(p.Steps)-1] != vms.StepSyncRestore {
		t.Fatalf("plan = %+v %+v", p.Steps, p.Sync)
	}
	if ex, err := e.svc.SyncExcludes(e.ctx, v); err != nil || !slices.Contains(ex, "~/.cache/") || !slices.Contains(ex, "node_modules/") {
		t.Errorf("excludes = %v, %v", ex, err)
	}
	if isNew, err := e.svc.SyncHomeIsNew(e.ctx, vmstest.Ada); err != nil || !isNew {
		t.Errorf("is new = %v, %v", isNew, err)
	}
	// Before the lease, writes are refused; reads aren't.
	if _, err := e.svc.PresignSync(e.ctx, v.ID, "", []homesync.Op{{Op: "PUT", Key: homesync.ManifestKey, Size: 2}}); !errors.Is(err, vms.ErrNotLeaseHolder) {
		t.Errorf("put before the lease = %v", err)
	}
	if _, err := e.svc.PresignSync(e.ctx, v.ID, "", []homesync.Op{{Op: "GET", Key: homesync.ManifestKey}}); err != nil {
		t.Errorf("get = %v", err)
	}
	l := e.lease(v.ID, true)
	if l.Role != vms.SyncWriter || l.Ready || l.Unpushed {
		t.Fatalf("lease = %+v", l)
	}
	if d, actor := e.lastAudit(vmstest.Ada, "home.lease_take"); d["vm"] != v.ID || actor != "system" {
		t.Errorf("audit = %v %s", d, actor)
	}
	// The restore isn't done: still no writes.
	if _, err := e.svc.PresignSync(e.ctx, v.ID, "", []homesync.Op{{Op: "PUT", Key: homesync.ManifestKey, Size: 2}}); !errors.Is(err, vms.ErrNotLeaseHolder) {
		t.Errorf("put before the restore = %v", err)
	}
	home := t.TempDir()
	res, err := e.syncOp(v.ID, homesync.OpRestore, home)
	if err != nil || !res.New {
		t.Fatalf("restore = %+v, %v", res, err)
	}
	if l := e.lease(v.ID, false); !l.Ready {
		t.Errorf("lease = %+v", l)
	}
	if err := e.Bootstrap(v.ID); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(home, "notes.txt"), "hello")
	writeFile(t, filepath.Join(home, "node_modules", "big.js"), strings.Repeat("x", 100))
	res, err = e.syncOp(v.ID, homesync.OpPush, home)
	if err != nil || res.Files != 1 {
		t.Fatalf("push = %+v, %v", res, err)
	}
	keys := e.store.Keys("tp/homes/" + vmstest.Ada + "/")
	if len(keys) != 2 {
		t.Errorf("keys = %v", keys)
	}
	st, err := e.svc.SyncStatusOf(e.ctx, v)
	if err != nil || st.Role != vms.SyncWriter || st.HolderID != v.ID || st.HolderName != v.Name || st.PushedAt.IsZero() ||
		st.RestoredAt.IsZero() || st.HomePushedBy != v.Name || st.Bytes == 0 || st.Error != "" {
		t.Errorf("status = %+v, %v", st, err)
	}
	// The measured size counts toward the storage quota.
	qs, err := e.Quotas.Status(e.ctx, vmstest.Ada)
	if err != nil || qs.Usage.StorageBytes != st.Bytes {
		t.Errorf("storage = %d, want %d (%v)", qs.Usage.StorageBytes, st.Bytes, err)
	}
	if isNew, _ := e.svc.SyncHomeIsNew(e.ctx, vmstest.Ada); isNew {
		t.Error("a pushed home is new")
	}
	// A second server restores read-only.
	r := e.server()
	if l := e.lease(r.ID, true); l.Role != vms.SyncReader {
		t.Fatalf("reader lease = %+v", l)
	}
	other := t.TempDir()
	if res, err := e.syncOp(r.ID, homesync.OpRestore, other); err != nil || res.New || res.Files != 1 {
		t.Fatalf("reader restore = %+v, %v", res, err)
	}
	if b, _ := os.ReadFile(filepath.Join(other, "notes.txt")); string(b) != "hello" {
		t.Errorf("restored = %q", b)
	}
	for _, op := range []homesync.Op{{Op: "PUT", Key: "blobs/" + strings.Repeat("a", 64), Size: 1}, {Op: "DELETE", Key: "blobs/" + strings.Repeat("a", 64)}} {
		if _, err := e.svc.PresignSync(e.ctx, r.ID, "", []homesync.Op{op}); !errors.Is(err, vms.ErrNotLeaseHolder) {
			t.Errorf("reader %s = %v", op.Op, err)
		}
	}
	if st, _ := e.svc.SyncStatusOf(e.ctx, r); st.Role != vms.SyncReader || st.HolderID != v.ID {
		t.Errorf("reader status = %+v", st)
	}
}

func TestSyncPresignChecks(t *testing.T) {
	t.Parallel()
	e := newSyncEnv(t)
	v := e.writer()
	blob := "blobs/" + strings.Repeat("b", 64)
	cases := map[string][]homesync.Op{
		"empty":    nil,
		"too many": make([]homesync.Op, vms.MaxSyncBatch+1),
		"bad key":  {{Op: "GET", Key: "../other/manifest.json"}},
		"no size":  {{Op: "PUT", Key: blob, Size: -1}},
	}
	for name, ops := range cases {
		if _, err := e.svc.PresignSync(e.ctx, v.ID, "", ops); !isInvalid(err) {
			t.Errorf("%s = %v", name, err)
		}
	}
	// Over home.size, by a PUT or by the home it pushes, in rounded sizes.
	for _, op := range []homesync.Op{{Op: "PUT", Key: blob, Size: 11 << 20}, {Op: "PUT", Key: blob, Size: 1, HomeBytes: 11<<20 + 7}} {
		_, err := e.svc.PresignSync(e.ctx, v.ID, "", []homesync.Op{op})
		if le, ok := errors.AsType[*vms.SyncLimitError](err); !ok || !strings.Contains(le.Message, "11M, over its 10M size") ||
			!strings.HasPrefix(le.Error(), "vms: ") {
			t.Errorf("over size = %v", err)
		}
	}
	// Every presigned key counts until a measurement accounts for it, up
	// to twice home.size: whatever the reports say, five fit and a sixth
	// doesn't.
	key := func(i int) string { return fmt.Sprintf("blobs/%064d", i) }
	for i := range 6 {
		_, err := e.svc.PresignSync(e.ctx, v.ID, "", []homesync.Op{{Op: "PUT", Key: key(i), Size: 4 << 20, HomeBytes: 8 << 20}})
		if le, ok := errors.AsType[*vms.SyncLimitError](err); (err == nil) != (i < 5) || (i == 5 && (!ok || !strings.Contains(le.Message, "twice"))) {
			t.Errorf("put %d = %v", i, err)
		}
		if err := e.svc.ReportSync(e.ctx, v.ID, vms.SyncReport{Kind: homesync.OpPush, OK: true}); err != nil {
			t.Fatal(err)
		}
	}
	// A key presigned again counts once, at its largest length.
	if _, err := e.svc.PresignSync(e.ctx, v.ID, "", []homesync.Op{{Op: "PUT", Key: key(0), Size: 4 << 20},
		{Op: "PUT", Key: key(0), Size: 1}}); err != nil {
		t.Errorf("the same key again = %v", err)
	}
	if n := e.count(`SELECT count(*) FROM sync_presigns`); n != 5 {
		t.Errorf("rows = %d", n)
	}
	// URLs that expired unmeasured hold off new PUTs, not deletes, until
	// the sweep measures the home.
	e.clock.Advance(vms.SyncURLTTL)
	_, err := e.svc.PresignSync(e.ctx, v.ID, "", []homesync.Op{{Op: "PUT", Key: key(9), Size: 1}})
	if ue, ok := errors.AsType[*vms.SyncUnmeasuredError](err); !ok || !strings.Contains(ue.Message(), "measure") {
		t.Errorf("expired unmeasured = %v", err)
	}
	if _, err := e.svc.PresignSync(e.ctx, v.ID, "", []homesync.Op{{Op: "DELETE", Key: key(9)}}); err != nil {
		t.Errorf("delete while unmeasured = %v", err)
	}
	if n, err := e.svc.SweepSync(e.ctx); n != 1 || err != nil {
		t.Errorf("sweep = %d, %v", n, err)
	}
	if n := e.count(`SELECT count(*) FROM sync_presigns`); n != 0 {
		t.Errorf("rows after the sweep = %d", n)
	}
	// Objects: measured and presigned, the manifest aside; deletes go on.
	e.exec(`UPDATE sync_homes SET measured_keys = ? WHERE user_id = ?`, vms.MaxSyncObjects-1, vmstest.Ada)
	if _, err := e.svc.PresignSync(e.ctx, v.ID, "", []homesync.Op{{Op: "PUT", Key: blob, Size: 1}}); err != nil {
		t.Errorf("the last object = %v", err)
	}
	if _, err := e.svc.PresignSync(e.ctx, v.ID, "", []homesync.Op{{Op: "PUT", Key: blob, Size: 1}}); err != nil {
		t.Errorf("the last object again = %v", err)
	}
	_, err = e.svc.PresignSync(e.ctx, v.ID, "", []homesync.Op{{Op: "PUT", Key: key(7), Size: 1}})
	if le, ok := errors.AsType[*vms.SyncLimitError](err); !ok || !strings.Contains(le.Message, "objects") {
		t.Errorf("over objects = %v", err)
	}
	if _, err := e.svc.PresignSync(e.ctx, v.ID, "", []homesync.Op{{Op: "PUT", Key: homesync.ManifestKey, Size: 10},
		{Op: "DELETE", Key: blob}}); err != nil {
		t.Errorf("manifest and delete over objects = %v", err)
	}
	e.exec(`UPDATE sync_homes SET measured_keys = 0 WHERE user_id = ?`, vmstest.Ada)
	// The storage quota counts the measured and presigned bytes, not what
	// the agent says the home holds.
	(*e.cfg).Quotas.Storage = config.SizeQuota{Limit: 1 << 20, Action: "block"}
	if _, err := e.svc.PresignSync(e.ctx, v.ID, "", []homesync.Op{{Op: "PUT", Key: key(8), Size: 1, HomeBytes: 2 << 20}}); err != nil {
		t.Errorf("under quota = %v", err)
	}
	_, err = e.svc.PresignSync(e.ctx, v.ID, "", []homesync.Op{{Op: "PUT", Key: key(10), Size: 1 << 20, HomeBytes: 1}})
	if _, ok := errors.AsType[*quotas.ExceededError](err); !ok {
		t.Errorf("over quota = %v", err)
	}
	// A server that isn't live, or isn't a sync home's, can't presign.
	plain, pjob := e.create(vms.CreateRequest{Template: e.tpl.ID})
	e.runOK(pjob)
	if _, err := e.svc.PresignSync(e.ctx, plain.ID, "", []homesync.Op{{Op: "GET", Key: homesync.ManifestKey}}); !errors.Is(err, vms.ErrNotSync) {
		t.Errorf("plain = %v", err)
	}
	if _, err := e.svc.SyncLeaseOf(e.ctx, plain.ID, "", false); !errors.Is(err, vms.ErrNotSync) {
		t.Errorf("plain lease = %v", err)
	}
	if _, err := e.svc.SyncStatusOf(e.ctx, plain); !errors.Is(err, vms.ErrNotSync) {
		t.Errorf("plain status = %v", err)
	}
	if err := e.svc.ReportSync(e.ctx, plain.ID, vms.SyncReport{Kind: homesync.OpPush, OK: true}); !errors.Is(err, vms.ErrNotSync) {
		t.Errorf("plain report = %v", err)
	}
	if err := e.svc.ReportSync(e.ctx, v.ID, vms.SyncReport{Kind: "nope"}); !isInvalid(err) {
		t.Errorf("bad kind = %v", err)
	}
	// Taking the lease is only for a server whose restore begins.
	if _, err := e.svc.SyncLeaseOf(e.ctx, v.ID, "", true); !errors.Is(err, vms.ErrState) {
		t.Errorf("take while running = %v", err)
	}
	if _, err := e.svc.SyncLeaseOf(e.ctx, "nope", "", false); !errors.Is(err, vms.ErrNotFound) {
		t.Errorf("missing = %v", err)
	}
}

func isInvalid(err error) bool {
	_, ok := errors.AsType[*vms.InvalidError](err)
	return ok
}

func TestSyncReportsErrors(t *testing.T) {
	t.Parallel()
	e := newSyncEnv(t)
	v := e.writer()
	if err := e.svc.ReportSync(e.ctx, v.ID, vms.SyncReport{Kind: homesync.OpPush, Error: "disk on fire"}); err != nil {
		t.Fatal(err)
	}
	if st, _ := e.svc.SyncStatusOf(e.ctx, v); st.Error != "disk on fire" {
		t.Errorf("status = %+v", st)
	}
	if !strings.Contains(e.eventLog(v.ID), "push failed: disk on fire") {
		t.Errorf("events = %s", e.eventLog(v.ID))
	}
	// Left-out files show as the error of a push that succeeded.
	if err := e.svc.ReportSync(e.ctx, v.ID, vms.SyncReport{Kind: homesync.OpPush, OK: true, Warnings: []string{"big.iso: over 5 GiB"}}); err != nil {
		t.Fatal(err)
	}
	if st, _ := e.svc.SyncStatusOf(e.ctx, v); !strings.Contains(st.Error, "1 files were left out: big.iso") || st.PushedAt.IsZero() {
		t.Errorf("status = %+v", st)
	}
	// A push that can't be measured keeps the last measurement.
	if _, err := e.svc.PresignSync(e.ctx, v.ID, "", []homesync.Op{{Op: "DELETE", Key: homesync.BlobKey(strings.Repeat("c", 64))}}); err != nil {
		t.Fatal(err)
	}
	e.store.Fail = func(r *http.Request) int { return http.StatusInternalServerError }
	if err := e.svc.ReportSync(e.ctx, v.ID, vms.SyncReport{Kind: homesync.OpPush, OK: true}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(e.Logs.String(), "measuring a sync home") {
		t.Errorf("logs = %s", e.Logs.String())
	}
}

func TestSyncStopReleasesTheLease(t *testing.T) {
	t.Parallel()
	e := newSyncEnv(t)
	v := e.writer()
	pushes := 0
	e.SyncPush = func(ctx context.Context, id string) error {
		if id != v.ID {
			t.Errorf("push of %s", id)
		}
		pushes++
		return nil
	}
	e.stop(v.ID)
	e.wantState(v.ID, vms.StateStopped)
	if pushes != 1 || e.holder(vmstest.Ada) != "" {
		t.Errorf("pushes = %d, holder = %q", pushes, e.holder(vmstest.Ada))
	}
	if d, _ := e.lastAudit(vmstest.Ada, "home.lease_release"); d["reason"] != "stop" {
		t.Errorf("audit = %v", d)
	}
}

func TestSyncStopKeepsTheLeaseWhenThePushFails(t *testing.T) {
	t.Parallel()
	e := newSyncEnv(t)
	v := e.writer()
	e.SyncPush = func(context.Context, string) error { return errors.New("agent gone") }
	_, job, err := e.svc.Stop(e.ctx, v.ID)
	if err != nil {
		t.Fatal(err)
	}
	// An attempt that isn't the last tries again.
	if err := e.run(job); err == nil || !strings.Contains(err.Error(), "final push failed") {
		t.Fatalf("first attempt = %v", err)
	}
	e.wantState(v.ID, vms.StateStopping)
	e.exec(`UPDATE jobs SET max_attempts = 1 WHERE id = ?`, job.ID)
	e.runOK(job)
	e.wantState(v.ID, vms.StateStopped)
	if e.holder(vmstest.Ada) != v.ID {
		t.Fatalf("holder = %q", e.holder(vmstest.Ada))
	}
	v, _ = e.svc.Get(e.ctx, v.ID)
	if st, _ := e.svc.SyncStatusOf(e.ctx, v); !st.Unpushed || !strings.Contains(st.Error, "keeps the write lease") {
		t.Errorf("status = %+v", st)
	}
	// Terminating it would lose the changes.
	_, _, err = e.svc.Terminate(e.ctx, v.ID)
	if _, ok := errors.AsType[*vms.SyncUnpushedError](err); !ok || !strings.Contains(err.Error(), "force") {
		t.Fatalf("terminate = %v", err)
	}
	// Its next start pushes them instead of restoring.
	_, sjob, err := e.svc.Start(e.ctx, v.ID)
	if err != nil {
		t.Fatal(err)
	}
	e.runOK(sjob)
	if l := e.lease(v.ID, true); l.Role != vms.SyncWriter || !l.Unpushed || !l.Ready {
		t.Fatalf("lease = %+v", l)
	}
	if _, err := e.syncOp(v.ID, homesync.OpPush, t.TempDir()); err != nil {
		t.Fatal(err)
	}
	if l := e.lease(v.ID, false); l.Unpushed {
		t.Errorf("lease after push = %+v", l)
	}
}

// TestSyncStopKeepsTheLeaseWhenAnUploadFails stops a holder whose final
// push can't upload a file: the push fails instead of leaving the file
// out, so the server keeps the lease, unpushed (#250).
func TestSyncStopKeepsTheLeaseWhenAnUploadFails(t *testing.T) {
	t.Parallel()
	e := newSyncEnv(t)
	v := e.writer()
	home := t.TempDir()
	writeFile(t, filepath.Join(home, "notes.txt"), "unsaved work")
	// Object storage can't be reached for the file's blob.
	unreachable := homesync.BrokerFunc(func(ctx context.Context, ops []homesync.Op) ([]homesync.Signed, error) {
		out, err := e.svc.PresignSync(ctx, v.ID, "", ops)
		for i, op := range ops {
			if err == nil && op.Op == http.MethodPut && op.Key != homesync.ManifestKey {
				out[i].URL = "http://127.0.0.1:1/blob"
			}
		}
		return out, err
	})
	var pushed homesync.Result
	e.SyncPush = func(context.Context, string) error {
		res, err := e.syncOpWith(unreachable, v.ID, homesync.OpPush, home)
		pushed = res
		return err
	}
	_, job, err := e.svc.Stop(e.ctx, v.ID)
	if err != nil {
		t.Fatal(err)
	}
	e.exec(`UPDATE jobs SET max_attempts = 1 WHERE id = ?`, job.ID)
	e.runOK(job)
	e.wantState(v.ID, vms.StateStopped)
	if len(pushed.Warnings) != 0 {
		t.Errorf("the push left out %v", pushed.Warnings)
	}
	if e.holder(vmstest.Ada) != v.ID {
		t.Fatalf("holder = %q", e.holder(vmstest.Ada))
	}
	v, _ = e.svc.Get(e.ctx, v.ID)
	if st, _ := e.svc.SyncStatusOf(e.ctx, v); !st.Unpushed || !strings.Contains(st.Error, "keeps the write lease") {
		t.Errorf("status = %+v", st)
	}
	if keys := e.store.Keys("tp/homes/"); len(keys) != 0 {
		t.Errorf("the failed push stored %v", keys)
	}
}

func TestSyncForceTerminate(t *testing.T) {
	t.Parallel()
	e := newSyncEnv(t)
	v := e.writer()
	e.exec(`UPDATE sync_homes SET unpushed = 1 WHERE user_id = ?`, vmstest.Ada)
	e.exec(`UPDATE vms SET state = 'stopped' WHERE id = ?`, v.ID)
	_, job, err := e.svc.ForceTerminate(e.ctx, v.ID)
	if err != nil {
		t.Fatal(err)
	}
	if e.holder(vmstest.Ada) != "" {
		t.Error("a forced terminate kept the lease")
	}
	if d, actor := e.lastAudit(vmstest.Ada, "home.lease_force"); d["vm"] != v.ID || actor != "user" {
		t.Errorf("audit = %v %s", d, actor)
	}
	e.runOK(job)
	e.wantState(v.ID, vms.StateTerminated)
}

func TestSyncTerminatePushesFirst(t *testing.T) {
	t.Parallel()
	e := newSyncEnv(t)
	v := e.writer()
	serial := e.AgentSerial(v.ID)
	var revokedAtPush bool
	e.SyncPush = func(context.Context, string) error {
		revokedAtPush = len(e.liveCerts(v.ID)) == 0
		return nil
	}
	_, job, err := e.svc.Terminate(e.ctx, v.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(e.liveCerts(v.ID), serial) {
		t.Fatal("the terminate revoked the agent before its push")
	}
	e.runOK(job)
	e.wantState(v.ID, vms.StateTerminated)
	if revokedAtPush || len(e.liveCerts(v.ID)) != 0 || e.holder(vmstest.Ada) != "" {
		t.Errorf("revoked at push = %v, certs = %v, holder = %q", revokedAtPush, e.liveCerts(v.ID), e.holder(vmstest.Ada))
	}
	if d, _ := e.lastAudit(vmstest.Ada, "home.lease_release"); d["reason"] != "terminate" {
		t.Errorf("audit = %v", d)
	}
}

func TestSyncTerminatePutsTheServerBack(t *testing.T) {
	t.Parallel()
	e := newSyncEnv(t)
	v := e.writer()
	e.SyncPush = func(context.Context, string) error { return errors.New("network down") }
	_, job, err := e.svc.Terminate(e.ctx, v.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.run(job); err == nil || !strings.Contains(err.Error(), "trying again: network down") {
		t.Fatalf("first attempt = %v", err)
	}
	e.wantState(v.ID, vms.StateTerminating)
	e.clock.Advance(vms.FinalPushLimit + time.Second)
	e.runOK(job)
	e.wantState(v.ID, vms.StateRunning)
	v, _ = e.svc.Get(e.ctx, v.ID)
	st, _ := e.svc.SyncStatusOf(e.ctx, v)
	if !strings.Contains(st.Attention, "nothing was lost") || e.holder(vmstest.Ada) != v.ID {
		t.Errorf("status = %+v", st)
	}
	if d, _ := e.lastAudit(v.ID, "vm.terminate_stopped"); d["state"] != "running" {
		t.Errorf("audit = %v", d)
	}
	// A push that succeeds clears the message; the terminate then goes
	// through.
	if _, err := e.syncOp(v.ID, homesync.OpPush, t.TempDir()); err != nil {
		t.Fatal(err)
	}
	if st, _ := e.svc.SyncStatusOf(e.ctx, v); st.Attention != "" {
		t.Errorf("attention = %q", st.Attention)
	}
	e.SyncPush = func(context.Context, string) error { return nil }
	e.terminated(v.ID)
}

func TestSyncTerminateOfAStoppedHolder(t *testing.T) {
	t.Parallel()
	e := newSyncEnv(t)
	v := e.writer()
	// A holder whose restore never finished has nothing to push.
	e.exec(`UPDATE sync_homes SET lease_ready = 0 WHERE user_id = ?`, vmstest.Ada)
	e.terminated(v.ID)
	if e.holder(vmstest.Ada) != "" {
		t.Error("a terminated server kept the lease")
	}
	// The next server takes it.
	n := e.server()
	if l := e.lease(n.ID, true); l.Role != vms.SyncWriter {
		t.Errorf("lease = %+v", l)
	}
}

func TestSyncLeaseOfAGoneHolder(t *testing.T) {
	t.Parallel()
	e := newSyncEnv(t)
	v := e.server()
	e.lease(v.ID, true)
	// The holder's row says terminated without the job releasing it.
	e.exec(`UPDATE vms SET state = 'terminated' WHERE id = ?`, v.ID)
	n := e.server()
	if l := e.lease(n.ID, true); l.Role != vms.SyncWriter {
		t.Fatalf("lease = %+v", l)
	}
	if d, _ := e.lastAudit(vmstest.Ada, "home.lease_take"); d["from_vm"] != v.ID {
		t.Errorf("audit = %v", d)
	}
}

func TestSyncCleanupReleasesTheLease(t *testing.T) {
	t.Parallel()
	e := newSyncEnv(t)
	v := e.server()
	e.lease(v.ID, true)
	e.exec(`UPDATE vms SET state = 'failed' WHERE id = ?`, v.ID)
	job := e.enqueue(vms.KindCleanup, v.ID)
	e.runOK(job)
	if e.holder(vmstest.Ada) != "" {
		t.Error("cleanup kept the lease")
	}
	if d, _ := e.lastAudit(vmstest.Ada, "home.lease_release"); d["reason"] != "cleanup" {
		t.Errorf("audit = %v", d)
	}
}
