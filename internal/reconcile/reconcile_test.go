package reconcile

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/jobs"
	"github.com/josegonzalez/tidepool/internal/permissions"
	"github.com/josegonzalez/tidepool/internal/providers"
	"github.com/josegonzalez/tidepool/internal/providers/providertest"
	"github.com/josegonzalez/tidepool/internal/vms"
	"github.com/josegonzalez/tidepool/internal/vms/vmstest"
)

var anyTemplate = permissions.Permissions{Templates: []string{permissions.Any}}

type env struct {
	*vmstest.Env
	t   *testing.T
	svc *Service
	ada vms.Creator
}

func newEnv(t *testing.T, p providers.Provider) *env {
	t.Helper()
	v := vmstest.New(t, p)
	e := &env{Env: v, t: t, ada: vms.Creator{UserID: vmstest.Ada, Username: "ada", Perms: anyTemplate}}
	e.svc = New(Options{Store: v.Store, Recorder: v.Recorder, Queue: v.Queue, Providers: v.Providers, VMs: v.Service,
		Config: func() *config.Config { return v.Config }, Clock: v.Clock})
	return e
}

func check(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// running makes a server and takes it to running.
func (e *env) running(name string) vms.VM {
	e.t.Helper()
	v, job, err := e.Service.Create(e.Ctx, e.ada, vms.CreateRequest{Name: name})
	check(e.t, err)
	e.RunOK(job)
	check(e.t, e.Bootstrap(v.ID))
	v, err = e.Service.Get(e.Ctx, v.ID)
	check(e.t, err)
	if v.State != vms.StateRunning {
		e.t.Fatalf("%s is %s, want running", name, v.State)
	}
	return v
}

// call calls the Fake as the server's resource, so its state stays in
// step.
func (e *env) call(id string, req providers.Request) providers.Response {
	e.t.Helper()
	resp, err := e.Providers.Call(e.Ctx, "fake", "vm:"+id, req)
	check(e.t, err)
	return resp
}

// orphan makes an instance labelled for a server id no row has.
func (e *env) orphan(vmID string) string {
	e.t.Helper()
	resp := e.call(vmID, providers.Request{Mode: providers.ModeCreate, VM: &providers.VM{ID: vmID},
		Labels: map[string]string{vms.LabelInstallation: e.Service.Installation(), vms.LabelVM: vmID}})
	var res providers.CreateResult
	check(e.t, resp.Decode(&res))
	return res.InstanceID
}

// checkNow advances the clock, so rows changed before count as settled,
// runs a check and returns the items.
func (e *env) checkNow() []Item {
	e.t.Helper()
	e.Clock.Advance(time.Second)
	check(e.t, e.svc.Check(e.Ctx))
	items, _, err := e.svc.List(e.Ctx)
	check(e.t, err)
	return items
}

func kinds(items []Item) []string {
	var out []string
	for _, it := range items {
		out = append(out, string(it.Kind)+" "+it.InstanceID+" "+it.VMID)
	}
	return out
}

func wantKinds(t *testing.T, items []Item, want ...string) {
	t.Helper()
	if got := kinds(items); !slices.Equal(got, want) {
		t.Fatalf("items = %q, want %q", got, want)
	}
}

const ghost = "aaaaaaaaaaaaaaaaaaaaaaaaaa"

func TestCleanCheck(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	e.running("one")
	// A server being made isn't drift.
	_, _, err := e.Service.Create(e.Ctx, e.ada, vms.CreateRequest{Name: "two"})
	check(t, err)
	wantKinds(t, e.checkNow())
	_, checks, err := e.svc.List(e.Ctx)
	check(t, err)
	if len(checks) != 1 || checks[0].ProviderName != "fake" || checks[0].Error != "" || checks[0].Unsupported || checks[0].CheckedAt.IsZero() {
		t.Fatalf("checks = %+v", checks)
	}
}

func TestOrphanResourceDestroy(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	id := e.orphan(ghost)
	items := e.checkNow()
	wantKinds(t, items, "orphan_resource "+id+" "+ghost)
	it := items[0]
	if it.ProviderName != "fake" || it.InstanceState != providers.StateRunning || it.Labels[vms.LabelVM] != ghost || it.VM != nil {
		t.Fatalf("item = %+v", it)
	}
	// Seen again, it keeps its id and first sighting.
	again := e.checkNow()
	if again[0].ID != it.ID || !again[0].FirstSeen.Equal(it.FirstSeen) || !again[0].LastSeen.After(it.LastSeen) {
		t.Fatalf("again = %+v, first %+v", again[0], it)
	}
	// Kinds that don't fit are refused.
	if _, err := e.svc.Remove(e.Ctx, it.ID); !errors.Is(err, ErrKind) {
		t.Fatalf("Remove = %v", err)
	}
	if _, err := e.svc.Relink(e.Ctx, it.ID, "x"); !errors.Is(err, ErrKind) {
		t.Fatalf("Relink = %v", err)
	}
	if _, err := e.svc.Destroy(e.Ctx, "nope"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Destroy = %v", err)
	}
	job, err := e.svc.Destroy(e.Ctx, it.ID)
	check(t, err)
	if _, err := e.svc.Destroy(e.Ctx, it.ID); !errors.Is(err, ErrBusy) {
		t.Fatalf("second Destroy = %v", err)
	}
	if _, err := e.svc.Adopt(e.Ctx, it.ID, AdoptInput{}); !errors.Is(err, ErrBusy) {
		t.Fatalf("Adopt while destroying = %v", err)
	}
	got, err := e.svc.Get(e.Ctx, it.ID)
	check(t, err)
	if !got.Destroying() || got.Destroy.ID != job.ID {
		t.Fatalf("item = %+v", got)
	}
	// A check meanwhile keeps the job on the item.
	if items := e.checkNow(); items[0].Destroy == nil || items[0].Destroy.ID != job.ID {
		t.Fatalf("items = %+v", items)
	}
	check(t, e.svc.runDestroy(e.Ctx, job))
	wantKinds(t, e.checkNow())
	if st, err := e.Providers.State(e.Ctx, "fake", "vm:"+ghost); err != nil || st != nil {
		t.Fatalf("state = %s, %v", st, err)
	}
	n := e.audits("needs_attention.destroy")
	if n != 1 {
		t.Fatalf("%d needs_attention.destroy entries", n)
	}
}

func (e *env) audits(action string) int {
	e.t.Helper()
	e.Recorder.Flush()
	var n int
	check(e.t, e.Store.ReadDB().QueryRow(`SELECT count(*) FROM audit_events WHERE action = ?`, action).Scan(&n))
	return n
}

func TestTerminatedServersInstance(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	v := e.running("one")
	_, job, err := e.Service.Terminate(e.Ctx, v.ID)
	check(t, err)
	// While it terminates, its instance is its own.
	wantKinds(t, e.checkNow())
	e.RunOK(job)
	// An instance left with its labels after it is terminated is an
	// orphan, destroyed by its server's resource.
	id := e.orphan(v.ID)
	items := e.checkNow()
	wantKinds(t, items, "orphan_resource "+id+" "+v.ID)
	if items[0].VM == nil || items[0].VM.State != vms.StateTerminated {
		t.Fatalf("item = %+v", items[0])
	}
	job, err = e.svc.Destroy(e.Ctx, items[0].ID)
	check(t, err)
	check(t, e.svc.runDestroy(e.Ctx, job))
	wantKinds(t, e.checkNow())
}

func TestExtraInstanceOfLiveServer(t *testing.T) {
	t.Parallel()
	p := &stubborn{}
	e := newEnv(t, p)
	v := e.running("one")
	// A second instance with the server's labels, as a failed create's.
	resp, err := e.Providers.Call(e.Ctx, "fake", "", providers.Request{Mode: providers.ModeCreate,
		Labels: map[string]string{vms.LabelInstallation: e.Service.Installation(), vms.LabelVM: v.ID}})
	check(t, err)
	var res providers.CreateResult
	check(t, resp.Decode(&res))
	items := e.checkNow()
	wantKinds(t, items, "orphan_resource "+res.InstanceID+" "+v.ID)
	job, err := e.svc.Destroy(e.Ctx, items[0].ID)
	check(t, err)
	// It is destroyed by its id alone, leaving the server's state.
	p.keep = true
	if err := e.svc.runDestroy(e.Ctx, job); !errors.Is(err, errStillThere) {
		t.Fatalf("runDestroy = %v", err)
	}
	p.keep = false
	check(t, e.svc.runDestroy(e.Ctx, job))
	for _, c := range p.Calls() {
		if c.Mode == providers.ModeDestroy && c.Resource != "" {
			t.Fatalf("destroy named resource %q", c.Resource)
		}
	}
	if st, _ := e.Providers.State(e.Ctx, "fake", "vm:"+v.ID); st == nil {
		t.Fatal("the server's state was deleted")
	}
	wantKinds(t, e.checkNow())
}

// stubborn is a Fake that tells nothing to keep but status, and whose
// destroy, while keep is set, leaves the instance; it hands no state to
// the Fake for calls without a resource.
type stubborn struct {
	providertest.Fake
	mu   sync.Mutex
	keep bool
}

func (p *stubborn) Call(ctx context.Context, req providers.Request) (providers.Response, error) {
	p.mu.Lock()
	keep := p.keep
	p.mu.Unlock()
	if req.Mode == providers.ModeDestroy && keep {
		return providers.Response{}, nil
	}
	if req.Resource == "" && req.InstanceID != "" {
		// Calls by id alone carry no state; hand the Fake the one it
		// wants.
		req.State = []byte(`{"instance_id":"` + req.InstanceID + `"}`)
	}
	return p.Fake.Call(ctx, req)
}

func TestOrphanRowRemove(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	v := e.running("one")
	e.call(v.ID, providers.Request{Mode: providers.ModeDestroy, InstanceID: v.InstanceID})
	items := e.checkNow()
	wantKinds(t, items, "orphan_row "+v.InstanceID+" "+v.ID)
	if items[0].VM == nil || items[0].VM.Name != "one" {
		t.Fatalf("item = %+v", items[0])
	}
	if _, err := e.svc.Destroy(e.Ctx, items[0].ID); !errors.Is(err, ErrKind) {
		t.Fatalf("Destroy = %v", err)
	}
	if _, err := e.svc.Adopt(e.Ctx, items[0].ID, AdoptInput{}); !errors.Is(err, ErrKind) {
		t.Fatalf("Adopt = %v", err)
	}
	got, err := e.svc.Remove(e.Ctx, items[0].ID)
	check(t, err)
	if got.State != vms.StateTerminated || !strings.Contains(got.Error, "no longer lists") {
		t.Fatalf("removed = %+v", got)
	}
	wantKinds(t, e.checkNow())
	if e.audits("vm.remove") != 1 {
		t.Fatal("no vm.remove entry")
	}
	if _, err := e.svc.Remove(e.Ctx, items[0].ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Remove again = %v", err)
	}
	// Removing a server no longer in a state that allows it is refused.
	if _, err := e.Service.RemoveOrphan(e.Ctx, v.ID, v.InstanceID); !errors.Is(err, vms.ErrState) {
		t.Fatalf("RemoveOrphan = %v", err)
	}
}

// A removed server with volumes holds them, off the list, until its
// instance is found gone twice more. The removal itself asks nothing.
func TestOrphanRowRemoveWithVolumes(t *testing.T) {
	t.Parallel()
	f := &providertest.Fake{Name: "fake", Volumes: true}
	e := newEnv(t, f)
	v := e.running("one")
	f.Lose(v.InstanceID)
	items := e.checkNow()
	wantKinds(t, items, "orphan_row "+v.InstanceID+" "+v.ID)
	f.ForgetCalls()
	got, err := e.svc.Remove(e.Ctx, items[0].ID)
	check(t, err)
	if !got.Removing() || len(f.Calls()) != 0 || e.audits("vm.remove") != 1 {
		t.Fatalf("removed = %+v, called %v", got, f.Calls())
	}
	wantKinds(t, e.checkNow())
	active, err := e.Queue.ActiveForVM(e.Ctx, v.ID)
	check(t, err)
	if len(active) != 1 || active[0].Kind != vms.KindTerminate {
		t.Fatalf("jobs = %+v", active)
	}
	for _, held := range []int{2, 0} {
		if err := e.Run(active[0]); (err != nil) != (held > 0) {
			t.Fatalf("the job = %v", err)
		}
		vols, err := e.Service.VMVolumes(e.Ctx, v.ID)
		check(t, err)
		if len(vols) != held {
			t.Fatalf("%d volumes held, want %d", len(vols), held)
		}
		e.Clock.Advance(jobs.DeferWait)
	}
	got, err = e.Service.Get(e.Ctx, v.ID)
	check(t, err)
	if got.State != vms.StateTerminated || e.audits("vm.remove") != 1 {
		t.Fatalf("ended = %+v", got)
	}
}

func TestOrphanRowRelink(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	v := e.running("one")
	e.call(v.ID, providers.Request{Mode: providers.ModeDestroy, InstanceID: v.InstanceID})
	other := e.orphan(ghost)
	items := e.checkNow()
	wantKinds(t, items, "orphan_resource "+other+" "+ghost, "orphan_row "+v.InstanceID+" "+v.ID)
	if _, err := e.svc.Relink(e.Ctx, items[1].ID, "i-404"); err == nil {
		t.Fatal("Relink to an instance that isn't an orphan worked")
	}
	got, err := e.svc.Relink(e.Ctx, items[1].ID, other)
	check(t, err)
	if got.InstanceID != other || got.State != vms.StateRunning {
		t.Fatalf("relinked = %+v", got)
	}
	// The instance is the server's now; it was made for the ghost's
	// resource, which nothing else names.
	wantKinds(t, e.checkNow())
	if e.audits("vm.relink") != 1 {
		t.Fatal("no vm.relink entry")
	}
}

func TestStateMismatch(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	v := e.running("one")
	e.call(v.ID, providers.Request{Mode: providers.ModeStop, InstanceID: v.InstanceID})
	items := e.checkNow()
	wantKinds(t, items, "state_mismatch "+v.InstanceID+" "+v.ID)
	if items[0].InstanceState != providers.StateStopped {
		t.Fatalf("item = %+v", items[0])
	}
	for _, err := range []error{
		func() error { _, err := e.svc.Destroy(e.Ctx, items[0].ID); return err }(),
		func() error { _, err := e.svc.Remove(e.Ctx, items[0].ID); return err }(),
	} {
		if !errors.Is(err, ErrKind) {
			t.Fatalf("action = %v", err)
		}
	}
	// The row isn't changed, and the item clears once they agree.
	if got, _ := e.Service.Get(e.Ctx, v.ID); got.State != vms.StateRunning {
		t.Fatalf("state = %s", got.State)
	}
	e.call(v.ID, providers.Request{Mode: providers.ModeStart, InstanceID: v.InstanceID})
	wantKinds(t, e.checkNow())
}

func TestCompareSkipsUnsettled(t *testing.T) {
	t.Parallel()
	started := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	before, after := started.Add(-time.Second), started.Add(time.Second)
	inst := func(id, vm, state string) providers.Instance {
		return providers.Instance{InstanceID: id, State: state, Labels: map[string]string{vms.LabelInstallation: "I", vms.LabelVM: vm}}
	}
	rows := map[string]row{
		"a": {id: "a", provider: "p", instance: "i-a", state: vms.StateRunning, updated: after},
		"b": {id: "b", provider: "p", instance: "i-b", state: vms.StateStopped, updated: after},
		"c": {id: "c", provider: "p", state: vms.StateTerminated, updated: after},
		"d": {id: "d", provider: "q", instance: "i-d", state: vms.StateRunning, updated: before},
		"e": {id: "e", provider: "p", state: vms.StateProvisioning, updated: before},
		"f": {id: "f", provider: "p", state: vms.StateFailed, updated: before},
	}
	got := compare("I", "p", started, []providers.Instance{
		inst("i-a", "a", providers.StateStopped), // changed since: not a mismatch
		inst("i-c", "c", providers.StateRunning), // terminated since: skipped
		inst("i-d", "d", providers.StateRunning), // another provider's server: an orphan here
		inst("", "e", providers.StatePending),    // being made
		inst("i-f", "f", providers.StateRunning), // a failed server's own: terminate destroys it
		inst("i-g", "g", providers.StateGone),    // gone
		{InstanceID: "i-h", State: providers.StateRunning, Labels: map[string]string{vms.LabelInstallation: "other"}},
	}, rows)
	if len(got) != 1 || got[0].kind != OrphanResource || got[0].instance != "i-d" {
		t.Fatalf("compare = %+v", got)
	}
}

func TestAdoptKeepsLabelIDAndRevokes(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	v := e.running("one")
	serial := e.AgentSerial(v.ID)
	if serial == "" {
		t.Fatal("no agent certificate")
	}
	// The database lost the row, as a restore from an older backup
	// would, but kept the agent's certificate.
	_, err := e.Store.DB().Exec(`DELETE FROM vms WHERE id = ?`, v.ID)
	check(t, err)
	items := e.checkNow()
	wantKinds(t, items, "orphan_resource "+v.InstanceID+" "+v.ID)
	// The template must use the instance's provider, and the owner must
	// exist.
	e.Config.Providers = append(e.Config.Providers, e.Config.Providers[0])
	e.Config.Providers[1].Name = "other"
	e.CreateTemplate("elsewhere", `{"provider": "other", "image": "x", "regions": ["local"]}`)
	for _, in := range []AdoptInput{
		{Owner: "bob", Template: "elsewhere", Name: "back"},
		{Owner: "nobody", Template: "go-dev", Name: "back"},
		{Owner: "bob", Template: "missing", Name: "back"},
		{Owner: "bob", Template: "go-dev", Name: "Bad Name"},
		{Owner: "bob", Template: "go-dev", Name: "back", Region: "mars"},
	} {
		if _, err := e.svc.Adopt(e.Ctx, items[0].ID, in); err == nil {
			t.Fatalf("Adopt(%+v) worked", in)
		}
	}
	// The other provider is the same Fake, which would list the instance
	// again.
	e.Config.Providers = e.Config.Providers[:1]
	got, err := e.svc.Adopt(e.Ctx, items[0].ID, AdoptInput{Owner: "bob", Template: "go-dev", Name: "back"})
	check(t, err)
	if got.ID != v.ID || got.OwnerID != vmstest.Bob || got.State != vms.StateBootstrapping || got.InstanceID != v.InstanceID ||
		got.Region != "local" {
		t.Fatalf("adopted = %+v", got)
	}
	// The old agent can't take the adopted server over: its certificate
	// is revoked, so it must join afresh.
	var revoked bool
	check(t, e.Store.ReadDB().QueryRow(`SELECT revoked_at IS NOT NULL FROM agent_certs WHERE serial = ?`, serial).Scan(&revoked))
	if !revoked {
		t.Fatal("the earlier agent's certificate is still valid")
	}
	var live int
	check(t, e.Store.ReadDB().QueryRow(`SELECT count(*) FROM agent_certs WHERE agent_id = ? AND revoked_at IS NULL`, v.ID).Scan(&live))
	if live != 0 {
		t.Fatalf("%d certificates of the adopted id are still valid", live)
	}
	wantKinds(t, e.checkNow())
	if e.audits("vm.adopt") != 1 {
		t.Fatal("no vm.adopt entry")
	}
}

func TestAdoptNewIDWhenTaken(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	v := e.running("one")
	_, job, err := e.Service.Terminate(e.Ctx, v.ID)
	check(t, err)
	e.RunOK(job)
	id := e.orphan(v.ID)
	e.call(v.ID, providers.Request{Mode: providers.ModeStop, InstanceID: id})
	items := e.checkNow()
	got, err := e.svc.Adopt(e.Ctx, items[0].ID, AdoptInput{Owner: vmstest.Ada, Template: "go-dev", Name: "two", Region: "remote"})
	check(t, err)
	if got.ID == v.ID || got.State != vms.StateStopped || got.Region != "remote" {
		t.Fatalf("adopted = %+v", got)
	}
	// The same instance can't be adopted twice.
	_, err = e.Service.Adopt(e.Ctx, vms.AdoptRequest{ProviderID: got.ProviderID, InstanceID: id, Owner: "ada", Template: "go-dev",
		Name: "three"})
	if !errors.Is(err, vms.ErrState) {
		t.Fatalf("second adopt = %v", err)
	}
	if _, err := e.Service.Adopt(e.Ctx, vms.AdoptRequest{Name: "x"}); err == nil {
		t.Fatal("adopting no instance worked")
	}
	// A name the owner uses is refused.
	_, err = e.Service.Adopt(e.Ctx, vms.AdoptRequest{ProviderID: got.ProviderID, InstanceID: "i-99", Owner: "ada",
		Template: "go-dev", Name: "two"})
	if !errors.Is(err, vms.ErrNameTaken) {
		t.Fatalf("adopt with a taken name = %v", err)
	}
}

func TestListFailureAndUnsupported(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	e.orphan(ghost)
	wantKinds(t, e.checkNow(), "orphan_resource i-1 "+ghost)
	// A failed list keeps the items and says why.
	e.Fake.FailNext(providers.ModeList, errors.New("boom"))
	items := e.checkNow()
	wantKinds(t, items, "orphan_resource i-1 "+ghost)
	_, checks, err := e.svc.List(e.Ctx)
	check(t, err)
	if len(checks) != 1 || checks[0].Error == "" {
		t.Fatalf("checks = %+v", checks)
	}
	// A provider without list has nothing to check.
	e.Fake.FailNext(providers.ModeList, &providers.Error{Provider: "fake", Mode: providers.ModeList, Kind: providers.KindUnsupported,
		Err: providers.ErrUnsupported})
	wantKinds(t, e.checkNow())
	_, checks, _ = e.svc.List(e.Ctx)
	if !checks[0].Unsupported || checks[0].Error != "" {
		t.Fatalf("checks = %+v", checks)
	}
	// A removed provider's items and check go with it.
	wantKinds(t, e.checkNow(), "orphan_resource i-1 "+ghost)
	e.Config.Providers = nil
	wantKinds(t, e.checkNow())
	if _, checks, _ = e.svc.List(e.Ctx); len(checks) != 0 {
		t.Fatalf("checks = %+v", checks)
	}
}

func TestDestroyFailures(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	e.orphan(ghost)
	items := e.checkNow()
	job, err := e.svc.Destroy(e.Ctx, items[0].ID)
	check(t, err)
	e.Fake.FailNext(providers.ModeDestroy, errors.New("boom"))
	if err := e.svc.runDestroy(e.Ctx, job); err == nil || jobs.IsPermanent(err) {
		t.Fatalf("runDestroy = %v", err)
	}
	e.Fake.FailNext(providers.ModeStatus, errors.New("bang"))
	if err := e.svc.runDestroy(e.Ctx, job); err == nil || jobs.IsPermanent(err) {
		t.Fatalf("runDestroy = %v", err)
	}
	e.Fake.FailNext(providers.ModeDestroy, &providers.Error{Provider: "fake", Mode: providers.ModeDestroy,
		Kind: providers.KindUnsupported, Err: providers.ErrUnsupported})
	if err := e.svc.runDestroy(e.Ctx, job); !jobs.IsPermanent(err) {
		t.Fatalf("runDestroy = %v", err)
	}
	bad := job
	bad.Payload = []byte(`[]`)
	if err := e.svc.runDestroy(e.Ctx, bad); !jobs.IsPermanent(err) {
		t.Fatalf("runDestroy of a bad payload = %v", err)
	}
	gone := job
	gone.Payload = []byte(`{"provider_id": "config:gone", "instance_id": "i-1"}`)
	if err := e.svc.runDestroy(e.Ctx, gone); !jobs.IsPermanent(err) {
		t.Fatalf("runDestroy for a deleted provider = %v", err)
	}
}

func TestCheckNowAndRun(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	job, err := e.svc.CheckNow(e.Ctx)
	check(t, err)
	again, err := e.svc.CheckNow(e.Ctx)
	check(t, err)
	if again.ID != job.ID {
		t.Fatal("a second check was enqueued while one is pending")
	}
	if e.audits("reconcile.check") != 2 {
		t.Fatal("CheckNow wasn't audited")
	}
	check(t, e.svc.runCheck(e.Ctx, job))
	e.finish(job)

	// Run checks at startup.
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { e.svc.Run(ctx); close(done) }()
	check(t, e.Clock.BlockUntil(ctx, 1))
	first := e.pending()
	if first == "" {
		t.Fatal("Run didn't check at startup")
	}
	e.finishID(first)
	cancel()
	<-done

	// Then every interval.
	last := e.Clock.Now()
	e.Clock.Advance(9 * time.Minute)
	if got := e.svc.due(e.Ctx, last); !got.Equal(last) || e.pending() != "" {
		t.Fatal("a check ran before the interval")
	}
	e.Clock.Advance(time.Minute)
	if got := e.svc.due(e.Ctx, last); !got.Equal(e.Clock.Now()) || e.pending() == "" {
		t.Fatal("no check after the interval")
	}
	e.finishID(e.pending())
	// Off checks no more.
	e.Config.Reconcile.Interval = 0
	e.Clock.Advance(time.Hour)
	if e.svc.due(e.Ctx, last); e.pending() != "" {
		t.Fatal("a check ran with the interval off")
	}
}

// pending returns the pending check job's id, or "".
func (e *env) pending() string {
	var id string
	_ = e.Store.ReadDB().QueryRow(`SELECT id FROM jobs WHERE kind = ? AND state = 'pending'`, KindCheck).Scan(&id)
	return id
}

func (e *env) finish(job jobs.Job) { e.finishID(job.ID) }

func (e *env) finishID(id string) {
	e.t.Helper()
	_, err := e.Store.DB().Exec(`UPDATE jobs SET state = 'succeeded', finished_at = ? WHERE id = ?`, e.Clock.Now(), id)
	check(e.t, err)
}
