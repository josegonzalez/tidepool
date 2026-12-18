package reconcile

import (
	"errors"
	"log/slog"
	"testing"

	"github.com/josegonzalez/tidepool/internal/jobs"
	"github.com/josegonzalez/tidepool/internal/providers"
	"github.com/josegonzalez/tidepool/internal/vms"
)

func (e *env) exec(q string, args ...any) {
	e.t.Helper()
	_, err := e.Store.DB().Exec(q, args...)
	check(e.t, err)
}

// fault makes writes of event on table fail.
func (e *env) fault(name, event string) {
	e.t.Helper()
	e.exec("CREATE TRIGGER " + name + " BEFORE " + event + " BEGIN SELECT RAISE(ABORT, 'injected'); END")
}

func TestNewDefaults(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	s := New(Options{Store: e.Store, Queue: jobs.New(e.Store, jobs.Options{}), Providers: e.Providers, VMs: e.Service})
	if s.clock == nil || s.log == nil {
		t.Fatal("no defaults")
	}
}

func TestProviderErr(t *testing.T) {
	t.Parallel()
	plain := errors.New("x")
	if err := providerErr(plain); err != plain {
		t.Fatalf("providerErr = %v", err)
	}
}

func TestResolveAfterServerMoved(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	v := e.running("one")
	e.call(v.ID, providers.Request{Mode: providers.ModeDestroy, InstanceID: v.InstanceID})
	other := e.orphan(ghost)
	items := e.checkNow()
	// The server is terminated before the admin acts on the stale list.
	_, _, err := e.Service.Terminate(e.Ctx, v.ID)
	check(t, err)
	if _, err := e.svc.Remove(e.Ctx, items[1].ID); !errors.Is(err, vms.ErrState) {
		t.Errorf("Remove = %v", err)
	}
	if _, err := e.svc.Relink(e.Ctx, items[1].ID, other); !errors.Is(err, vms.ErrState) {
		t.Errorf("Relink = %v", err)
	}
	if _, err := e.Service.Relink(e.Ctx, v.ID, vms.RelinkRequest{InstanceID: "", LabelVM: ""}); err == nil {
		t.Error("relinked to no instance")
	}
}

func TestRelinkTaken(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	v := e.running("one")
	w := e.running("two")
	e.call(v.ID, providers.Request{Mode: providers.ModeDestroy, InstanceID: v.InstanceID})
	var ie *vms.InvalidError
	if _, err := e.Service.Relink(e.Ctx, v.ID, vms.RelinkRequest{InstanceID: w.InstanceID, LabelVM: ""}); !errors.As(err, &ie) {
		t.Errorf("Relink to another server's instance = %v", err)
	}
	if _, err := e.Service.Relink(e.Ctx, "nope", vms.RelinkRequest{InstanceID: "x", LabelVM: ""}); !errors.Is(err, vms.ErrNotFound) {
		t.Errorf("Relink of no server = %v", err)
	}
}

func TestReadFaults(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	e.orphan(ghost)
	items := e.checkNow()
	job, err := e.svc.Destroy(e.Ctx, items[0].ID)
	check(t, err)

	e.exec(`ALTER TABLE jobs RENAME TO jobs_away`)
	if _, _, err := e.svc.List(e.Ctx); err == nil {
		t.Error("listed without the jobs")
	}
	if _, err := e.svc.Get(e.Ctx, items[0].ID); err == nil {
		t.Error("got an item without the jobs")
	}
	if _, err := e.svc.Destroy(e.Ctx, items[0].ID); err == nil {
		t.Error("destroyed without the jobs")
	}
	if _, err := e.svc.Adopt(e.Ctx, items[0].ID, AdoptInput{}); err == nil {
		t.Error("adopted without the jobs")
	}
	e.svc.enqueueLogged(e.Ctx)
	if _, err := e.svc.CheckNow(e.Ctx); err == nil {
		t.Error("checked without the jobs")
	}
	e.exec(`ALTER TABLE jobs_away RENAME TO jobs`)

	e.exec(`ALTER TABLE reconcile_checks RENAME TO checks_away`)
	if _, _, err := e.svc.List(e.Ctx); err == nil {
		t.Error("listed without the checks")
	}
	if err := e.svc.Check(e.Ctx); err == nil {
		t.Error("checked without the checks")
	}
	e.Fake.FailNext(providers.ModeList, errors.New("boom"))
	if err := e.svc.Check(e.Ctx); err == nil {
		t.Error("recorded a failed check without the checks")
	}
	e.exec(`ALTER TABLE checks_away RENAME TO reconcile_checks`)

	e.exec(`ALTER TABLE vms RENAME TO vms_away`)
	if err := e.svc.Check(e.Ctx); err == nil {
		t.Error("checked without the servers")
	}
	if _, _, err := e.svc.List(e.Ctx); err == nil {
		t.Error("listed without the servers")
	}
	if err := e.svc.runDestroy(e.Ctx, job); err == nil || jobs.IsPermanent(err) {
		t.Errorf("destroyed without the servers: %v", err)
	}
	e.exec(`ALTER TABLE vms_away RENAME TO vms`)

	e.exec(`ALTER TABLE needs_attention RENAME TO items_away`)
	if _, _, err := e.svc.List(e.Ctx); err == nil {
		t.Error("listed without the items")
	}
	if _, err := e.svc.Get(e.Ctx, items[0].ID); err == nil || errors.Is(err, ErrNotFound) {
		t.Errorf("got an item without the items: %v", err)
	}
	if _, err := e.svc.Relink(e.Ctx, items[0].ID, "x"); err == nil {
		t.Error("relinked without the items")
	}
	if err := e.svc.Check(e.Ctx); err == nil {
		t.Error("checked without the items")
	}
	e.svc.remove(e.Ctx, "x")
	e.exec(`ALTER TABLE items_away RENAME TO needs_attention`)

	e.exec(`ALTER TABLE providers RENAME TO providers_away`)
	if err := e.svc.Check(e.Ctx); err == nil {
		t.Error("checked without the providers")
	}
	if _, _, err := e.svc.List(e.Ctx); err == nil {
		t.Error("listed without the providers")
	}
	e.exec(`ALTER TABLE providers_away RENAME TO providers`)
}

func TestWriteFaults(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	e.svc.log = slog.New(slog.DiscardHandler)
	e.orphan(ghost)
	e.checkNow()

	e.fault("f1", "DELETE ON needs_attention")
	if err := e.svc.Check(e.Ctx); err == nil {
		t.Error("checked without deleting")
	}
	e.exec(`DROP TRIGGER f1`)
	e.fault("f2", "INSERT ON needs_attention")
	if err := e.svc.Check(e.Ctx); err == nil {
		t.Error("checked without inserting")
	}
	e.exec(`DROP TRIGGER f2`)
	e.fault("f3", "DELETE ON reconcile_checks")
	declared := e.Config.Providers
	e.Config.Providers = nil
	if err := e.svc.Check(e.Ctx); err == nil {
		t.Error("checked without deleting a gone provider's check")
	}
	e.exec(`DROP TRIGGER f3`)
	e.Config.Providers = declared
	check(t, e.svc.Check(e.Ctx))
	items, _, err := e.svc.List(e.Ctx)
	check(t, err)
	e.fault("f4", "UPDATE ON needs_attention")
	if _, err := e.svc.Destroy(e.Ctx, items[0].ID); err == nil {
		t.Error("destroyed without recording the job")
	}
	e.exec(`DROP TRIGGER f4`)
	// An item a check replaced meanwhile is gone.
	e.exec(`CREATE TRIGGER f5 BEFORE UPDATE ON needs_attention BEGIN DELETE FROM needs_attention WHERE id = old.id; SELECT RAISE(IGNORE); END`)
	if _, err := e.svc.Destroy(e.Ctx, items[0].ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("destroyed a replaced item: %v", err)
	}
	e.exec(`DROP TRIGGER f5`)
}
