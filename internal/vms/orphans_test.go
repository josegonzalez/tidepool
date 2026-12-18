package vms_test

import (
	"errors"
	"testing"

	"github.com/josegonzalez/tidepool/internal/vms"
	"github.com/josegonzalez/tidepool/internal/vms/vmstest"
)

const labelID = "aaaaaaaaaaaaaaaaaaaaaaaaaa"

func (e *env) adoptReq(name string) vms.AdoptRequest {
	pid, err := e.Providers.ID(e.ctx, "fake")
	if err != nil {
		e.t.Fatal(err)
	}
	return vms.AdoptRequest{ProviderID: pid, InstanceID: "i-99", Running: true, LabelVM: labelID, Owner: "bob",
		Template: "go-dev", Name: name}
}

func TestAdopt(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	bad := []func(*vms.AdoptRequest){
		func(r *vms.AdoptRequest) { r.InstanceID = "" },
		func(r *vms.AdoptRequest) { r.Name = "Not Valid" },
		func(r *vms.AdoptRequest) { r.Template = "missing" },
		func(r *vms.AdoptRequest) { r.ProviderID = "config:other" },
		func(r *vms.AdoptRequest) { r.Region = "mars" },
		func(r *vms.AdoptRequest) { r.Owner = "nobody" },
	}
	for i, change := range bad {
		req := e.adoptReq("back")
		change(&req)
		var ie *vms.InvalidError
		if _, err := e.svc.Adopt(e.ctx, req); !errors.As(err, &ie) {
			t.Errorf("case %d: Adopt = %v", i, err)
		}
	}
	// A template that can't be used.
	// A template that can't be used: its provider was removed.
	declared := e.Config.Providers
	e.Config.Providers = append(declared, declared[0])
	e.Config.Providers[1].Name = "spare"
	e.template("broken", `{"provider": "spare", "image": "x", "regions": ["local"]}`)
	e.Config.Providers = declared
	req := e.adoptReq("back")
	req.Template = "broken"
	if _, err := e.svc.Adopt(e.ctx, req); err == nil {
		t.Error("adopted with a broken template")
	}

	v, err := e.svc.Adopt(e.ctx, e.adoptReq("back"))
	if err != nil {
		t.Fatal(err)
	}
	if v.ID != labelID || v.OwnerID != vmstest.Bob || v.State != vms.StateBootstrapping || v.Region != "local" || v.InstanceID != "i-99" {
		t.Fatalf("adopted = %+v", v)
	}
	if got, err := e.svc.Get(e.ctx, labelID); err != nil || got.Name != "back" {
		t.Fatalf("get = %+v, %v", got, err)
	}
	// The instance, and the name, are taken now.
	if _, err := e.svc.Adopt(e.ctx, e.adoptReq("again")); !errors.Is(err, vms.ErrState) {
		t.Errorf("second adopt = %v", err)
	}
	req = e.adoptReq("back")
	req.InstanceID = "i-100"
	if _, err := e.svc.Adopt(e.ctx, req); !errors.Is(err, vms.ErrNameTaken) {
		t.Errorf("adopt with a taken name = %v", err)
	}
	// The label's id is taken, so another adoption gets a new id, and a
	// stopped instance makes a stopped server.
	req = e.adoptReq("other")
	req.InstanceID, req.Running, req.Owner = "i-101", false, vmstest.Ada
	v, err = e.svc.Adopt(e.ctx, req)
	if err != nil || v.ID == labelID || v.State != vms.StateStopped || v.OwnerName != "ada" {
		t.Fatalf("adopted = %+v, %v", v, err)
	}
}

func TestAdoptOrphanFaults(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	for i, event := range []string{"INSERT ON vms", "INSERT ON vm_events", "INSERT ON audit_events", "INSERT ON activity_events",
		"UPDATE ON agent_certs"} {
		req := e.adoptReq("back")
		req.InstanceID = "i-" + string(rune('a'+i))
		if event == "UPDATE ON agent_certs" {
			// Revoking fails only with a certificate to revoke.
			v := e.running()
			e.exec(`DELETE FROM vms WHERE id = ?`, v.ID)
			req.LabelVM = v.ID
		}
		drop := e.fault(event, "")
		if _, err := e.svc.Adopt(e.ctx, req); err == nil {
			t.Errorf("%s: adopted", event)
		}
		drop()
	}
	e.exec(`ALTER TABLE users RENAME TO users_away`)
	if _, err := e.svc.Adopt(e.ctx, e.adoptReq("back")); err == nil {
		t.Error("adopted without users")
	}
	e.exec(`ALTER TABLE users_away RENAME TO users`)
	e.exec(`ALTER TABLE vms RENAME TO vms_away`)
	if _, err := e.svc.Adopt(e.ctx, e.adoptReq("back")); err == nil {
		t.Error("adopted without servers")
	}
	e.exec(`ALTER TABLE vms_away RENAME TO vms`)
	e.exec(`ALTER TABLE templates RENAME TO templates_away`)
	if _, err := e.svc.Adopt(e.ctx, e.adoptReq("back")); err == nil {
		t.Error("adopted without templates")
	}
}

func TestRemoveAndRelink(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	v := e.running()
	if !vms.OrphanState(vms.StateRunning) || vms.OrphanState(vms.StateProvisioning) {
		t.Fatal("OrphanState")
	}
	// Relink checks the instance.
	var ie *vms.InvalidError
	if _, err := e.svc.Relink(e.ctx, v.ID, ""); !errors.As(err, &ie) {
		t.Errorf("Relink to nothing = %v", err)
	}
	w := e.running()
	if _, err := e.svc.Relink(e.ctx, v.ID, w.InstanceID); !errors.As(err, &ie) {
		t.Errorf("Relink to another server's instance = %v", err)
	}
	if _, err := e.svc.Relink(e.ctx, "nope", "i-9"); !errors.Is(err, vms.ErrNotFound) {
		t.Errorf("Relink of no server = %v", err)
	}
	for _, event := range []string{"UPDATE ON vms", "INSERT ON vm_events", "INSERT ON audit_events", "INSERT ON activity_events"} {
		drop := e.fault(event, "")
		if _, err := e.svc.Relink(e.ctx, v.ID, "i-9"); err == nil {
			t.Errorf("%s: relinked", event)
		}
		drop()
	}
	got, err := e.svc.Relink(e.ctx, v.ID, "i-9")
	if err != nil || got.InstanceID != "i-9" || got.State != vms.StateRunning {
		t.Fatalf("relinked = %+v, %v", got, err)
	}

	for _, event := range []string{"UPDATE ON vms", "INSERT ON audit_events", "INSERT ON activity_events"} {
		drop := e.fault(event, "")
		if _, err := e.svc.RemoveOrphan(e.ctx, v.ID); err == nil {
			t.Errorf("%s: removed", event)
		}
		drop()
	}
	drop := e.fault("UPDATE ON agent_certs", "")
	if _, err := e.svc.RemoveOrphan(e.ctx, v.ID); err == nil {
		t.Error("removed without revoking")
	}
	drop()
	// The failure above left it terminated; the next is removed fully.
	gone, err := e.svc.RemoveOrphan(e.ctx, w.ID)
	if err != nil || gone.State != vms.StateTerminated || gone.Error == "" {
		t.Fatalf("removed = %+v, %v", gone, err)
	}
	if st, _ := e.Providers.State(e.ctx, "fake", "vm:"+w.ID); st != nil {
		t.Errorf("state kept: %s", st)
	}
	if _, err := e.svc.RemoveOrphan(e.ctx, w.ID); !errors.Is(err, vms.ErrState) {
		t.Errorf("second remove = %v", err)
	}
	if _, err := e.svc.Relink(e.ctx, w.ID, "i-10"); !errors.Is(err, vms.ErrState) {
		t.Errorf("relink of a removed server = %v", err)
	}
	if _, err := e.svc.RemoveOrphan(e.ctx, "nope"); !errors.Is(err, vms.ErrNotFound) {
		t.Errorf("remove of no server = %v", err)
	}
	e.exec(`DELETE FROM provider_state`)
	u := e.running()
	e.exec(`CREATE TRIGGER fault BEFORE DELETE ON provider_state BEGIN SELECT RAISE(ABORT, 'injected'); END`)
	if _, err := e.svc.RemoveOrphan(e.ctx, u.ID); err == nil {
		t.Error("removed without deleting the state")
	}
}
