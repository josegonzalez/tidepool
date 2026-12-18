package vms_test

import (
	"context"
	"database/sql"
	"errors"
	"testing"

	"github.com/josegonzalez/tidepool/internal/providers"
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

	// Keys pinned for the label's id, as a restored database may hold,
	// are forgotten when the id is kept.
	if _, err := e.Store.DB().Exec(`INSERT INTO host_keys (id, target_kind, target_id, algorithm, public_key, fingerprint, source,
		state, seen_at) VALUES ('k', 'vm', ?, 'ssh-ed25519', 'x', 'SHA256:x', 'agent', 'pinned', ?)`, labelID, e.Clock.Now()); err != nil {
		t.Fatal(err)
	}
	v, err := e.svc.Adopt(e.ctx, e.adoptReq("back"))
	if err != nil {
		t.Fatal(err)
	}
	var keys int
	if err := e.Store.ReadDB().QueryRow(`SELECT count(*) FROM host_keys`).Scan(&keys); err != nil || keys != 0 {
		t.Errorf("host keys after adopting = %d, %v", keys, err)
	}
	if v.ID != labelID || v.OwnerID != vmstest.Bob || v.State != vms.StateBootstrapping || v.Region != "local" || v.InstanceID != "i-99" {
		t.Fatalf("adopted = %+v", v)
	}
	if got, err := e.svc.Get(e.ctx, labelID); err != nil || got.Name != "back" {
		t.Fatalf("get = %+v, %v", got, err)
	}
	// The label names a live server now, so the instance is refused, as
	// is one labelled for it; without the label, the instance and the
	// name are taken.
	if _, err := e.svc.Adopt(e.ctx, e.adoptReq("again")); !errors.Is(err, vms.ErrLabelled) {
		t.Errorf("second adopt = %v", err)
	}
	req = e.adoptReq("again")
	req.LabelVM = ""
	if _, err := e.svc.Adopt(e.ctx, req); !errors.Is(err, vms.ErrState) {
		t.Errorf("adopt of a recorded instance = %v", err)
	}
	req = e.adoptReq("back")
	req.InstanceID, req.LabelVM = "i-100", "not a server id"
	if _, err := e.svc.Adopt(e.ctx, req); !errors.Is(err, vms.ErrNameTaken) {
		t.Errorf("adopt with a taken name = %v", err)
	}
	// An instance without a server id label gets a new id, and a stopped
	// instance makes a stopped server.
	req = e.adoptReq("other")
	req.InstanceID, req.Running, req.Owner, req.LabelVM = "i-101", false, vmstest.Ada, ""
	v, err = e.svc.Adopt(e.ctx, req)
	if err != nil || v.ID == labelID || v.State != vms.StateStopped || v.OwnerName != "ada" {
		t.Fatalf("adopted = %+v, %v", v, err)
	}
}

// labelledInstance makes an instance at the Fake labelled for the server
// id, with its state in that id's resource, and returns its id.
func (e *env) labelledInstance(id string) string {
	e.t.Helper()
	resp, err := e.Providers.Call(e.ctx, "fake", "vm:"+id, providers.Request{Mode: providers.ModeCreate,
		Labels: map[string]string{vms.LabelInstallation: e.svc.Installation(), vms.LabelVM: id}})
	if err != nil {
		e.t.Fatal(err)
	}
	var res providers.CreateResult
	_ = resp.Decode(&res)
	return res.InstanceID
}

// works reports whether the Fake stops the instance as the server's
// resource, which it does only with the instance's own state there.
func (e *env) works(id, instance string) bool {
	e.t.Helper()
	_, err := e.Providers.Call(e.ctx, "fake", "vm:"+id, providers.Request{Mode: providers.ModeStop, InstanceID: instance})
	return err == nil
}

func TestAdoptTakesTheLabelsState(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	// The label names a terminated server: the new server gets a new id
	// and the state that server's resource holds.
	gone := e.running()
	e.exec(`UPDATE vms SET state = 'terminated' WHERE id = ?`, gone.ID)
	req := e.adoptReq("back")
	req.InstanceID, req.LabelVM = gone.InstanceID, gone.ID
	v, err := e.svc.Adopt(e.ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	if v.ID == gone.ID || !e.works(v.ID, gone.InstanceID) {
		t.Errorf("adopted %+v without the instance's state", v)
	}
	if st, _ := e.Providers.State(e.ctx, "fake", "vm:"+gone.ID); st != nil {
		t.Errorf("state left behind: %s", st)
	}

	// Two adoptions of one free label: the one that loses finds it taken
	// after revoking, and is refused rather than failing.
	free := e.running()
	e.exec(`DELETE FROM vms WHERE id = ?`, free.ID)
	other := e.running()
	e.exec(`CREATE TRIGGER race AFTER UPDATE ON agent_certs BEGIN UPDATE vms SET id = '` + free.ID + `' WHERE id = '` +
		other.ID + `'; END`)
	req = e.adoptReq("raced")
	req.InstanceID, req.LabelVM = "i-77", free.ID
	if _, err := e.svc.Adopt(e.ctx, req); !errors.Is(err, vms.ErrLabelled) {
		t.Errorf("raced adopt = %v", err)
	}
	e.exec(`DROP TRIGGER race`)

	// Moving the state can fail.
	e.exec(`UPDATE vms SET state = 'terminated' WHERE id = ?`, free.ID)
	drop := e.fault("UPDATE ON provider_state", "")
	req = e.adoptReq("moved")
	req.InstanceID, req.LabelVM = "i-78", free.ID
	if _, err := e.svc.Adopt(e.ctx, req); err == nil {
		t.Error("adopted without moving the state")
	}
	drop()
}

func TestRelinkTakesTheLabelsState(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	v := e.running()
	inst := e.labelledInstance(labelID)
	if e.works(v.ID, inst) {
		t.Fatal("the Fake works without the instance's state")
	}
	// An instance labelled for a live server is that server's.
	w := e.running()
	if _, err := e.svc.Relink(e.ctx, v.ID, vms.RelinkRequest{InstanceID: "i-55", LabelVM: w.ID}); !errors.Is(err, vms.ErrLabelled) {
		t.Errorf("relink to a live server's instance = %v", err)
	}
	drop := e.fault("UPDATE ON provider_state", "")
	if _, err := e.svc.Relink(e.ctx, v.ID, vms.RelinkRequest{InstanceID: inst, LabelVM: labelID}); err == nil {
		t.Error("relinked without moving the state")
	}
	drop()
	got, err := e.svc.Relink(e.ctx, v.ID, vms.RelinkRequest{InstanceID: inst, LabelVM: labelID})
	if err != nil || got.InstanceID != inst {
		t.Fatalf("relinked = %+v, %v", got, err)
	}
	if !e.works(v.ID, inst) {
		t.Error("the server didn't take the instance's state")
	}
	if st, _ := e.Providers.State(e.ctx, "fake", "vm:"+labelID); st != nil {
		t.Errorf("state left behind: %s", st)
	}
	// An instance labelled for the server itself keeps the server's state.
	again := e.labelledInstance(w.ID)
	e.exec(`DELETE FROM provider_state WHERE resource_key LIKE ?`, "%/vm:"+w.ID)
	if got, err := e.svc.Relink(e.ctx, w.ID, vms.RelinkRequest{InstanceID: again, LabelVM: w.ID}); err != nil || got.InstanceID != again {
		t.Fatalf("relinked to its own label = %+v, %v", got, err)
	}
	// A provider that's gone can't be called.
	e.exec(`UPDATE vms SET provider_id = 'gone' WHERE id = ?`, w.ID)
	if _, err := e.svc.Relink(e.ctx, w.ID, vms.RelinkRequest{InstanceID: "i-56", LabelVM: ""}); err == nil {
		t.Error("relinked at a provider that's gone")
	}
	// A held resource makes a cancelled caller give up.
	unlock, err := e.Providers.LockState(e.ctx, "fake", "vm:"+v.ID)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(e.ctx)
	cancel()
	if _, err := e.svc.Relink(ctx, v.ID, vms.RelinkRequest{InstanceID: "i-57", LabelVM: ""}); err == nil {
		t.Error("relinked while the resource was held")
	}
	req := e.adoptReq("held")
	req.InstanceID, req.LabelVM = "i-58", v.ID
	e.exec(`UPDATE vms SET state = 'terminated' WHERE id = ?`, v.ID)
	if _, err := e.svc.Adopt(ctx, req); err == nil {
		t.Error("adopted while the resource was held")
	}
	unlock()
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

func TestGuards(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	no := errors.New("no")
	guard := func(context.Context, *sql.Tx) error { return no }
	req := e.adoptReq("guarded")
	req.Guard = guard
	if _, err := e.svc.Adopt(e.ctx, req); !errors.Is(err, no) {
		t.Errorf("guarded Adopt = %v", err)
	}
	v := e.running()
	if _, err := e.svc.Relink(e.ctx, v.ID, vms.RelinkRequest{InstanceID: "i-9", Guard: guard}); !errors.Is(err, no) {
		t.Errorf("guarded Relink = %v", err)
	}
	if got, _ := e.svc.Get(e.ctx, v.ID); got.InstanceID != v.InstanceID {
		t.Errorf("a refused relink changed the instance: %+v", got)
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
	if _, err := e.svc.Relink(e.ctx, v.ID, vms.RelinkRequest{InstanceID: "", LabelVM: ""}); !errors.As(err, &ie) {
		t.Errorf("Relink to nothing = %v", err)
	}
	w := e.running()
	if _, err := e.svc.Relink(e.ctx, v.ID, vms.RelinkRequest{InstanceID: w.InstanceID, LabelVM: ""}); !errors.As(err, &ie) {
		t.Errorf("Relink to another server's instance = %v", err)
	}
	if _, err := e.svc.Relink(e.ctx, "nope", vms.RelinkRequest{InstanceID: "i-9", LabelVM: ""}); !errors.Is(err, vms.ErrNotFound) {
		t.Errorf("Relink of no server = %v", err)
	}
	for _, event := range []string{"UPDATE ON vms", "INSERT ON vm_events", "INSERT ON audit_events", "INSERT ON activity_events"} {
		drop := e.fault(event, "")
		if _, err := e.svc.Relink(e.ctx, v.ID, vms.RelinkRequest{InstanceID: "i-9", LabelVM: ""}); err == nil {
			t.Errorf("%s: relinked", event)
		}
		drop()
	}
	got, err := e.svc.Relink(e.ctx, v.ID, vms.RelinkRequest{InstanceID: "i-9", LabelVM: ""})
	if err != nil || got.InstanceID != "i-9" || got.State != vms.StateRunning {
		t.Fatalf("relinked = %+v, %v", got, err)
	}

	for _, event := range []string{"UPDATE ON vms", "INSERT ON audit_events", "INSERT ON activity_events"} {
		drop := e.fault(event, "")
		if _, err := e.svc.RemoveOrphan(e.ctx, v.ID, "i-9"); err == nil {
			t.Errorf("%s: removed", event)
		}
		drop()
	}
	drop := e.fault("UPDATE ON agent_certs", "")
	if _, err := e.svc.RemoveOrphan(e.ctx, v.ID, "i-9"); err == nil {
		t.Error("removed without revoking")
	}
	drop()
	// A server that records another instance than the one it was found
	// without, as it was re-linked since, is refused.
	if _, err := e.svc.RemoveOrphan(e.ctx, w.ID, "i-other"); !errors.Is(err, vms.ErrState) {
		t.Errorf("remove of a re-linked server = %v", err)
	}
	// The failure above left it terminated; the next is removed fully.
	gone, err := e.svc.RemoveOrphan(e.ctx, w.ID, w.InstanceID)
	if err != nil || gone.State != vms.StateTerminated || gone.Error == "" {
		t.Fatalf("removed = %+v, %v", gone, err)
	}
	if st, _ := e.Providers.State(e.ctx, "fake", "vm:"+w.ID); st != nil {
		t.Errorf("state kept: %s", st)
	}
	if _, err := e.svc.RemoveOrphan(e.ctx, w.ID, w.InstanceID); !errors.Is(err, vms.ErrState) {
		t.Errorf("second remove = %v", err)
	}
	if _, err := e.svc.Relink(e.ctx, w.ID, vms.RelinkRequest{InstanceID: "i-10", LabelVM: ""}); !errors.Is(err, vms.ErrState) {
		t.Errorf("relink of a removed server = %v", err)
	}
	if _, err := e.svc.RemoveOrphan(e.ctx, "nope", ""); !errors.Is(err, vms.ErrNotFound) {
		t.Errorf("remove of no server = %v", err)
	}
	e.exec(`DELETE FROM provider_state`)
	u := e.running()
	e.exec(`CREATE TRIGGER fault BEFORE DELETE ON provider_state BEGIN SELECT RAISE(ABORT, 'injected'); END`)
	if _, err := e.svc.RemoveOrphan(e.ctx, u.ID, u.InstanceID); err == nil {
		t.Error("removed without deleting the state")
	}
}
