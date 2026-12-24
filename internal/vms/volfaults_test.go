package vms_test

import (
	"errors"
	"testing"

	"github.com/josegonzalez/tidepool/internal/providers/providertest"
	"github.com/josegonzalez/tidepool/internal/vms"
	"github.com/josegonzalez/tidepool/internal/vms/vmstest"
)

// TestVolumeChangeRefusals covers what a change checks before it calls
// the provider.
func TestVolumeChangeRefusals(t *testing.T) {
	t.Parallel()
	e := volEnv(t, false)
	run := e.running()
	if paths, err := e.svc.MountPaths(e.ctx, run); err != nil || paths[vms.VolumeHome] != "/home/ada" || paths[vms.VolumeData] != "/workspace" {
		t.Errorf("mount paths = %v, %v", paths, err)
	}
	var se *vms.VolumeStateError
	_, err := e.svc.DetachVolume(e.ctx, e.volumesOf(run.ID)[vms.VolumeData].ID)
	if !errors.As(err, &se) || err.Error() != "vms: "+se.Problem {
		t.Errorf("detach from a running server = %v", err)
	}
	_, da := e.detachedData()
	c, _ := e.detachedData()
	e.exec(`UPDATE volumes SET region = 'remote' WHERE id = ?`, da.ID)
	if _, err := e.svc.AttachVolume(e.ctx, da.ID, c.ID); !errors.As(err, &se) {
		t.Errorf("attach across regions = %v", err)
	}
	e.exec(`UPDATE volumes SET region = 'local', owner_id = ? WHERE id = ?`, vmstest.Bob, da.ID)
	if _, err := e.svc.AttachVolume(e.ctx, da.ID, c.ID); !errors.Is(err, vms.ErrNotFound) {
		t.Errorf("attach to another owner's server = %v", err)
	}
	e.exec(`UPDATE volumes SET owner_id = ?, provider_id = 'nope' WHERE id = ?`, vmstest.Ada, da.ID)
	if _, err := e.svc.GrowVolume(e.ctx, da.ID, 60<<30); err == nil {
		t.Error("grew a volume of a provider that doesn't exist")
	}
	if got, _ := e.svc.GetVolume(e.ctx, da.ID); got.State != vms.VolumeAvailable || got.Error == "" {
		t.Errorf("after the missing provider = %+v", got)
	}
}

// TestVolumeFaults covers the database failing a volume's records.
func TestVolumeFaults(t *testing.T) {
	t.Parallel()
	e := volEnv(t, false)
	_, da := e.detachedData()
	c, _ := e.detachedData()

	drop := e.fault("UPDATE ON volumes", "NEW.resize_bytes IS NOT NULL")
	if _, err := e.svc.GrowVolume(e.ctx, da.ID, 60<<30); err == nil {
		t.Error("grew without holding the size")
	}
	drop()
	drop = e.fault("UPDATE ON volumes", "NEW.state = 'available' AND OLD.state = 'resizing'")
	if _, err := e.svc.GrowVolume(e.ctx, da.ID, 60<<30); err == nil {
		t.Error("grew without recording it")
	}
	drop()
	e.exec(`UPDATE volumes SET state = 'available', resize_bytes = NULL WHERE id = ?`, da.ID)
	drop = e.fault("UPDATE ON volumes", "NEW.attached_vm_id IS NOT NULL AND OLD.attached_vm_id IS NULL")
	if _, err := e.svc.AttachVolume(e.ctx, da.ID, c.ID); err == nil {
		t.Error("attached without holding the server")
	}
	drop()
	drop = e.fault("UPDATE ON volumes", "NEW.state = 'attached' AND OLD.state = 'attaching'")
	if _, err := e.svc.AttachVolume(e.ctx, da.ID, c.ID); err == nil {
		t.Error("attached without recording it")
	}
	drop()

	// A terminate whose volumes can't be released fails, and runs again.
	v := e.stopped()
	_, job, err := e.svc.Terminate(e.ctx, v.ID)
	if err != nil {
		t.Fatal(err)
	}
	drop = e.fault("UPDATE ON volumes", "NEW.attached_vm_id IS NULL")
	if err := e.run(job); err == nil {
		t.Error("terminated without releasing the volumes")
	}
	drop()

	// A create whose volumes can't be recorded fails.
	drop = e.fault("INSERT ON volumes", "")
	if _, _, err := e.svc.Create(e.ctx, e.ada, vms.CreateRequest{Name: "new"}); err == nil {
		t.Error("created without recording its volumes")
	}
	drop()

	// Volumes that can't be read fail what reads them.
	e.exec(`ALTER TABLE volumes RENAME TO away`)
	if _, err := e.svc.Volumes(e.ctx, vmstest.Ada); err == nil {
		t.Error("listed volumes without the table")
	}
	if _, err := e.svc.GetVolume(e.ctx, da.ID); err == nil {
		t.Error("read a volume without the table")
	}
	if _, _, err := e.svc.Create(e.ctx, e.ada, vms.CreateRequest{Name: "other"}); err == nil {
		t.Error("created without reading volumes")
	}
	e.exec(`ALTER TABLE away RENAME TO volumes`)
	if _, err := e.svc.HomeOf(e.ctx, "nope"); !errors.Is(err, vms.ErrNotFound) {
		t.Errorf("home of a missing server = %v", err)
	}
}

// TestNoVolumesFaults: a create on a provider without volumes whose
// volume rows can't be dropped fails, and runs again.
func TestNoVolumesFaults(t *testing.T) {
	t.Parallel()
	e := newEnvWith(t, &providertest.Fake{Name: "fake"})
	v, job := e.create(vms.CreateRequest{})
	drop := e.fault("DELETE ON volumes", "")
	if err := e.run(job); err == nil {
		t.Error("went on without dropping the volumes")
	}
	drop()
	e.wantState(v.ID, vms.StateProvisioning)
}
