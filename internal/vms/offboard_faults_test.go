package vms_test

import (
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/jobs"
	"github.com/josegonzalez/tidepool/internal/vms"
	"github.com/josegonzalez/tidepool/internal/vms/vmstest"
)

func TestOffboardFaults(t *testing.T) {
	t.Parallel()
	e := snapEnv(t)
	v, data := e.withData()
	e.snapshot(data.ID)
	e.disableDue(vmstest.Ada)
	drop := e.fault("UPDATE ON vms", "")
	if _, err := e.svc.StopUserServers(e.ctx, vmstest.Ada); err == nil {
		t.Error("stopped through a failing update")
	}
	if _, err := e.svc.DeleteUserData(e.ctx, vmstest.Ada); err == nil {
		t.Error("terminated through a failing update")
	}
	drop()
	e.exec(`ALTER TABLE vms RENAME TO vms_away`)
	if _, err := e.svc.StopUserServers(e.ctx, vmstest.Ada); err == nil {
		t.Error("stopped without a vms table")
	}
	if _, err := e.svc.DeleteUserData(e.ctx, vmstest.Ada); err == nil {
		t.Error("deleted without a vms table")
	}
	e.exec(`ALTER TABLE vms_away RENAME TO vms`)
	e.terminated(v.ID)
	for _, event := range []string{"UPDATE ON volumes", "UPDATE ON snapshots"} {
		drop := e.fault(event, "NEW.state = 'deleting'")
		if _, err := e.svc.DeleteUserData(e.ctx, vmstest.Ada); err == nil {
			t.Errorf("%s: deleted", event)
		}
		drop()
	}
	for _, table := range []string{"volumes", "snapshots", "templates"} {
		e.exec(`ALTER TABLE ` + table + ` RENAME TO away`)
		if _, err := e.svc.DeleteUserData(e.ctx, vmstest.Ada); err == nil {
			t.Errorf("deleted without %s", table)
		}
		e.exec(`ALTER TABLE away RENAME TO ` + table)
	}
	// The users table gone reads as an enabled owner.
	e.exec(`ALTER TABLE users RENAME TO away`)
	if _, err := e.svc.DeleteUserData(e.ctx, vmstest.Ada); err == nil {
		t.Error("deleted without users")
	}
	e.exec(`ALTER TABLE away RENAME TO users`)
	// Without a sync home, a missing sync table fails the last step.
	e.deleteData(vmstest.Ada)
	e.runKind(vms.KindVolumeDelete)
	e.runKind(vms.KindSnapshotDelete)
	e.exec(`ALTER TABLE home_transfers RENAME TO away`)
	if _, err := e.svc.DeleteUserData(e.ctx, vmstest.Ada); err == nil {
		t.Error("deleted without home_transfers")
	}
	e.exec(`ALTER TABLE away RENAME TO home_transfers`)
}

func TestSyncOffboardFaults(t *testing.T) {
	t.Parallel()
	e := newSyncEnv(t)
	v, _ := e.pushedHome(map[string]string{"a.txt": "a"})
	e.stopPushed(v.ID)
	e.exec(`UPDATE vms SET state = 'terminated', terminated_at = ? WHERE id = ?`, e.clock.Now().UTC(), v.ID)
	e.disableDue(vmstest.Ada)
	e.clock.Advance(6 * time.Minute)
	drop := e.fault("DELETE ON sync_homes", "")
	if _, err := e.svc.DeleteUserData(e.ctx, vmstest.Ada); err == nil {
		t.Error("deleted the rows through a failing delete")
	}
	drop()
	// Without object storage the home can't be deleted.
	e.ObjectStorage(e.store.Config(), "tp")
	cfg := *e.Config
	cfg.Storage.ObjectStorage.Bucket = ""
	e.Config = &cfg
	if _, err := e.svc.DeleteUserData(e.ctx, vmstest.Ada); err == nil {
		t.Error("deleted without object storage")
	}
}

func TestTransferFaults(t *testing.T) {
	t.Parallel()
	e := snapEnv(t)
	v, data := e.withData()
	e.snapshot(data.ID)
	e.terminated(v.ID)
	e.disable(vmstest.Ada)
	for _, event := range []string{"UPDATE ON volumes", "UPDATE ON snapshots", "INSERT ON audit_events", "INSERT ON activity_events"} {
		drop := e.fault(event, "")
		if _, err := e.svc.TransferUserData(e.ctx, vmstest.Ada, vmstest.Bob, false); err == nil {
			t.Errorf("%s: transferred", event)
		}
		drop()
	}
	for _, table := range []string{"users", "volumes", "snapshots", "home_transfers", "sync_homes", "quotas"} {
		e.exec(`ALTER TABLE ` + table + ` RENAME TO away`)
		if _, err := e.svc.TransferUserData(e.ctx, vmstest.Ada, vmstest.Bob, false); err == nil {
			t.Errorf("transferred without %s", table)
		}
		e.exec(`ALTER TABLE away RENAME TO ` + table)
	}
}

func TestHomeTransferFaults(t *testing.T) {
	t.Parallel()
	e := newSyncEnv(t)
	v, _ := e.pushedHome(map[string]string{"a.txt": "a"})
	e.stopPushed(v.ID)
	e.exec(`UPDATE vms SET state = 'terminated', terminated_at = ? WHERE id = ?`, e.clock.Now().UTC(), v.ID)
	e.disable(vmstest.Ada)
	e.clock.Advance(6 * time.Minute)
	for _, event := range []string{"INSERT ON home_transfers", "INSERT ON jobs"} {
		drop := e.fault(event, "")
		if _, err := e.svc.TransferUserData(e.ctx, vmstest.Ada, vmstest.Bob, false); err == nil {
			t.Errorf("%s: transferred", event)
		}
		drop()
	}
	if _, err := e.svc.TransferUserData(e.ctx, vmstest.Ada, vmstest.Bob, false); err != nil {
		t.Fatal(err)
	}
	job := e.pending(vms.KindHomeTransfer)[0]
	drop := e.fault("UPDATE ON sync_homes", "")
	if err := e.run(job); err == nil {
		t.Error("switched through a failing update")
	}
	drop()
	e.exec(`ALTER TABLE home_transfers RENAME TO away`)
	if err := e.run(job); err == nil {
		t.Error("ran without home_transfers")
	}
	e.exec(`ALTER TABLE away RENAME TO home_transfers`)
	bad := job
	bad.Payload = []byte(`{`)
	if err := e.svc.RunJob(e.ctx, bad); !jobs.IsPermanent(err) {
		t.Errorf("bad payload = %v", err)
	}
	e.runKind(vms.KindHomeTransfer)
	if c := e.count(`SELECT count(*) FROM home_transfers`); c != 0 {
		t.Errorf("transfers = %d", c)
	}
}
