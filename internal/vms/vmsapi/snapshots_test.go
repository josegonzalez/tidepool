package vmsapi_test

import (
	"net/http"
	"testing"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/providers/providertest"
	"github.com/josegonzalez/tidepool/internal/vms"
	"github.com/josegonzalez/tidepool/internal/vms/vmstest"
)

// snapHarness is a harness whose Fake has volumes and snapshots.
func snapHarness(t *testing.T) *harness {
	t.Helper()
	return newHarnessOn(t, vmstest.New(t, &providertest.Fake{Name: "fake", Volumes: true, Snapshots: true}))
}

func TestSnapshotsAPI(t *testing.T) {
	t.Parallel()
	h := snapHarness(t)
	a := h.stoppedServer("alpha")
	data := dataVolume(t, a)
	var n gen.Snapshot
	h.expect("bob", http.MethodPost, "/api/volumes/"+data.Id+"/snapshots", "", http.StatusAccepted).JSON(t, &n)
	if n.State != gen.SnapshotStateCreating || n.Size != "50G" || n.Kind != gen.SnapshotKindData || *n.VmName != "alpha" {
		t.Errorf("snapshot = %+v", n)
	}
	resp := h.expect("bob", http.MethodPost, "/api/volumes/"+data.Id+"/snapshots", "", http.StatusConflict)
	if code(t, resp) != "conflict" {
		t.Errorf("second = %s", resp.Body)
	}
	h.RunAll()
	h.expect("bob", http.MethodGet, "/api/snapshots/"+n.Id, "", http.StatusOK).JSON(t, &n)
	if n.State != gen.SnapshotStateAvailable || n.ProviderSnapshotId == nil {
		t.Errorf("taken = %+v", n)
	}
	var list gen.SnapshotList
	h.expect("bob", http.MethodGet, "/api/snapshots", "", http.StatusOK).JSON(t, &list)
	if len(list.Items) != 1 {
		t.Errorf("list = %+v", list)
	}
	h.expect("bob", http.MethodGet, "/api/volumes/"+data.Id+"/snapshots", "", http.StatusOK).JSON(t, &list)
	if len(list.Items) != 1 {
		t.Errorf("volume list = %+v", list)
	}
	// Another developer sees none of it; an admin reads it.
	h.expect("ada", http.MethodGet, "/api/snapshots/"+n.Id, "", http.StatusOK)
	h.exec(t, `UPDATE snapshots SET owner_id = ? WHERE id = ?`, vmstest.Ada, n.Id)
	h.expect("bob", http.MethodGet, "/api/snapshots/"+n.Id, "", http.StatusNotFound)
	h.expect("bob", http.MethodDelete, "/api/snapshots/"+n.Id, "", http.StatusNotFound)
	h.expect("bob", http.MethodPost, "/api/snapshots/"+n.Id+"/restore", `{"name":"copy"}`, http.StatusNotFound)
	h.exec(t, `UPDATE snapshots SET owner_id = ? WHERE id = ?`, vmstest.Bob, n.Id)
	h.expect("bob", http.MethodGet, "/api/snapshots/nope", "", http.StatusNotFound)
	h.expect("bob", http.MethodGet, "/api/volumes/nope/snapshots", "", http.StatusNotFound)
	h.expect("bob", http.MethodPost, "/api/volumes/nope/snapshots", "", http.StatusNotFound)

	// Restore it into a new data volume.
	for _, body := range []string{`{"size":"lots"}`, `{"name":"copy","size":"1G"}`, `{"kind":"swap"}`, `{"bogus":1}`, `{}`} {
		h.expect("bob", http.MethodPost, "/api/snapshots/"+n.Id+"/restore", body, http.StatusBadRequest)
	}
	h.expect("bob", http.MethodPost, "/api/snapshots/"+n.Id+"/restore", `{"name":"alpha"}`, http.StatusConflict)
	var vol gen.Volume
	h.expect("bob", http.MethodPost, "/api/snapshots/"+n.Id+"/restore", `{"kind":"data","name":"copy","size":"60G"}`,
		http.StatusAccepted).JSON(t, &vol)
	if vol.State != gen.VolumeStateCreating || *vol.SourceSnapshotId != n.Id || vol.Size != "60G" || vol.DeleteAfter == nil {
		t.Errorf("restored = %+v", vol)
	}
	h.expect("bob", http.MethodDelete, "/api/snapshots/"+n.Id, "", http.StatusConflict)
	h.RunAll()
	// Over the storage quota.
	h.Config.Quotas.Storage = config.SizeQuota{Limit: 1, Action: "block"}
	resp = h.expect("bob", http.MethodPost, "/api/snapshots/"+n.Id+"/restore", `{"name":"more"}`, http.StatusConflict)
	if code(t, resp) != "quota_exceeded" {
		t.Errorf("over quota = %s", resp.Body)
	}
	resp = h.expect("bob", http.MethodPost, "/api/volumes/"+data.Id+"/snapshots", "", http.StatusConflict)
	if code(t, resp) != "quota_exceeded" {
		t.Errorf("over quota = %s", resp.Body)
	}
	h.Config.Quotas.Storage = config.SizeQuota{Limit: config.Unlimited, Action: "block"}

	// Delete the snapshot, then the restored volume.
	h.expect("bob", http.MethodDelete, "/api/snapshots/"+n.Id, "", http.StatusAccepted).JSON(t, &n)
	if n.State != gen.SnapshotStateDeleting {
		t.Errorf("deleting = %+v", n)
	}
	h.expect("bob", http.MethodDelete, "/api/snapshots/"+n.Id, "", http.StatusConflict)
	h.RunAll()
	h.expect("bob", http.MethodGet, "/api/snapshots/"+n.Id, "", http.StatusNotFound)
	h.expect("bob", http.MethodDelete, "/api/volumes/"+data.Id, "", http.StatusConflict)
	h.expect("bob", http.MethodDelete, "/api/volumes/"+vol.Id, "", http.StatusAccepted).JSON(t, &vol)
	if vol.State != gen.VolumeStateDeleting {
		t.Errorf("deleting volume = %+v", vol)
	}
	h.RunAll()
	h.expect("bob", http.MethodGet, "/api/volumes/"+vol.Id, "", http.StatusNotFound)
	h.expect("bob", http.MethodDelete, "/api/volumes/nope", "", http.StatusNotFound)
}

func TestSnapshotsAPILimitedToken(t *testing.T) {
	t.Parallel()
	h := snapHarness(t)
	a := h.stoppedServer("alpha")
	data := dataVolume(t, a)
	home := (*a.Volumes)[0]
	limited := []string{"X-Test-Servers", a.Id}
	var dn, hn gen.Snapshot
	h.expect("bob", http.MethodPost, "/api/volumes/"+data.Id+"/snapshots", "", http.StatusAccepted, limited...).JSON(t, &dn)
	h.expect("bob", http.MethodPost, "/api/volumes/"+home.Id+"/snapshots", "", http.StatusNotFound, limited...)
	h.expect("bob", http.MethodPost, "/api/volumes/"+home.Id+"/snapshots", "", http.StatusAccepted).JSON(t, &hn)
	h.RunAll()
	var list gen.SnapshotList
	h.expect("bob", http.MethodGet, "/api/snapshots", "", http.StatusOK, limited...).JSON(t, &list)
	if len(list.Items) != 1 || list.Items[0].Id != dn.Id {
		t.Errorf("limited list = %+v", list)
	}
	h.expect("bob", http.MethodGet, "/api/snapshots/"+hn.Id, "", http.StatusNotFound, limited...)
	h.expect("bob", http.MethodGet, "/api/snapshots/"+dn.Id, "", http.StatusOK, limited...)
	resp := h.expect("bob", http.MethodPost, "/api/snapshots/"+dn.Id+"/restore", `{"name":"copy"}`, http.StatusForbidden, limited...)
	if code(t, resp) != "forbidden" {
		t.Errorf("restore = %s", resp.Body)
	}
	h.expect("bob", http.MethodDelete, "/api/volumes/"+data.Id, "", http.StatusForbidden, limited...)
	h.expect("bob", http.MethodDelete, "/api/snapshots/"+dn.Id, "", http.StatusAccepted, limited...)
}

func TestCreateFromSnapshotAPI(t *testing.T) {
	t.Parallel()
	h := snapHarness(t)
	a := h.stoppedServer("alpha")
	data := dataVolume(t, a)
	var n gen.Snapshot
	h.expect("bob", http.MethodPost, "/api/volumes/"+data.Id+"/snapshots", "", http.StatusAccepted).JSON(t, &n)
	h.RunAll()
	c := h.create("bob", `{"name":"clone","template":"go-dev","data_snapshot":"`+n.Id+`"}`)
	h.RunAll()
	if got := dataVolume(t, h.get("bob", c.Vm.Id)); got.SourceSnapshotId == nil || *got.SourceSnapshotId != n.Id {
		t.Errorf("clone = %+v", got)
	}
	resp := h.expect("bob", http.MethodPost, "/api/vms", `{"name":"ghost","template":"go-dev","data_snapshot":"nope"}`,
		http.StatusBadRequest)
	if code(t, resp) != "bad_request" {
		t.Errorf("unknown snapshot = %s", resp.Body)
	}
	_ = vms.VolumeData
}
