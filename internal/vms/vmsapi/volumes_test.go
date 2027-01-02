package vmsapi_test

import (
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/permissions"
	"github.com/josegonzalez/tidepool/internal/providers"
	"github.com/josegonzalez/tidepool/internal/providers/providertest"
	"github.com/josegonzalez/tidepool/internal/vms"
	"github.com/josegonzalez/tidepool/internal/vms/vmsapi"
	"github.com/josegonzalez/tidepool/internal/vms/vmstest"
)

// volHarness is a harness whose Fake has volumes.
func volHarness(t *testing.T, noAttach bool) (*harness, *providertest.Fake) {
	t.Helper()
	f := &providertest.Fake{Name: "fake", Volumes: true, NoAttach: noAttach}
	return newHarnessOn(t, vmstest.New(t, f)), f
}

// stoppedServer makes bob a server named name and stops it.
func (h *harness) stoppedServer(name string) gen.VM {
	h.t.Helper()
	a := h.create("bob", `{"name":"`+name+`","template":"go-dev"}`)
	h.RunAll()
	if err := h.Bootstrap(a.Vm.Id); err != nil {
		h.t.Fatal(err)
	}
	_, job, err := h.Service.Stop(h.Ctx, a.Vm.Id)
	if err != nil {
		h.t.Fatal(err)
	}
	h.RunOK(job)
	return h.get("bob", a.Vm.Id)
}

// exec runs a statement on the store.
func (h *harness) exec(t *testing.T, q string, args ...any) {
	t.Helper()
	if _, err := h.Store.DB().Exec(q, args...); err != nil {
		t.Fatal(err)
	}
}

// dataVolume is the server's data volume.
func dataVolume(t *testing.T, v gen.VM) gen.Volume {
	t.Helper()
	if v.Volumes == nil {
		t.Fatalf("%s has no volumes", v.Name)
	}
	for _, vol := range *v.Volumes {
		if vol.Kind == gen.VolumeKindData {
			return vol
		}
	}
	t.Fatalf("%s has no data volume", v.Name)
	return gen.Volume{}
}

func TestVolumesAPI(t *testing.T) {
	t.Parallel()
	h, f := volHarness(t, false)
	f.SetVolumeMonthlyCents(250)
	a := h.stoppedServer("alpha")
	if a.Home == nil || a.Home.Mode != gen.VMHomeModeVolume || len(*a.Volumes) != 2 {
		t.Fatalf("detail = %+v", a)
	}
	data := dataVolume(t, a)
	if data.Size != "50G" || data.State != gen.VolumeStateAttached || *data.AttachedVmName != "alpha" || *data.CostMonthlyCents != 250 {
		t.Errorf("data = %+v", data)
	}
	var list gen.VolumeList
	h.expect("bob", http.MethodGet, "/api/volumes", "", http.StatusOK).JSON(t, &list)
	if len(list.Items) != 2 || list.Items[0].Kind != gen.VolumeKindHome {
		t.Errorf("list = %+v", list)
	}
	h.expect("ada", http.MethodGet, "/api/volumes", "", http.StatusOK).JSON(t, &list)
	if len(list.Items) != 0 {
		t.Errorf("ada's list = %+v", list)
	}
	var got gen.Volume
	h.expect("bob", http.MethodGet, "/api/volumes/"+data.Id, "", http.StatusOK).JSON(t, &got)
	if got.Id != data.Id {
		t.Errorf("get = %+v", got)
	}
	// An admin sees it; another developer doesn't.
	h.expect("ada", http.MethodGet, "/api/volumes/"+data.Id, "", http.StatusOK)
	h.expect("bob", http.MethodGet, "/api/volumes/nope", "", http.StatusNotFound)
	h.exec(t, `UPDATE volumes SET owner_id = ? WHERE id = ?`, vmstest.Ada, data.Id)
	h.expect("bob", http.MethodGet, "/api/volumes/"+data.Id, "", http.StatusNotFound)
	h.expect("bob", http.MethodPatch, "/api/volumes/"+data.Id, `{"size":"60G"}`, http.StatusNotFound)
	h.expect("bob", http.MethodPost, "/api/volumes/"+data.Id+"/attach", `{"vm":"alpha"}`, http.StatusNotFound)
	h.expect("bob", http.MethodPost, "/api/volumes/"+data.Id+"/detach", "", http.StatusNotFound)
	h.exec(t, `UPDATE volumes SET owner_id = ? WHERE id = ?`, vmstest.Bob, data.Id)

	// Grow it.
	h.expect("bob", http.MethodPatch, "/api/volumes/"+data.Id, `{"size":"60G"}`, http.StatusOK).JSON(t, &got)
	if got.Size != "60G" {
		t.Errorf("grown = %+v", got)
	}
	resp := h.expect("bob", http.MethodPatch, "/api/volumes/"+data.Id, `{"size":"lots"}`, http.StatusBadRequest)
	if code(t, resp) != "bad_request" {
		t.Errorf("bad size = %s", resp.Body)
	}
	h.expect("bob", http.MethodPatch, "/api/volumes/"+data.Id, `{"size":"10G"}`, http.StatusBadRequest)
	h.expect("bob", http.MethodPatch, "/api/volumes/"+data.Id, `{"bogus":1}`, http.StatusBadRequest)
	// A home can't be changed.
	home := (*a.Volumes)[0]
	resp = h.expect("bob", http.MethodPost, "/api/volumes/"+home.Id+"/detach", "", http.StatusConflict)
	if code(t, resp) != "conflict" {
		t.Errorf("detach a home = %s", resp.Body)
	}

	// Detach it and attach it to another stopped server of bob's.
	got = gen.Volume{}
	h.expect("bob", http.MethodPost, "/api/volumes/"+data.Id+"/detach", "", http.StatusOK).JSON(t, &got)
	if got.State != gen.VolumeStateAvailable || got.AttachedVmId != nil || got.LastDetachedAt == nil {
		t.Errorf("detached = %+v", got)
	}
	b := h.stoppedServer("beta")
	h.expect("bob", http.MethodPost, "/api/volumes/"+dataVolume(t, b).Id+"/detach", "", http.StatusOK)
	h.expect("bob", http.MethodPost, "/api/volumes/"+data.Id+"/attach", `{"vm":"beta"}`, http.StatusOK).JSON(t, &got)
	if *got.AttachedVmName != "beta" {
		t.Errorf("attached = %+v", got)
	}
	h.expect("bob", http.MethodPost, "/api/volumes/"+data.Id+"/detach", "", http.StatusOK)
	h.expect("bob", http.MethodPost, "/api/volumes/"+data.Id+"/attach", `{"vm":"`+b.Id+`"}`, http.StatusOK)
	for _, body := range []string{`{"vm":"nope"}`, `{"vm":"` + a.Id + `x"}`, `{"bogus":1}`} {
		h.expect("bob", http.MethodPost, "/api/volumes/"+data.Id+"/attach", body, http.StatusBadRequest)
	}
	// Ada's server isn't bob's.
	ada, job, err := h.Service.Create(h.Ctx, vms.Creator{UserID: vmstest.Ada, Username: "ada", Perms: permissions.Permissions{Templates: []string{permissions.Any}}}, vms.CreateRequest{Name: "adas"})
	if err != nil {
		t.Fatal(err)
	}
	h.RunOK(job)
	h.expect("bob", http.MethodPost, "/api/volumes/"+data.Id+"/attach", `{"vm":"`+ada.ID+`"}`, http.StatusBadRequest)
	h.expect("ada", http.MethodPost, "/api/volumes/"+data.Id+"/attach", `{"vm":"`+ada.ID+`"}`, http.StatusBadRequest)
	// A failed provider call answers 502.
	f.FailNext(providers.ModeVolumeDetach, errors.New("boom"))
	resp = h.expect("bob", http.MethodPost, "/api/volumes/"+data.Id+"/detach", "", http.StatusBadGateway)
	if code(t, resp) != "provider_error" {
		t.Errorf("failed detach = %s", resp.Body)
	}
}

func TestVolumesAPIUnsupported(t *testing.T) {
	t.Parallel()
	h, _ := volHarness(t, true)
	a := h.stoppedServer("alpha")
	data := dataVolume(t, a)
	resp := h.expect("bob", http.MethodPost, "/api/volumes/"+data.Id+"/detach", "", http.StatusConflict)
	if code(t, resp) != "unsupported" {
		t.Errorf("detach = %s", resp.Body)
	}
	h.expect("bob", http.MethodPatch, "/api/volumes/"+data.Id, `{"size":"60G"}`, http.StatusConflict)
}

func TestCreateVolumeInUse(t *testing.T) {
	t.Parallel()
	h, _ := volHarness(t, false)
	h.CreateTemplate("strict", `{"provider": "fake", "image": "img", "regions": ["local"], "home": {"second_server": "refuse"}}`)
	h.stoppedServer("alpha")
	resp := h.expect("bob", http.MethodPost, "/api/vms", `{"name":"beta","template":"strict"}`, http.StatusConflict)
	var e gen.Error
	resp.JSON(t, &e)
	if e.Error.Code != "volume_in_use" || (*e.Error.Details)["vm_name"] != "alpha" {
		t.Errorf("create = %s", resp.Body)
	}
	// data_size makes a larger data volume.
	a := h.create("bob", `{"name":"gamma","template":"go-dev","data_size":"80G"}`)
	h.RunAll()
	if v := h.get("bob", a.Vm.Id); dataVolume(t, v).Size != "80G" || v.Home.Mode != gen.VMHomeModeFresh || *v.Home.HolderName != "alpha" {
		t.Errorf("gamma = %+v", v)
	}
}

// A create while the home is changed or restored, and a start while the
// sync home is restored, are refused with why.
func TestHomeIsBusy(t *testing.T) {
	t.Parallel()
	h, _ := volHarness(t, false)
	a := h.stoppedServer("alpha")
	h.expect("bob", http.MethodDelete, "/api/vms/"+a.Id, "", http.StatusAccepted)
	h.RunAll()
	for state, says := range map[string]string{"resizing": "your home volume is resizing; try again once it is done",
		"creating": "your home is being restored; try again once it is made"} {
		if _, err := h.Store.DB().Exec(`UPDATE volumes SET state = ? WHERE kind = 'home'`, state); err != nil {
			t.Fatal(err)
		}
		resp := h.expect("bob", http.MethodPost, "/api/vms", `{"name":"beta","template":"go-dev"}`, http.StatusConflict)
		if code(t, resp) != "conflict" || !strings.Contains(string(resp.Body), says) {
			t.Errorf("create while the home is %s = %s", state, resp.Body)
		}
	}
}

func TestSeesVolume(t *testing.T) {
	t.Parallel()
	v := vms.Volume{OwnerID: "u2"}
	if !vmsapi.SeesVolume(&auth.Principal{User: auth.User{ID: "u2"}}, v) || vmsapi.SeesVolume(&auth.Principal{User: auth.User{ID: "u3"}}, v) {
		t.Error("SeesVolume")
	}
	if j := vmsapi.HomeJSON(vms.Home{}); j.Mode != gen.VMHomeModeNone {
		t.Errorf("home = %+v", j)
	}
}

// A removed server holds its home until its instance is found gone twice,
// as a terminating one does; a forced terminate, for admins, ends the wait.
func TestCreateWhileARemovedServerHoldsTheHome(t *testing.T) {
	t.Parallel()
	h, _ := volHarness(t, false)
	h.CreateTemplate("strict", `{"provider": "fake", "image": "img", "regions": ["local"], "home": {"second_server": "refuse"}}`)
	a := h.stoppedServer("alpha")
	v, err := h.Service.Get(h.Ctx, a.Id)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.Service.RemoveOrphan(h.Ctx, v.ID, v.InstanceID); err != nil {
		t.Fatal(err)
	}
	create := func(status int) string {
		t.Helper()
		return string(h.expect("bob", http.MethodPost, "/api/vms", `{"name":"beta","template":"strict"}`, status).Body)
	}
	if got := create(http.StatusConflict); !strings.Contains(got, `"volume_in_use"`) || !strings.Contains(got, `"vm_name":"alpha"`) {
		t.Errorf("create = %s", got)
	}
	if got := h.get("bob", v.ID); got.State != gen.VMStateTerminating || got.Error == nil || !strings.HasPrefix(*got.Error, "removed: ") {
		t.Errorf("removed = %+v", got)
	}
	h.expect("bob", http.MethodDelete, "/api/vms/"+v.ID+"?force=true", "", http.StatusForbidden)
	h.expect("ada", http.MethodDelete, "/api/vms/"+v.ID+"?force=true", "", http.StatusAccepted)
	h.RunAll()
	create(http.StatusAccepted)
}
