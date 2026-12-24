package vmsapi_test

import (
	"net/http"
	"testing"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/vms"
	"github.com/josegonzalez/tidepool/internal/vms/vmsapi"
)

// TestVolumesServerLimitedToken: a token limited to servers sees and
// changes only the data volumes attached to its servers, never a home or
// a volume that isn't attached, and can't attach one.
func TestVolumesServerLimitedToken(t *testing.T) {
	t.Parallel()
	h, _ := volHarness(t, false)
	a := h.stoppedServer("alpha")
	b := h.stoppedServer("beta")
	da, db := dataVolume(t, a), dataVolume(t, b)
	home := (*a.Volumes)[0]
	limited := []string{"X-Test-Servers", b.Id}

	var list gen.VolumeList
	h.expect("bob", http.MethodGet, "/api/volumes", "", http.StatusOK, limited...).JSON(t, &list)
	if len(list.Items) != 1 || list.Items[0].Id != db.Id {
		t.Errorf("limited list = %+v", list)
	}
	for _, id := range []string{da.Id, home.Id} {
		h.expect("bob", http.MethodGet, "/api/volumes/"+id, "", http.StatusNotFound, limited...)
		h.expect("bob", http.MethodPatch, "/api/volumes/"+id, `{"size":"90G"}`, http.StatusNotFound, limited...)
		h.expect("bob", http.MethodPost, "/api/volumes/"+id+"/detach", "", http.StatusNotFound, limited...)
	}
	h.expect("bob", http.MethodGet, "/api/volumes/"+db.Id, "", http.StatusOK, limited...)
	h.expect("bob", http.MethodPatch, "/api/volumes/"+db.Id, `{"size":"60G"}`, http.StatusOK, limited...)
	resp := h.expect("bob", http.MethodPost, "/api/volumes/"+da.Id+"/attach", `{"vm":"beta"}`, http.StatusForbidden, limited...)
	if code(t, resp) != "forbidden" {
		t.Errorf("limited attach = %s", resp.Body)
	}
	// Once detached, the volume is gone from the token's view.
	h.expect("bob", http.MethodPost, "/api/volumes/"+db.Id+"/detach", "", http.StatusOK, limited...)
	h.expect("bob", http.MethodGet, "/api/volumes/"+db.Id, "", http.StatusNotFound, limited...)
	list = gen.VolumeList{}
	h.expect("bob", http.MethodGet, "/api/volumes", "", http.StatusOK, limited...).JSON(t, &list)
	if len(list.Items) != 0 {
		t.Errorf("limited list after the detach = %+v", list)
	}
	// The server's detail shows only what the token may see.
	var v gen.VM
	h.expect("bob", http.MethodGet, "/api/vms/"+a.Id, "", http.StatusOK, "X-Test-Servers", a.Id).JSON(t, &v)
	if v.Volumes == nil || len(*v.Volumes) != 1 || (*v.Volumes)[0].Id != da.Id {
		t.Errorf("limited detail volumes = %+v", v.Volumes)
	}
}

func TestSeesVolumeLimited(t *testing.T) {
	t.Parallel()
	p := &auth.Principal{User: auth.User{ID: "u2"}, Method: auth.MethodToken, Servers: []string{"s1"}}
	cases := map[string]struct {
		v    vms.Volume
		want bool
	}{
		"its server's data":   {vms.Volume{OwnerID: "u2", Kind: vms.VolumeData, AttachedVMID: "s1"}, true},
		"another server's":    {vms.Volume{OwnerID: "u2", Kind: vms.VolumeData, AttachedVMID: "s2"}, false},
		"unattached data":     {vms.Volume{OwnerID: "u2", Kind: vms.VolumeData}, false},
		"its server's home":   {vms.Volume{OwnerID: "u2", Kind: vms.VolumeHome, AttachedVMID: "s1"}, false},
		"another user's data": {vms.Volume{OwnerID: "u3", Kind: vms.VolumeData, AttachedVMID: "s1"}, false},
	}
	for name, c := range cases {
		if got := vmsapi.SeesVolume(p, c.v); got != c.want {
			t.Errorf("%s: SeesVolume = %v", name, got)
		}
	}
}
