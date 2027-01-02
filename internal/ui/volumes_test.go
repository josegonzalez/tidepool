package ui

import (
	"net/http"
	"net/url"
	"testing"

	"github.com/josegonzalez/tidepool/internal/permissions"
	"github.com/josegonzalez/tidepool/internal/providers/providertest"
	"github.com/josegonzalez/tidepool/internal/vms"
	"github.com/josegonzalez/tidepool/internal/vms/vmstest"
)

func TestServerPageNetworkHome(t *testing.T) {
	t.Parallel()
	s := newVMSite(t)
	s.CreateTemplate("net", `{"provider": "fake", "image": "img", "size": "small", "regions": ["local"], "home": {"mode": "network"},
		"home_network": {"mount_script": "mount"}}`)
	v, _, err := s.Service.Create(s.Ctx, vms.Creator{UserID: vmstest.Bob, Username: "bob",
		Perms: permissions.Permissions{Templates: []string{permissions.Any}}}, vms.CreateRequest{Name: "shared", Template: "net"})
	if err != nil {
		t.Fatal(err)
	}
	s.running(v)
	w := s.send(http.MethodGet, "/vms/"+v.ID, nil)
	expectPage(t, w, http.StatusOK, `<h2 id="storage-heading">Storage</h2>`, "data-network-home", `<span class="mono">/home/bob</span>`)
	lacks(t, w, "data-local-home")
	// A temporary home says so at the top and in the storage card.
	if _, err := s.Store.DB().Exec(`UPDATE vms SET home_mode = 'local' WHERE id = ?`, v.ID); err != nil {
		t.Fatal(err)
	}
	w = s.send(http.MethodGet, "/vms/"+v.ID, nil)
	expectPage(t, w, http.StatusOK, "data-local-home", "data-local-home-storage", "this server has a temporary home on its own disk")
	lacks(t, w, "data-network-home")
	// A network home a restart left unmounted says so too.
	if _, err := s.Store.DB().Exec(`UPDATE vms SET home_mode = 'unmounted' WHERE id = ?`, v.ID); err != nil {
		t.Fatal(err)
	}
	w = s.send(http.MethodGet, "/vms/"+v.ID, nil)
	expectPage(t, w, http.StatusOK, "data-unmounted-home", "data-unmounted-home-storage", "the agent couldn")
	lacks(t, w, "data-local-home")
}

func TestServerPageStorage(t *testing.T) {
	t.Parallel()
	f := &providertest.Fake{Name: "fake", Volumes: true}
	s := newVMSiteOn(t, f)
	f.SetVolumeMonthlyCents(250)
	first := s.create("bob", "first")
	s.running(first)
	w := s.send(http.MethodGet, "/vms/"+first.ID, nil)
	expectPage(t, w, http.StatusOK, `<h2 id="storage-heading">Storage</h2>`, `href="/volumes"`, `<span class="mono">/home/bob</span>`,
		`<span class="mono">/workspace</span>`, ">50G<", ">20G<", "$2.50 a month")
	lacks(t, w, "data-fresh-home")
	// A second server gets a fresh home, and says where the real one is.
	second := s.create("bob", "second")
	s.running(second)
	expectPage(t, s.send(http.MethodGet, "/vms/"+second.ID, nil), http.StatusOK, "data-fresh-home",
		`Your home volume is on <a href="/vms/`+first.ID+`">first</a>`)

	// The volumes list has all three.
	w = s.send(http.MethodGet, "/volumes", nil)
	expectPage(t, w, http.StatusOK, "<title>Volumes · Tidepool</title>", ">home<", ">first<", ">second<", `<a href="/vms/`+first.ID+`">first</a>`)
	lacks(t, w, `data-empty="volumes"`)
	expectPage(t, s.send(http.MethodGet, "/volumes", nil, "X-Test-User", "ada"), http.StatusOK, `data-empty="volumes"`)
	// A detached volume shows no server.
	vols, err := s.Service.Volumes(s.Ctx, vmstest.Bob)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Store.DB().Exec(`UPDATE volumes SET attached_vm_id = NULL, state = 'available', error = 'boom' WHERE id = ?`, vols[1].ID); err != nil {
		t.Fatal(err)
	}
	expectPage(t, s.send(http.MethodGet, "/volumes", nil), http.StatusOK, "available <span class=\"muted\">(boom)</span>")
	// Once the holder is terminated, the notice says the home is free.
	if _, err := s.Store.DB().Exec(`UPDATE vms SET state = 'terminated' WHERE id = ?`, first.ID); err != nil {
		t.Fatal(err)
	}
	expectPage(t, s.send(http.MethodGet, "/vms/"+second.ID, nil), http.StatusOK, "your next server gets it")
}

func TestServerPageWithoutVolumes(t *testing.T) {
	t.Parallel()
	s := newVMSite(t)
	v := s.create("bob", "plain")
	s.running(v)
	lacks(t, s.send(http.MethodGet, "/vms/"+v.ID, nil), "storage-heading")
}

func TestNewServerDataSize(t *testing.T) {
	t.Parallel()
	f := &providertest.Fake{Name: "fake", Volumes: true}
	s := newVMSiteOn(t, f)
	expectPage(t, s.send(http.MethodGet, "/vms/new", nil), http.StatusOK, `id="server_data_size"`, `placeholder="50G"`)
	w := s.send(http.MethodPost, "/vms", url.Values{"name": {"big"}, "template": {s.Template.ID}, "data_size": {"80G"}})
	if w.Code != http.StatusSeeOther {
		t.Fatalf("create = %d: %s", w.Code, w.Body)
	}
	list, err := s.Service.List(s.Ctx, vms.Filter{Name: "big"})
	if err != nil || len(list) != 1 {
		t.Fatalf("created %+v, %v", list, err)
	}
	vols, _ := s.Service.VMVolumes(s.Ctx, list[0].ID)
	if len(vols) != 2 || vols[1].SizeBytes != 80<<30 {
		t.Errorf("volumes = %+v", vols)
	}
	for _, size := range []string{"lots", "1G"} {
		expectPage(t, s.send(http.MethodPost, "/vms", url.Values{"template": {s.Template.ID}, "data_size": {size}}),
			http.StatusBadRequest, "The data_size is not valid", `value="`+size+`"`, `aria-describedby="server_data_size_hint new-server-error" aria-invalid="true"`)
	}
	// A template refusing a second server says whose the home is.
	strict := s.CreateTemplate("strict", `{"provider": "fake", "image": "img", "regions": ["local"], "home": {"second_server": "refuse"}}`)
	expectPage(t, s.send(http.MethodPost, "/vms", url.Values{"template": {strict.ID}}), http.StatusConflict,
		"Volume in use: your home volume is attached to your server big")
	if _, err := s.Store.DB().Exec(`UPDATE volumes SET state = 'resizing', attached_vm_id = NULL WHERE kind = 'home'`); err != nil {
		t.Fatal(err)
	}
	expectPage(t, s.send(http.MethodPost, "/vms", url.Values{"template": {strict.ID}}), http.StatusConflict,
		"That isn&#39;t possible now: your home volume is resizing; try again once it is done.")
}

// TestVolumesPageServerLimitedToken: a token limited to servers lists
// only the data volumes attached to them, on /volumes and the server
// page.
func TestVolumesPageServerLimitedToken(t *testing.T) {
	t.Parallel()
	f := &providertest.Fake{Name: "fake", Volumes: true}
	s := newVMSiteOn(t, f)
	first := s.create("bob", "first")
	s.running(first)
	second := s.create("bob", "second")
	s.running(second)
	w := s.send(http.MethodGet, "/volumes", nil, "X-Test-Servers", second.ID)
	expectPage(t, w, http.StatusOK, ">second<")
	lacks(t, w, ">home<", `<a href="/vms/`+first.ID+`">first</a>`)
	w = s.send(http.MethodGet, "/vms/"+first.ID, nil, "X-Test-Servers", first.ID)
	expectPage(t, w, http.StatusOK, `<span class="mono">/workspace</span>`)
	lacks(t, w, `<span class="mono">/home/bob</span>`)
}
