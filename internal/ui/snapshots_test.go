package ui

import (
	"net/http"
	"net/url"
	"testing"

	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/providers/providertest"
	"github.com/josegonzalez/tidepool/internal/vms"
	"github.com/josegonzalez/tidepool/internal/vms/vmstest"
)

// snapSite is a site whose Fake has volumes and snapshots.
func snapSite(t *testing.T) *vmSite {
	t.Helper()
	return newVMSiteOn(t, &providertest.Fake{Name: "fake", Volumes: true, Snapshots: true})
}

// volumeOf returns the server's volume of kind.
func (s *vmSite) volumeOf(id, kind string) vms.Volume {
	s.t.Helper()
	vols, err := s.Service.VMVolumes(s.Ctx, id)
	if err != nil {
		s.t.Fatal(err)
	}
	for _, v := range vols {
		if v.Kind == kind {
			return v
		}
	}
	s.t.Fatalf("%s has no %s volume", id, kind)
	return vms.Volume{}
}

func TestVolumesPageActions(t *testing.T) {
	t.Parallel()
	s := snapSite(t)
	first := s.create("bob", "first")
	s.running(first)
	data := s.volumeOf(first.ID, vms.VolumeData)
	w := s.send(http.MethodGet, "/volumes", nil)
	expectPage(t, w, http.StatusOK, `action="/volumes/`+data.ID+`/snapshot"`, `data-empty="snapshots"`,
		`aria-label="Take a snapshot of the data volume of first"`, `aria-label="Take a snapshot of your home in local"`)
	// An attached volume can't be deleted.
	lacks(t, w, `action="/volumes/`+data.ID+`/delete"`)

	// Take a snapshot from the server page: back to it.
	expectRedirect(t, s.send(http.MethodPost, "/volumes/"+data.ID+"/snapshot", url.Values{"back": {"/vms/" + first.ID}}), "/vms/"+first.ID)
	// A second one while it is taken is refused, with why.
	expectPage(t, s.send(http.MethodPost, "/volumes/"+data.ID+"/snapshot", url.Values{}), http.StatusConflict,
		`id="volumes-error"`, "a snapshot of the volume is being taken")
	s.RunAll()
	snaps, err := s.Service.VolumeSnapshots(s.Ctx, data.ID)
	if err != nil || len(snaps) != 1 {
		t.Fatalf("snapshots = %+v, %v", snaps, err)
	}
	n := snaps[0]
	w = s.send(http.MethodGet, "/volumes?done=snapshot", nil)
	expectPage(t, w, http.StatusOK, "data-volumes-notice", "Taking the snapshot", `data-snapshot="`+n.ID+`"`, ">available<",
		`action="/snapshots/`+n.ID+`/restore"`, `action="/snapshots/`+n.ID+`/delete"`, `hx-confirm="Delete this snapshot of first`)
	// A back that isn't a server page goes to the volumes list.
	expectRedirect(t, s.send(http.MethodPost, "/volumes/"+data.ID+"/snapshot", url.Values{"back": {"https://evil.example"}}),
		"/volumes?done=snapshot")
	s.RunAll()

	// Restore it into a new volume.
	expectPage(t, s.send(http.MethodPost, "/snapshots/"+n.ID+"/restore", url.Values{"kind": {"data"}, "name": {"first"}}),
		http.StatusConflict, "the server name first has a data volume")
	expectPage(t, s.send(http.MethodPost, "/snapshots/"+n.ID+"/restore", url.Values{"kind": {"data"}, "name": {"copy"}, "size": {"lots"}}),
		http.StatusBadRequest, "The size is not valid")
	expectRedirect(t, s.send(http.MethodPost, "/snapshots/"+n.ID+"/restore", url.Values{"kind": {"data"}, "name": {"copy"}, "size": {"60G"}}),
		"/volumes?done=snapshot-restore")
	s.RunAll()
	w = s.send(http.MethodGet, "/volumes", nil)
	expectPage(t, w, http.StatusOK, ">copy<", "data-expires", "unless attached")
	vols, err := s.Service.Volumes(s.Ctx, vmstest.Bob)
	if err != nil {
		t.Fatal(err)
	}
	var restored vms.Volume
	for _, v := range vols {
		if v.VMName == "copy" {
			restored = v
		}
	}
	expectPage(t, w, http.StatusOK, `action="/volumes/`+restored.ID+`/delete"`, `hx-confirm="Delete the data volume of copy?`)

	// Over the storage quota.
	s.Config.Quotas.Storage = config.SizeQuota{Limit: 1, Action: "block"}
	expectPage(t, s.send(http.MethodPost, "/volumes/"+data.ID+"/snapshot", url.Values{}), http.StatusConflict, "Over quota")
	s.Config.Quotas.Storage = config.SizeQuota{Limit: config.Unlimited, Action: "block"}

	// Delete the snapshot and the restored volume.
	expectRedirect(t, s.send(http.MethodPost, "/snapshots/"+n.ID+"/delete", url.Values{}), "/volumes?done=snapshot-delete")
	expectRedirect(t, s.send(http.MethodPost, "/volumes/"+restored.ID+"/delete", url.Values{}), "/volumes?done=delete")
	expectPage(t, s.send(http.MethodPost, "/volumes/"+data.ID+"/delete", url.Values{}), http.StatusConflict, "attached")
	s.RunAll()
	expectPage(t, s.send(http.MethodPost, "/volumes/"+restored.ID+"/delete", url.Values{}), http.StatusNotFound, "No such volume")
	expectPage(t, s.send(http.MethodPost, "/snapshots/"+n.ID+"/delete", url.Values{}), http.StatusNotFound, "No such volume")
	// An admin may take a snapshot of anyone's volume; another user's
	// volume isn't found.
	expectRedirect(t, s.send(http.MethodPost, "/volumes/"+data.ID+"/snapshot", url.Values{}, "X-Test-User", "ada"), "/volumes?done=snapshot")
	ada := s.create("ada", "adas")
	s.running(ada)
	expectPage(t, s.send(http.MethodPost, "/volumes/"+s.volumeOf(ada.ID, vms.VolumeData).ID+"/snapshot", url.Values{}),
		http.StatusNotFound, "No such volume")
}

func TestVolumesPageLimitedToken(t *testing.T) {
	t.Parallel()
	s := snapSite(t)
	first := s.create("bob", "first")
	s.running(first)
	data := s.volumeOf(first.ID, vms.VolumeData)
	if _, err := s.Service.TakeSnapshot(s.Ctx, data.ID); err != nil {
		t.Fatal(err)
	}
	s.RunAll()
	w := s.send(http.MethodGet, "/volumes", nil, "X-Test-Servers", first.ID)
	expectPage(t, w, http.StatusOK, "can't restore snapshots", "data-snapshot=")
	lacks(t, w, `/restore"`)
}

func TestStorageCardCopyHome(t *testing.T) {
	t.Parallel()
	s := snapSite(t)
	tpl := s.CreateTemplate("copy", `{"provider": "fake", "image": "img", "regions": ["local"], "home": {"second_server": "snapshot_copy"}}`)
	s.setPerms(s.perms, nil)
	c := vms.Creator{UserID: vmstest.Bob, Username: "bob", Perms: s.perms}
	first, _, err := s.Service.Create(s.Ctx, c, vms.CreateRequest{Name: "first", Template: tpl.ID})
	if err != nil {
		t.Fatal(err)
	}
	s.running(first)
	if _, err := s.Service.TakeSnapshot(s.Ctx, s.volumeOf(first.ID, vms.VolumeHome).ID); err != nil {
		t.Fatal(err)
	}
	s.RunAll()
	second, _, err := s.Service.Create(s.Ctx, c, vms.CreateRequest{Name: "second", Template: tpl.ID})
	if err != nil {
		t.Fatal(err)
	}
	s.running(second)
	w := s.send(http.MethodGet, "/vms/"+second.ID, nil)
	expectPage(t, w, http.StatusOK, "data-copy-home", "Changes to it aren't kept", `Your home volume is on <a href="/vms/`+first.ID+`">first</a>`,
		"(copy)", `name="back" value="/vms/`+second.ID+`"`)
	lacks(t, w, "data-fresh-home")
	// The copy takes no snapshot.
	cp := s.volumeOf(second.ID, vms.VolumeHome)
	lacks(t, w, `action="/volumes/`+cp.ID+`/snapshot"`)
}

func TestNewServerFromSnapshot(t *testing.T) {
	t.Parallel()
	s := snapSite(t)
	first := s.create("bob", "first")
	s.running(first)
	lacks(t, s.send(http.MethodGet, "/vms/new", nil), "server_data_snapshot")
	data := s.volumeOf(first.ID, vms.VolumeData)
	n, err := s.Service.TakeSnapshot(s.Ctx, data.ID)
	if err != nil {
		t.Fatal(err)
	}
	s.RunAll()
	expectPage(t, s.send(http.MethodGet, "/vms/new", nil), http.StatusOK, `id="server_data_snapshot"`, `<option value="`+n.ID+`">first, local,`)
	// One already named first is refused, keeping the pick.
	expectPage(t, s.send(http.MethodPost, "/vms", url.Values{"name": {"first2"}, "template": {s.Template.ID}, "data_snapshot": {"nope"}}),
		http.StatusBadRequest, "The data_snapshot is not valid")
	w := s.send(http.MethodPost, "/vms", url.Values{"name": {"clone"}, "template": {s.Template.ID}, "data_snapshot": {n.ID}})
	if w.Code != http.StatusSeeOther {
		t.Fatalf("create = %d: %s", w.Code, w.Body)
	}
	list, err := s.Service.List(s.Ctx, vms.Filter{Name: "clone"})
	if err != nil || len(list) != 1 {
		t.Fatalf("created %+v, %v", list, err)
	}
	if got := s.volumeOf(list[0].ID, vms.VolumeData); got.SourceSnapshotID != n.ID {
		t.Errorf("clone = %+v", got)
	}
}
