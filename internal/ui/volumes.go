package ui

import (
	"context"
	"fmt"
	"net/http"
	"net/url"

	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/vms"
	"github.com/josegonzalez/tidepool/internal/vms/vmsapi"
)

// The volumes (PRD §7.9): the server page's storage card lists the
// server's home and data volumes, or says its home is a fresh one while
// the user's home volume is on another server; /volumes lists all of
// the caller's volumes, attached or not, in the servers list's table
// style.

// volumesPage is the volumes list's path.
const volumesPage = "/volumes"

// volumeView is a volume as the pages show it.
type volumeView struct {
	ID       string
	Kind     string
	Name     string
	Provider string
	Region   string
	Size     string
	State    string
	// Server and ServerHref name the server it is attached to.
	Server     string
	ServerHref string
	Mount      string
	Cost       string
	Error      string
}

// storageView is the server page's storage card.
type storageView struct {
	Volumes []volumeView
	// Fresh says the server's home is an empty one of its own, and
	// Holder and HolderHref name the server the home volume is on.
	Fresh      bool
	Holder     string
	HolderHref string
}

// volumesListView is the volumes list.
type volumesListView struct {
	Volumes []volumeView
}

// viewVolume returns the volume as the pages show it.
func (u *UI) viewVolume(ctx context.Context, v vms.Volume, mounts map[string]string) volumeView {
	out := volumeView{ID: v.ID, Kind: v.Kind, Name: v.VMName, Provider: v.ProviderID, Region: v.Region,
		Size: config.FormatSize(v.SizeBytes), State: v.State, Server: v.AttachedVMName, Mount: mounts[v.Kind], Error: v.Error}
	if info, err := u.providers.Get(ctx, v.ProviderID); err == nil {
		out.Provider = info.Name
	}
	if v.AttachedVMID != "" {
		out.ServerHref = serversPage + "/" + url.PathEscape(v.AttachedVMID)
	}
	if v.Cost.Known {
		out.Cost = fmt.Sprintf("$%.2f a month", v.Cost.MonthlyCents/100)
	}
	return out
}

// storage returns the server's storage card, nil when it has no
// volumes and no fresh home.
func (u *UI) storage(ctx context.Context, v vms.VM) (*storageView, error) {
	vols, err := u.vms.VMVolumes(ctx, v.ID)
	if err != nil {
		return nil, err
	}
	home, err := u.vms.HomeOf(ctx, v.ID)
	if err != nil {
		return nil, err
	}
	if len(vols) == 0 && home.Mode != vms.HomeFresh {
		return nil, nil
	}
	// A server whose template version is gone shows no mount paths.
	mounts, _ := u.vms.MountPaths(ctx, v)
	s := &storageView{}
	p := auth.FromContext(ctx)
	for _, vol := range vols {
		if vmsapi.SeesVolume(p, vol) {
			s.Volumes = append(s.Volumes, u.viewVolume(ctx, vol, mounts))
		}
	}
	if home.Mode == vms.HomeFresh {
		s.Fresh, s.Holder = true, home.HolderName
		if home.HolderID != "" {
			s.HolderHref = serversPage + "/" + url.PathEscape(home.HolderID)
		}
	}
	return s, nil
}

func (u *UI) volumesList(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	p := auth.FromContext(ctx)
	vols, err := u.vms.Volumes(ctx, p.User.ID)
	if err != nil {
		u.serversFailed(w, r, err)
		return
	}
	data := &volumesListView{}
	for _, v := range vols {
		// A token limited to servers sees only their data volumes.
		if vmsapi.SeesVolume(p, v) {
			data.Volumes = append(data.Volumes, u.viewVolume(ctx, v, nil))
		}
	}
	u.renderPage(w, r, "volumes", pageData{Title: "Volumes", Nav: nav("Servers"), Page: data})
}
