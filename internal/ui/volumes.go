package ui

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/go-chi/chi/v5"

	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/quotas"
	"github.com/josegonzalez/tidepool/internal/vms"
	"github.com/josegonzalez/tidepool/internal/vms/vmsapi"
)

// The volumes (PRD §7.9, §7.29): the server page's storage card lists
// the server's home and data volumes, with a button to take a snapshot
// of each, or says its home is a fresh one, or a copy, while the user's
// home volume is on another server; /volumes lists all of the caller's
// volumes, attached or not, in the servers list's table style, with
// buttons to take a snapshot and to delete one that isn't attached, and
// their snapshots, each to restore into a new volume or delete. The
// actions use the API's access rules; deletes ask first.

// volumesPage is the volumes list's path.
const volumesPage = "/volumes"

// snapshotsPage is the prefix of the snapshot actions.
const snapshotsPage = "/snapshots"

// homeSnapshotPath takes a snapshot of the caller's sync home (§7.29).
const homeSnapshotPath = "/home/snapshot"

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
	// Expires is when an unattached data volume is deleted.
	Expires    string
	ExpiresISO string
	// Copy marks a snapshot_copy home.
	Copy bool
	// CanSnapshot and CanDelete offer those actions.
	CanSnapshot bool
	CanDelete   bool
	// Label names it in a confirmation.
	Label string
}

// snapshotView is a snapshot as the volumes list shows it.
type snapshotView struct {
	ID       string
	Kind     string
	Name     string
	Region   string
	Size     string
	State    string
	By       string
	Taken    string
	TakenISO string
	Error    string
	// Sync marks a sync home's snapshot, which restores into the home;
	// Note says why Tidepool took it itself.
	Sync bool
	Note string
	// Owner names whose snapshot it is, and Own says it is the viewer's.
	Owner string
	Own   bool
	// CanRestore and CanDelete offer those actions.
	CanRestore bool
	CanDelete  bool
}

// storageView is the server page's storage card.
type storageView struct {
	Volumes []volumeView
	// Fresh says the server's home is an empty one of its own, Copy that
	// it is a copy of the home volume from its latest snapshot, and
	// Holder and HolderHref name the server the home volume is on.
	Fresh bool
	Copy  bool
	// Network says the home is a network home the template's script
	// mounts, at Mount, and Local that it is a temporary home on the
	// server's own disk, as the network home couldn't be mounted (§7.9.6).
	// Unmounted says the network home isn't mounted after a restart
	// Tidepool didn't make.
	Network    bool
	Local      bool
	Unmounted  bool
	Mount      string
	Holder     string
	HolderHref string
	// Back is the server page, where its actions return.
	Back string
}

// volumesListView is the volumes list.
type volumesListView struct {
	Volumes   []volumeView
	Snapshots []snapshotView
	// Limited says the caller is a token limited to servers, which
	// can't restore or delete volumes.
	Limited bool
	// SyncHome says the caller has a sync home to snapshot.
	SyncHome bool
	// Notice is what the last action did, and Error why it was refused.
	Notice string
	Error  string
}

// viewVolume returns the volume as the pages show it.
func (u *UI) viewVolume(ctx context.Context, v vms.Volume, mounts map[string]string) volumeView {
	out := volumeView{ID: v.ID, Kind: v.Kind, Name: v.VMName, Provider: v.ProviderID, Region: v.Region,
		Size: config.FormatSize(v.SizeBytes), State: v.State, Server: v.AttachedVMName, Mount: mounts[v.Kind], Error: v.Error,
		Copy: v.Scratch}
	if info, err := u.providers.Get(ctx, v.ProviderID); err == nil {
		out.Provider = info.Name
	}
	if v.AttachedVMID != "" {
		out.ServerHref = serversPage + "/" + url.PathEscape(v.AttachedVMID)
	}
	if v.Cost.Known {
		out.Cost = fmt.Sprintf("$%.2f a month", v.Cost.MonthlyCents/100)
	}
	if !v.DeleteAfter.IsZero() {
		out.Expires, out.ExpiresISO = v.DeleteAfter.UTC().Format("2006-01-02 15:04 UTC"), v.DeleteAfter.UTC().Format("2006-01-02T15:04:05Z")
	}
	settled := v.State == vms.VolumeAvailable || v.State == vms.VolumeAttached
	out.CanSnapshot = settled && v.ProviderVolumeID != "" && !v.Scratch
	out.CanDelete = v.AttachedVMID == "" && (v.State == vms.VolumeAvailable || v.State == vms.VolumeLost)
	out.Label = "your home in " + v.Region
	if v.Kind == vms.VolumeData {
		out.Label = "the data volume of " + v.VMName
	}
	return out
}

// viewSnapshot returns the snapshot as the volumes list shows it.
func viewSnapshot(n vms.Snapshot, limited bool, viewerID string) snapshotView {
	out := snapshotView{ID: n.ID, Kind: n.Kind, Name: n.VMName, Region: n.Region, Size: config.FormatSize(n.SizeBytes),
		State: n.State, By: n.CreatedByName, Taken: n.CreatedAt.UTC().Format("2006-01-02 15:04 UTC"),
		TakenISO: n.CreatedAt.UTC().Format("2006-01-02T15:04:05Z"), Error: n.Error, Sync: n.Source == vms.SnapshotSync, Note: n.Note,
		Owner: n.OwnerName, Own: n.OwnerID == viewerID}
	if n.Scheduled {
		out.By = "schedule"
	}
	out.CanRestore = n.State == vms.SnapshotAvailable && !limited
	out.CanDelete = n.State == vms.SnapshotAvailable || n.State == vms.SnapshotLost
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
	network := home.Mode == vms.HomeNetwork || home.Mode == vms.HomeLocal || home.Mode == vms.HomeUnmounted
	if len(vols) == 0 && home.Mode != vms.HomeFresh && !network {
		return nil, nil
	}
	// A server whose template version is gone shows no mount paths.
	mounts, _ := u.vms.MountPaths(ctx, v)
	s := &storageView{Back: serversPage + "/" + url.PathEscape(v.ID), Network: home.Mode == vms.HomeNetwork,
		Local: home.Mode == vms.HomeLocal, Unmounted: home.Mode == vms.HomeUnmounted, Mount: mounts[vms.VolumeHome]}
	p := auth.FromContext(ctx)
	for _, vol := range vols {
		if vmsapi.SeesVolume(p, vol) {
			s.Volumes = append(s.Volumes, u.viewVolume(ctx, vol, mounts))
		}
	}
	if home.Mode == vms.HomeFresh || home.Mode == vms.HomeCopy {
		s.Fresh, s.Copy, s.Holder = home.Mode == vms.HomeFresh, home.Mode == vms.HomeCopy, home.HolderName
		if home.HolderID != "" {
			s.HolderHref = serversPage + "/" + url.PathEscape(home.HolderID)
		}
	}
	return s, nil
}

// volumesView returns the caller's volumes list.
func (u *UI) volumesView(ctx context.Context) (*volumesListView, error) {
	p := auth.FromContext(ctx)
	vols, err := u.vms.Volumes(ctx, p.User.ID)
	if err != nil {
		return nil, err
	}
	data := &volumesListView{Limited: p.Method == auth.MethodToken && len(p.Servers) > 0}
	for _, v := range vols {
		// A token limited to servers sees only their data volumes.
		if vmsapi.SeesVolume(p, v) {
			vv := u.viewVolume(ctx, v, nil)
			vv.CanDelete = vv.CanDelete && !data.Limited
			data.Volumes = append(data.Volumes, vv)
		}
	}
	snaps, err := u.vms.Snapshots(ctx, p.User.ID)
	if err != nil {
		return nil, err
	}
	if data.SyncHome, err = u.vms.HasSyncHome(ctx, p.User.ID); err != nil {
		return nil, err
	}
	for _, n := range snaps {
		if vmsapi.SeesSnapshot(ctx, u.vms, p, n) {
			data.Snapshots = append(data.Snapshots, viewSnapshot(n, data.Limited, p.User.ID))
		}
	}
	return data, nil
}

func (u *UI) volumesList(w http.ResponseWriter, r *http.Request) {
	data, err := u.volumesView(r.Context())
	if err != nil {
		u.serversFailed(w, r, err)
		return
	}
	data.Notice = volumeNotices[r.URL.Query().Get("done")]
	u.renderPage(w, r, "volumes", pageData{Title: "Volumes", Nav: nav("Servers"), Page: data})
}

// volumeNotices are what the volumes list says after an action, by the
// done parameter.
var volumeNotices = map[string]string{
	"snapshot":         "Taking the snapshot. It shows as available once the provider has taken it.",
	"delete":           "Deleting the volume. It is gone once the provider has deleted it.",
	"snapshot-delete":  "Deleting the snapshot. It is gone once the provider has deleted it.",
	"snapshot-restore": "Restoring the snapshot into a new volume. A server of its name gets it once it is made.",
	"home-snapshot":    "Taking the snapshot of your sync home. It shows as available once it is copied.",
	"home-restore": "Restoring your sync home from the snapshot, after a snapshot of the home as it is, which undoes it. " +
		"Your sync home servers can start once it is done.",
}

// volumeRefusal says why a volume or snapshot action was refused, with
// its status, or 0 for a failure it can't explain.
func volumeRefusal(err error) (int, string) {
	var se *vms.VolumeStateError
	var ie *vms.InvalidError
	var qe *quotas.ExceededError
	switch {
	case errors.Is(err, vms.ErrVolumeNotFound), errors.Is(err, vms.ErrSnapshotNotFound):
		return http.StatusNotFound, "No such volume or snapshot."
	case errors.As(err, &se):
		return http.StatusConflict, "That isn't possible now: " + se.Problem + "."
	case errors.As(err, &ie):
		return http.StatusBadRequest, "The " + ie.Field + " is not valid: " + ie.Problem + "."
	case errors.As(err, &qe):
		return http.StatusConflict, "Over quota: " + qe.Message() + "."
	case errors.Is(err, vms.ErrNoObjectStorage):
		return http.StatusConflict, "That isn't possible now: sync homes need object storage, and none is configured."
	}
	if rl, ok := errors.AsType[*vms.RateLimitedError](err); ok {
		return http.StatusTooManyRequests, "Too many requests: " + rl.Problem + ". Try again later."
	}
	return 0, ""
}

// volumeAction returns the handler of a volume or snapshot action: it
// acts through the service with the API's access rules, then goes back
// to the volumes list, or to the server page the form's back field
// names. A refusal shows the volumes list with why.
func (u *UI) volumeAction(done string, do func(r *http.Request) error) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if fp := parseForm(w, r, maxFormBody); fp != nil {
			http.Error(w, fp.msg, fp.status)
			return
		}
		if err := do(r); err != nil {
			status, msg := volumeRefusal(err)
			if status == 0 {
				u.serversFailed(w, r, err)
				return
			}
			data, verr := u.volumesView(r.Context())
			if verr != nil {
				u.serversFailed(w, r, verr)
				return
			}
			data.Error = msg
			u.renderStatus(w, r, status, "volumes", pageData{Title: "Volumes", Nav: nav("Servers"), Page: data})
			return
		}
		if back := r.PostForm.Get("back"); strings.HasPrefix(back, serversPage+"/") && !strings.Contains(back, "//") {
			seeOther(w, back)
			return
		}
		seeOther(w, volumesPage+"?"+url.Values{"done": {done}}.Encode())
	}
}

// visibleVolume returns the volume the route names, when the caller
// sees it.
func (u *UI) visibleVolume(r *http.Request) (vms.Volume, error) {
	v, err := u.vms.GetVolume(r.Context(), chi.URLParam(r, "id"))
	if err != nil {
		return vms.Volume{}, err
	}
	if !vmsapi.SeesVolume(auth.FromContext(r.Context()), v) {
		return vms.Volume{}, vms.ErrVolumeNotFound
	}
	return v, nil
}

// visibleSnapshot returns the snapshot the route names, when the
// caller sees it.
func (u *UI) visibleSnapshot(r *http.Request) (vms.Snapshot, error) {
	n, err := u.vms.GetSnapshot(r.Context(), chi.URLParam(r, "id"))
	if err != nil {
		return vms.Snapshot{}, err
	}
	if !vmsapi.SeesSnapshot(r.Context(), u.vms, auth.FromContext(r.Context()), n) {
		return vms.Snapshot{}, vms.ErrSnapshotNotFound
	}
	return n, nil
}

func (u *UI) takeSnapshot(r *http.Request) error {
	v, err := u.visibleVolume(r)
	if err == nil {
		_, err = u.vms.TakeSnapshot(r.Context(), v.ID)
	}
	return err
}

// The actions take a browser session (auth.Policy), so a token limited
// to servers never reaches them.

func (u *UI) deleteVolume(r *http.Request) error {
	v, err := u.visibleVolume(r)
	if err == nil {
		_, err = u.vms.DeleteVolume(r.Context(), v.ID)
	}
	return err
}

func (u *UI) deleteSnapshot(r *http.Request) error {
	n, err := u.visibleSnapshot(r)
	if err == nil {
		_, err = u.vms.DeleteSnapshot(r.Context(), n.ID)
	}
	return err
}

// takeHomeSnapshot takes a snapshot of the caller's own sync home.
func (u *UI) takeHomeSnapshot(r *http.Request) error {
	_, err := u.vms.TakeHomeSnapshot(r.Context(), auth.FromContext(r.Context()).User.ID)
	return err
}

// restoreHome restores the snapshot's sync home from it.
func (u *UI) restoreHome(r *http.Request) error {
	n, err := u.visibleSnapshot(r)
	if err == nil {
		_, err = u.vms.RestoreHome(r.Context(), n.ID)
	}
	return err
}

func (u *UI) restoreSnapshot(r *http.Request) error {
	n, err := u.visibleSnapshot(r)
	if err != nil {
		return err
	}
	req := vms.RestoreRequest{Kind: r.PostForm.Get("kind"), Name: strings.TrimSpace(r.PostForm.Get("name"))}
	if req.Kind == vms.VolumeHome {
		req.Name = ""
	}
	if size := strings.TrimSpace(r.PostForm.Get("size")); size != "" {
		if req.Size, err = config.ParseSize(size); err != nil || req.Size <= 0 {
			return &vms.InvalidError{Field: "size", Problem: "must be a size, such as 100G"}
		}
	}
	_, err = u.vms.RestoreSnapshot(r.Context(), n.ID, req)
	return err
}
