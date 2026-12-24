package vmsapi

import (
	"context"
	"net/http"

	"github.com/go-chi/chi/v5"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/server"
	"github.com/josegonzalez/tidepool/internal/vms"
)

// Snapshots and volume deletion (PRD §7.29): a user takes snapshots of
// their own volumes, lists, deletes and restores them into new volumes,
// and deletes their volumes that aren't attached; admins any. A token
// limited to servers sees only the snapshots of the data volumes
// attached to them, and can't restore one or delete a volume.

// SnapshotJSON is a snapshot as the API shows it.
func SnapshotJSON(n vms.Snapshot) gen.Snapshot {
	source := gen.SnapshotSourceVolume
	if n.Source == vms.SnapshotSync {
		source = gen.SnapshotSourceSync
	}
	return gen.Snapshot{Id: n.ID, Source: source, Note: optional(n.Note), VolumeId: n.VolumeID, Kind: gen.SnapshotKind(n.Kind), VmName: optional(n.VMName),
		OwnerId: n.OwnerID, Owner: n.OwnerName, ProviderId: n.ProviderID, Region: n.Region,
		ProviderSnapshotId: optional(n.ProviderSnapshotID), SourceSizeBytes: n.SourceSizeBytes, SizeBytes: n.SizeBytes,
		Size: config.FormatSize(n.SizeBytes), SizeReported: n.SizeReported, State: gen.SnapshotState(n.State),
		Scheduled: n.Scheduled, CreatedBy: optional(n.CreatedBy), CreatedByName: optional(n.CreatedByName),
		Error: optional(n.Error), CreatedAt: n.CreatedAt, UpdatedAt: n.UpdatedAt}
}

// SnapshotsJSON is a list of snapshots as the API shows it.
func SnapshotsJSON(ns []vms.Snapshot) []gen.Snapshot {
	out := make([]gen.Snapshot, len(ns))
	for i, n := range ns {
		out[i] = SnapshotJSON(n)
	}
	return out
}

// SeesSnapshot reports whether the principal may see and change the
// snapshot: its owner, or an admin acting as one. A token limited to
// servers sees only those of a data volume attached to a server it may
// use.
func SeesSnapshot(ctx context.Context, svc *vms.Service, p *auth.Principal, n vms.Snapshot) bool {
	if !p.ActsAsAdmin() && n.OwnerID != p.User.ID {
		return false
	}
	if !serverLimited(p) {
		return true
	}
	v, err := svc.GetVolume(ctx, n.VolumeID)
	return err == nil && SeesVolume(p, v)
}

// visibleSnapshot returns the snapshot the route names, when the caller
// sees it.
func (a *api) visibleSnapshot(r *http.Request) (vms.Snapshot, error) {
	n, err := a.svc.GetSnapshot(r.Context(), chi.URLParam(r, "id"))
	if err != nil {
		return vms.Snapshot{}, err
	}
	if !SeesSnapshot(r.Context(), a.svc, auth.FromContext(r.Context()), n) {
		return vms.Snapshot{}, vms.ErrSnapshotNotFound
	}
	return n, nil
}

// forbidLimited answers 403 to a token limited to servers, reporting
// whether it did.
func forbidLimited(w http.ResponseWriter, r *http.Request, what string) bool {
	if !serverLimited(auth.FromContext(r.Context())) {
		return false
	}
	server.WriteError(w, http.StatusForbidden, "forbidden", "A token limited to servers can't "+what+".")
	return true
}

func (a *api) deleteVolume(w http.ResponseWriter, r *http.Request) {
	// A token limited to servers sees only attached volumes, which
	// can't be deleted.
	if forbidLimited(w, r, "delete a volume") {
		return
	}
	v, err := a.visibleVolume(r)
	if err != nil {
		writeVolumeErr(w, err)
		return
	}
	if v, err = a.svc.DeleteVolume(r.Context(), v.ID); err != nil {
		writeVolumeErr(w, err)
		return
	}
	server.WriteJSON(w, http.StatusAccepted, VolumeJSON(v))
}

func (a *api) volumeSnapshots(w http.ResponseWriter, r *http.Request) {
	v, err := a.visibleVolume(r)
	if err != nil {
		writeVolumeErr(w, err)
		return
	}
	list, err := a.svc.VolumeSnapshots(r.Context(), v.ID)
	if err != nil {
		writeVolumeErr(w, err)
		return
	}
	server.WriteJSON(w, http.StatusOK, gen.SnapshotList{Items: SnapshotsJSON(list)})
}

func (a *api) takeSnapshot(w http.ResponseWriter, r *http.Request) {
	v, err := a.visibleVolume(r)
	if err != nil {
		writeVolumeErr(w, err)
		return
	}
	n, err := a.svc.TakeSnapshot(r.Context(), v.ID)
	if err != nil {
		writeVolumeErr(w, err)
		return
	}
	server.WriteJSON(w, http.StatusAccepted, SnapshotJSON(n))
}

func (a *api) snapshots(w http.ResponseWriter, r *http.Request) {
	p := auth.FromContext(r.Context())
	list, err := a.svc.Snapshots(r.Context(), p.User.ID)
	if err != nil {
		writeVolumeErr(w, err)
		return
	}
	seen := list[:0:0]
	for _, n := range list {
		if SeesSnapshot(r.Context(), a.svc, p, n) {
			seen = append(seen, n)
		}
	}
	server.WriteJSON(w, http.StatusOK, gen.SnapshotList{Items: SnapshotsJSON(seen)})
}

func (a *api) snapshot(w http.ResponseWriter, r *http.Request) {
	n, err := a.visibleSnapshot(r)
	if err != nil {
		writeVolumeErr(w, err)
		return
	}
	server.WriteJSON(w, http.StatusOK, SnapshotJSON(n))
}

func (a *api) deleteSnapshot(w http.ResponseWriter, r *http.Request) {
	n, err := a.visibleSnapshot(r)
	if err != nil {
		writeVolumeErr(w, err)
		return
	}
	if n, err = a.svc.DeleteSnapshot(r.Context(), n.ID); err != nil {
		writeVolumeErr(w, err)
		return
	}
	server.WriteJSON(w, http.StatusAccepted, SnapshotJSON(n))
}

func (a *api) restoreSnapshot(w http.ResponseWriter, r *http.Request) {
	// A restore makes a volume no server of the token's holds.
	if forbidLimited(w, r, "restore a snapshot") {
		return
	}
	n, err := a.visibleSnapshot(r)
	if err != nil {
		writeVolumeErr(w, err)
		return
	}
	var body gen.SnapshotRestore
	if !server.DecodeJSON(w, r, MaxBody, &body) {
		return
	}
	req := vms.RestoreRequest{Name: deref(body.Name)}
	if body.Kind != nil {
		req.Kind = string(*body.Kind)
	}
	if body.Size != nil {
		if req.Size, err = config.ParseSize(*body.Size); err != nil || req.Size <= 0 {
			writeVolumeErr(w, &vms.InvalidError{Field: "size", Problem: "must be a size, such as 100G"})
			return
		}
	}
	v, err := a.svc.RestoreSnapshot(r.Context(), n.ID, req)
	if err != nil {
		writeVolumeErr(w, err)
		return
	}
	server.WriteJSON(w, http.StatusAccepted, VolumeJSON(v))
}
