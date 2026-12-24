package vmsapi

import (
	"context"
	"errors"
	"math"
	"net/http"
	"strconv"

	"github.com/go-chi/chi/v5"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/providers"
	"github.com/josegonzalez/tidepool/internal/server"
	"github.com/josegonzalez/tidepool/internal/vms"
)

// Volumes (PRD §7.9, §13.3) under /api/volumes: a user lists and reads
// their own home and data volumes, attaches a data volume to another of
// their stopped servers, detaches it, and grows it. Admins read any
// volume; another user's volume answers 404, as one that doesn't exist
// does.

// MountVolumes returns the function that adds the volume routes to a
// router, for server.Options.Mount.
func MountVolumes(o Options) func(chi.Router) {
	a := &api{svc: o.Service, perms: o.Permissions}
	return func(r chi.Router) {
		r.Get("/api/volumes", a.volumes)
		r.Get("/api/volumes/{id}", a.volume)
		r.Patch("/api/volumes/{id}", a.growVolume)
		r.Post("/api/volumes/{id}/attach", a.attachVolume)
		r.Post("/api/volumes/{id}/detach", a.detachVolume)
		r.Delete("/api/volumes/{id}", a.deleteVolume)
		r.Get("/api/volumes/{id}/snapshots", a.volumeSnapshots)
		r.Post("/api/volumes/{id}/snapshots", a.takeSnapshot)
		r.Get("/api/snapshots", a.snapshots)
		r.Get("/api/snapshots/{id}", a.snapshot)
		r.Delete("/api/snapshots/{id}", a.deleteSnapshot)
		r.Post("/api/snapshots/{id}/restore", a.restoreSnapshot)
		r.Post("/api/snapshots/{id}/restore-home", a.restoreHome)
		r.Post("/api/me/home/snapshots", a.takeMyHomeSnapshot)
		r.Post("/api/users/{id}/home/snapshots", a.takeUserHomeSnapshot)
		r.Post("/api/users/{id}/volumes/transfer", a.transferVolumes)
	}
}

// VolumeJSON is a volume as the API shows it.
func VolumeJSON(v vms.Volume) gen.Volume {
	out := gen.Volume{Id: v.ID, Kind: gen.VolumeKind(v.Kind), OwnerId: v.OwnerID, Owner: v.OwnerName, VmName: optional(v.VMName),
		ProviderId: v.ProviderID, Region: v.Region, ProviderVolumeId: optional(v.ProviderVolumeID), SizeBytes: v.SizeBytes,
		Size: config.FormatSize(v.SizeBytes), State: gen.VolumeState(v.State), AttachedVmId: optional(v.AttachedVMID),
		AttachedVmName: optional(v.AttachedVMName), Error: optional(v.Error), CreatedAt: v.CreatedAt, UpdatedAt: v.UpdatedAt,
		SourceSnapshotId: optional(v.SourceSnapshotID)}
	if !v.LastDetachedAt.IsZero() {
		out.LastDetachedAt = &v.LastDetachedAt
	}
	if !v.DeleteAfter.IsZero() {
		out.DeleteAfter = &v.DeleteAfter
	}
	if v.Scratch {
		out.Scratch = &v.Scratch
	}
	if v.Cost.Known {
		out.CostMonthlyCents = &v.Cost.MonthlyCents
	}
	return out
}

// VolumesJSON is a list of volumes as the API shows it.
func VolumesJSON(vs []vms.Volume) []gen.Volume {
	out := make([]gen.Volume, len(vs))
	for i, v := range vs {
		out[i] = VolumeJSON(v)
	}
	return out
}

// HomeJSON is a server's home as the API shows it.
func HomeJSON(h vms.Home) gen.VMHome {
	mode := gen.VMHomeModeNone
	if h.Mode != "" {
		mode = gen.VMHomeMode(h.Mode)
	}
	return gen.VMHome{Mode: mode, HolderId: optional(h.HolderID), HolderName: optional(h.HolderName)}
}

// withVolumes adds the server's volumes and home to its detail.
func withVolumes(ctx context.Context, svc *vms.Service, out *gen.VM) error {
	vols, err := svc.VMVolumes(ctx, out.Id)
	if err != nil {
		return err
	}
	home, err := svc.HomeOf(ctx, out.Id)
	if err != nil {
		return err
	}
	// A token limited to servers sees only their data volumes.
	p := auth.FromContext(ctx)
	seen := vols[:0:0]
	for _, v := range vols {
		if p == nil || !serverLimited(p) || SeesVolume(p, v) {
			seen = append(seen, v)
		}
	}
	list, h := VolumesJSON(seen), HomeJSON(home)
	out.Volumes, out.Home = &list, &h
	v, err := svc.Get(ctx, out.Id)
	if err != nil {
		return err
	}
	st, err := svc.SyncStatusOf(ctx, v)
	if errors.Is(err, vms.ErrNotSync) {
		return nil
	}
	if err != nil {
		return err
	}
	sj := SyncJSON(st)
	out.Sync = &sj
	return nil
}

// SeesVolume reports whether the principal may see and change the
// volume: its owner, or an admin acting as one. An API token limited to
// servers sees only data volumes attached to a server it may use, never
// a home volume or one that isn't attached.
func SeesVolume(p *auth.Principal, v vms.Volume) bool {
	if !p.ActsAsAdmin() && v.OwnerID != p.User.ID {
		return false
	}
	if serverLimited(p) {
		return v.Kind == vms.VolumeData && v.AttachedVMID != "" && p.AllowsServer(v.AttachedVMID)
	}
	return true
}

// serverLimited reports whether the principal is an API token limited
// to servers.
func serverLimited(p *auth.Principal) bool {
	return p.Method == auth.MethodToken && len(p.Servers) > 0
}

// visibleVolume returns the volume the route names, when the caller sees
// it.
func (a *api) visibleVolume(r *http.Request) (vms.Volume, error) {
	v, err := a.svc.GetVolume(r.Context(), chi.URLParam(r, "id"))
	if err != nil {
		return vms.Volume{}, err
	}
	if !SeesVolume(auth.FromContext(r.Context()), v) {
		return vms.Volume{}, vms.ErrVolumeNotFound
	}
	return v, nil
}

// writeVolumeErr answers a volume request's error.
func writeVolumeErr(w http.ResponseWriter, err error) {
	var se *vms.VolumeStateError
	switch {
	case errors.Is(err, vms.ErrVolumeNotFound), errors.Is(err, vms.ErrSnapshotNotFound):
		server.WriteError(w, http.StatusNotFound, "not_found", "No such object.")
	case errors.Is(err, vms.ErrVolumeUnsupported):
		server.WriteError(w, http.StatusConflict, "unsupported",
			"The volume's provider can't do that: it mounts volumes only when it makes a server, as the Docker example does.")
	case errors.As(err, &se):
		server.WriteError(w, http.StatusConflict, "conflict", "The change isn't possible now: "+se.Problem+".")
	case errors.Is(err, vms.ErrNoObjectStorage):
		server.WriteError(w, http.StatusBadRequest, "bad_request",
			"Sync homes and their snapshots need object storage, and the control server has none configured (storage.object_storage).")
	case errors.Is(err, providers.ErrDegraded):
		server.WriteError(w, http.StatusConflict, "provider_degraded", "The volume's provider is degraded; try again once it recovers.")
	default:
		if rl, ok := errors.AsType[*vms.RateLimitedError](err); ok {
			w.Header().Set("Retry-After", strconv.Itoa(int(math.Ceil(rl.RetryAfter.Seconds()))))
			server.WriteError(w, http.StatusTooManyRequests, "rate_limited", "Too many requests: "+rl.Problem+"; try again later.")
			return
		}
		if perr, ok := errors.AsType[*providers.Error](err); ok {
			server.WriteError(w, http.StatusBadGateway, "provider_error", "The provider failed: "+perr.Error()+".")
			return
		}
		writeErr(w, err)
	}
}

func (a *api) volumes(w http.ResponseWriter, r *http.Request) {
	p := auth.FromContext(r.Context())
	vols, err := a.svc.Volumes(r.Context(), p.User.ID)
	if err != nil {
		writeVolumeErr(w, err)
		return
	}
	seen := vols[:0:0]
	for _, v := range vols {
		if SeesVolume(p, v) {
			seen = append(seen, v)
		}
	}
	server.WriteJSON(w, http.StatusOK, gen.VolumeList{Items: VolumesJSON(seen)})
}

func (a *api) volume(w http.ResponseWriter, r *http.Request) {
	v, err := a.visibleVolume(r)
	if err != nil {
		writeVolumeErr(w, err)
		return
	}
	server.WriteJSON(w, http.StatusOK, VolumeJSON(v))
}

func (a *api) growVolume(w http.ResponseWriter, r *http.Request) {
	v, err := a.visibleVolume(r)
	if err != nil {
		writeVolumeErr(w, err)
		return
	}
	var body gen.VolumeGrow
	if !server.DecodeJSON(w, r, MaxBody, &body) {
		return
	}
	size, err := config.ParseSize(body.Size)
	if err != nil {
		writeVolumeErr(w, &vms.InvalidError{Field: "size", Problem: "must be a size, such as 100G"})
		return
	}
	v, err = a.svc.GrowVolume(r.Context(), v.ID, size)
	if err != nil {
		writeVolumeErr(w, err)
		return
	}
	server.WriteJSON(w, http.StatusOK, VolumeJSON(v))
}

func (a *api) attachVolume(w http.ResponseWriter, r *http.Request) {
	if serverLimited(auth.FromContext(r.Context())) {
		// An attach moves a volume onto a server: the volume came from a
		// server the token may not use.
		server.WriteError(w, http.StatusForbidden, "forbidden", "A token limited to servers can't attach a volume.")
		return
	}
	v, err := a.visibleVolume(r)
	if err != nil {
		writeVolumeErr(w, err)
		return
	}
	var body gen.VolumeAttach
	if !server.DecodeJSON(w, r, MaxBody, &body) {
		return
	}
	target, err := a.findServer(r.Context(), v.OwnerID, body.Vm)
	if err != nil {
		writeVolumeErr(w, err)
		return
	}
	v, err = a.svc.AttachVolume(r.Context(), v.ID, target.ID)
	if errors.Is(err, vms.ErrNotFound) {
		err = &vms.InvalidError{Field: "vm", Problem: "no server of the volume's owner has that id or name"}
	}
	if err != nil {
		writeVolumeErr(w, err)
		return
	}
	server.WriteJSON(w, http.StatusOK, VolumeJSON(v))
}

// findServer returns the owner's server ref names, by id or by name,
// among those the caller sees.
func (a *api) findServer(ctx context.Context, owner, ref string) (vms.VM, error) {
	p := auth.FromContext(ctx)
	notFound := &vms.InvalidError{Field: "vm", Problem: "no server of the volume's owner has that id or name"}
	if v, err := a.svc.Get(ctx, ref); err == nil {
		if v.OwnerID == owner && Sees(p, v) {
			return v, nil
		}
		return vms.VM{}, notFound
	}
	list, err := a.svc.List(ctx, vms.Filter{OwnerID: owner, Name: ref, Limit: 1})
	if err != nil {
		return vms.VM{}, err
	}
	if len(list) == 0 || !Sees(p, list[0]) {
		return vms.VM{}, notFound
	}
	return list[0], nil
}

func (a *api) detachVolume(w http.ResponseWriter, r *http.Request) {
	v, err := a.visibleVolume(r)
	if err != nil {
		writeVolumeErr(w, err)
		return
	}
	v, err = a.svc.DetachVolume(r.Context(), v.ID)
	if err != nil {
		writeVolumeErr(w, err)
		return
	}
	server.WriteJSON(w, http.StatusOK, VolumeJSON(v))
}
