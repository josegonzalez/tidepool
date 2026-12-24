package vmsapi

import (
	"net/http"

	"github.com/go-chi/chi/v5"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/server"
)

// Snapshots of sync homes (PRD §7.29, §7.9.5): a user takes snapshots
// of their own sync home and restores it from one, and an admin of
// anyone's. They are listed, read and deleted with the volume
// snapshots. A token limited to servers can do none of this.

func (a *api) takeMyHomeSnapshot(w http.ResponseWriter, r *http.Request) {
	if forbidLimited(w, r, "snapshot a sync home") {
		return
	}
	a.takeHomeSnapshot(w, r, auth.FromContext(r.Context()).User.ID)
}

func (a *api) takeUserHomeSnapshot(w http.ResponseWriter, r *http.Request) {
	if forbidLimited(w, r, "snapshot a sync home") {
		return
	}
	if !auth.FromContext(r.Context()).ActsAsAdmin() {
		server.WriteError(w, http.StatusForbidden, "forbidden", "Only an admin can snapshot another user's sync home.")
		return
	}
	a.takeHomeSnapshot(w, r, chi.URLParam(r, "id"))
}

func (a *api) takeHomeSnapshot(w http.ResponseWriter, r *http.Request, userID string) {
	n, err := a.svc.TakeHomeSnapshot(r.Context(), userID)
	if err != nil {
		writeVolumeErr(w, err)
		return
	}
	server.WriteJSON(w, http.StatusAccepted, SnapshotJSON(n))
}

func (a *api) restoreHome(w http.ResponseWriter, r *http.Request) {
	if forbidLimited(w, r, "restore a snapshot") {
		return
	}
	n, err := a.visibleSnapshot(r)
	if err != nil {
		writeVolumeErr(w, err)
		return
	}
	res, err := a.svc.RestoreHome(r.Context(), n.ID)
	if err != nil {
		writeVolumeErr(w, err)
		return
	}
	out := gen.HomeRestore{Snapshot: SnapshotJSON(res.Snapshot)}
	if res.Before.ID != "" {
		before := SnapshotJSON(res.Before)
		out.BeforeSnapshot = &before
	}
	server.WriteJSON(w, http.StatusAccepted, out)
}
