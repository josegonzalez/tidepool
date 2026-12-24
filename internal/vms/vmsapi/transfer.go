package vmsapi

import (
	"errors"
	"net/http"

	"github.com/go-chi/chi/v5"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/server"
	"github.com/josegonzalez/tidepool/internal/vms"
)

// transferVolumes gives a disabled user's volumes, volume snapshots and
// sync home to another user (PRD §7.26.2). Admins only.
func (a *api) transferVolumes(w http.ResponseWriter, r *http.Request) {
	if forbidLimited(w, r, "transfer volumes") {
		return
	}
	if !auth.FromContext(r.Context()).ActsAsAdmin() {
		server.WriteError(w, http.StatusForbidden, "forbidden", "Only an admin can transfer a user's volumes.")
		return
	}
	var body gen.VolumeTransferRequest
	if !server.DecodeJSON(w, r, MaxBody, &body) {
		return
	}
	res, err := a.svc.TransferUserData(r.Context(), chi.URLParam(r, "id"), body.To, body.OverrideQuota != nil && *body.OverrideQuota)
	if err != nil {
		writeTransferErr(w, err)
		return
	}
	server.WriteJSON(w, http.StatusOK, TransferJSON(res))
}

// TransferJSON is a transfer's result as the API shows it.
func TransferJSON(r vms.TransferResult) gen.VolumeTransfer {
	out := gen.VolumeTransfer{Volumes: r.Volumes, Snapshots: r.Snapshots, SyncHome: r.SyncHome, StorageBytes: r.StorageBytes}
	if r.QuotaOverride != "" {
		out.QuotaOverride = &r.QuotaOverride
	}
	return out
}

// writeTransferErr answers a transfer's error.
func writeTransferErr(w http.ResponseWriter, err error) {
	if te, ok := errors.AsType[*vms.TransferError](err); ok {
		status := http.StatusConflict
		if te.Code == vms.TransferTarget {
			status = http.StatusBadRequest
		}
		server.WriteError(w, status, te.Code, "Can't transfer: "+te.Problem+".")
		return
	}
	writeVolumeErr(w, err)
}
