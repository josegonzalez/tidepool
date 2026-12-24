package vmsapi_test

import (
	"net/http"
	"testing"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/vms/vmstest"
)

func TestTransferVolumesAPI(t *testing.T) {
	t.Parallel()
	h, _ := volHarness(t, false)
	a := h.stoppedServer("alpha")
	target := "/api/users/" + vmstest.Bob + "/volumes/transfer"
	body := `{"to":"` + vmstest.Ada + `"}`
	// Only admins, and not with a token limited to servers.
	h.expect("bob", http.MethodPost, target, body, http.StatusForbidden)
	h.expect("ada", http.MethodPost, target, body, http.StatusForbidden, "X-Test-Servers", a.Id)
	h.expect("ada", http.MethodPost, target, `{`, http.StatusBadRequest)
	// Bob must be disabled.
	if code(t, h.expect("ada", http.MethodPost, target, body, http.StatusConflict)) != "user_not_disabled" {
		t.Error("enabled code")
	}
	// Past the date only once held.
	h.exec(t, `UPDATE users SET disabled_at = ?, volumes_delete_after = ? WHERE id = ?`, vmstest.Start, vmstest.Start, vmstest.Bob)
	if code(t, h.expect("ada", http.MethodPost, target, body, http.StatusConflict)) != "past_date" {
		t.Error("past the date code")
	}
	h.exec(t, `UPDATE users SET offboard_hold_reason = 'legal' WHERE id = ?`, vmstest.Bob)
	if code(t, h.expect("ada", http.MethodPost, target, body, http.StatusConflict)) != "transfer_busy" {
		t.Error("attached code")
	}
	h.exec(t, `UPDATE volumes SET state = 'available', attached_vm_id = NULL WHERE owner_id = ?`, vmstest.Bob)
	h.exec(t, `UPDATE vms SET state = 'terminated', terminated_at = ? WHERE id = ?`, vmstest.Start, a.Id)
	if code(t, h.expect("ada", http.MethodPost, target, `{"to":"`+vmstest.Bob+`"}`, http.StatusBadRequest)) != "bad_target" {
		t.Error("self code")
	}
	h.expect("ada", http.MethodPost, "/api/users/nope/volumes/transfer", body, http.StatusNotFound)
	// Past Ada's storage quota only with the override.
	h.exec(t, `INSERT INTO quotas (subject_kind, subject_id, quota, limit_value, action, updated_at)
		VALUES ('user', ?, 'storage', '1M', 'block', ?)`, vmstest.Ada, vmstest.Start)
	h.expect("ada", http.MethodPost, target, body, http.StatusConflict)
	var got gen.VolumeTransfer
	h.expect("ada", http.MethodPost, target, `{"to":"`+vmstest.Ada+`","override_quota":true}`, http.StatusOK).JSON(t, &got)
	if got.Volumes != 2 || got.SyncHome || got.QuotaOverride == nil {
		t.Errorf("transfer = %+v", got)
	}
	if code(t, h.expect("ada", http.MethodPost, target, body, http.StatusConflict)) != "nothing_to_transfer" {
		t.Error("nothing code")
	}
}
