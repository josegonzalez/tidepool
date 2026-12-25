package secretstoresapi

import (
	"net/http"
	"strings"
	"testing"

	"github.com/josegonzalez/tidepool/internal/api/gen"
)

// TestSecretStoreCredential: a stored credential is taken on create and
// on change, never answered, and removed only from a store with an
// audience.
func TestSecretStoreCredential(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	const stores = "/api/admin/secret-stores"
	h.send("ada", http.MethodPost, stores, `{"name":"legacy","type":"vault","address":"https://vault.example.com",
		"credential":{"role_id":"r"}}`, http.StatusBadRequest, "bad_request")
	h.send("ada", http.MethodPost, stores, `{"name":"legacy","type":"vault","address":"https://vault.example.com",
		"credential":{"role_id":"r","secret_id":"s3cret","extra":"x"}}`, http.StatusBadRequest, "")
	var made gen.SecretStore
	resp := h.send("ada", http.MethodPost, stores, `{"name":"legacy","type":"vault","address":"https://vault.example.com",
		"credential":{"role_id":"r","secret_id":"s3cret"}}`, http.StatusCreated, "")
	resp.JSON(t, &made)
	if !made.CredentialSet || made.CredentialSetAt == nil || made.CredentialSetBy != nil || made.Audience != "" ||
		strings.Contains(string(resp.Body), "s3cret") {
		t.Errorf("created = %s", resp.Body)
	}
	var list gen.SecretStoreList
	resp = h.send("ada", http.MethodGet, stores, "", http.StatusOK, "")
	resp.JSON(t, &list)
	if len(list.Items) != 2 || list.Items[0].CredentialSet || !list.Items[1].CredentialSet || strings.Contains(string(resp.Body), "s3cret") {
		t.Errorf("list = %s", resp.Body)
	}
	h.send("ada", http.MethodPatch, stores+"/"+made.Id, `{"credential":{"role_id":"r","secret_id":"new"}}`, http.StatusOK, "")
	h.send("ada", http.MethodPatch, stores+"/"+made.Id, `{"remove_credential":true}`, http.StatusConflict, "audience_required")
	h.send("ada", http.MethodPatch, stores+"/"+made.Id, `{"address":"https://vault2.example.com"}`, http.StatusConflict, "credential_required")
	h.send("ada", http.MethodPatch, stores+"/"+made.Id, `{"address":"https://vault2.example.com","credential":{"role_id":"r","secret_id":"s"}}`,
		http.StatusOK, "")
	var changed gen.SecretStore
	h.send("ada", http.MethodPatch, stores+"/"+made.Id, `{"remove_credential":true,"audience":"vault","role":"tidepool"}`,
		http.StatusOK, "").JSON(t, &changed)
	if changed.CredentialSet || changed.CredentialSetAt != nil || changed.Audience != "vault" {
		t.Errorf("changed = %+v", changed)
	}
}
