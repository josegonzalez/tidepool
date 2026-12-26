package ui

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/josegonzalez/tidepool/internal/config"
)

// TestSecretStoreCredentialPages: a store made with a stored credential
// is marked, its credential set, replaced and removed from its page and
// never shown.
func TestSecretStoreCredentialPages(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	admin := signedInAdmin(t, s)
	expectPage(t, admin.send(http.MethodGet, adminStoresPage, nil), http.StatusOK, "data-new-credential",
		`name="login" value="federated" checked`, `name="cred_role_id"`, `name="cred_client_secret"`, `<textarea id="cred_gcp_key"`)

	legacy := url.Values{"name": {"legacy"}, "type": {"vault"}, "address": {"https://vault.example.com"}, "login": {"stored"},
		"cred_role_id": {"role"}, "cred_secret_id": {""}, "cred_client_secret": {"ignored"}}
	// A mistake keeps the form, with the login, but not the credential.
	w := admin.send(http.MethodPost, adminStoresPage, legacy)
	expectPage(t, w, http.StatusBadRequest, "secret id", `name="login" value="stored" checked`, `value="legacy"`)
	if strings.Contains(w.Body.String(), `value="role"`) {
		t.Error("the credential is shown again")
	}
	legacy.Set("cred_secret_id", "s3cret-id")
	w = admin.send(http.MethodPost, adminStoresPage, legacy)
	if w.Code != http.StatusSeeOther {
		t.Fatalf("create = %d: %s", w.Code, w.Body)
	}
	page := strings.TrimSuffix(w.Header().Get("Location"), "?saved=created")
	got, err := s.stores.Get(t.Context(), strings.TrimPrefix(page, adminStoresPage+"/"))
	if err != nil || !got.StoredCredential || got.Audience != "" {
		t.Fatalf("made = %+v, %v", got, err)
	}
	expectPage(t, admin.send(http.MethodGet, adminStoresPage, nil), http.StatusOK, "data-stored-credential", ">none<")
	w = admin.send(http.MethodGet, page, nil)
	expectPage(t, w, http.StatusOK, "data-credential", "Tidepool holds a credential for this store", "secret_id_num_uses", "Replace credential",
		"Remove credential", `name="cred_role_id"`, `name="audience" value="" maxlength="256" spellcheck="false" autocapitalize="none">`)
	if strings.Contains(w.Body.String(), "s3cret-id") || strings.Contains(w.Body.String(), `name="cred_client_secret"`) {
		t.Errorf("the store's page: %s", w.Body)
	}

	// A template that refreshes its servers' secrets from it on an interval
	// is named, as each uses up the secret id.
	const refs = `{"provider":"docker","secret_refs":[{"name":"npm","store":"Legacy","path":"p","env":"NPM_TOKEN"}]`
	var ids []string
	for name, spec := range map[string]string{"often": refs + `,"secrets":{"refresh_interval":"1h"}}`, "never": refs + `}`} {
		sp, err := config.ParseTemplateSpec([]byte(spec))
		if err != nil {
			t.Fatal(err)
		}
		tpl, err := s.tpl.Create(t.Context(), "u1", name, sp)
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, tpl.ID)
		got := admin.send(http.MethodGet, "/admin/templates/"+tpl.ID, nil).Body.String()
		if strings.Contains(got, "data-secret-id-uses") != (name == "often") {
			t.Errorf("the page of the template %s: %s", name, got)
		}
	}
	expectPage(t, admin.send(http.MethodGet, page, nil), http.StatusOK, "data-secret-id-uses>Servers of often refresh")
	for _, id := range ids {
		if err := s.tpl.Delete(t.Context(), id); err != nil {
			t.Fatal(err)
		}
	}

	// Replacing it checks it, and removing it needs an audience.
	expectPage(t, admin.send(http.MethodPost, page+"/credential", url.Values{"cred_role_id": {"role"}}), http.StatusBadRequest, "secret id")
	expectPage(t, admin.send(http.MethodPost, page+"/credential", nil), http.StatusUnsupportedMediaType)
	expectPage(t, admin.send(http.MethodPost, adminStoresPage+"/nope/credential", url.Values{}), http.StatusNotFound)
	expectRedirect(t, admin.send(http.MethodPost, page+"/credential", url.Values{"cred_role_id": {"role"}, "cred_secret_id": {"new-id"}}),
		page+"?saved=credential")
	expectPage(t, admin.send(http.MethodGet, page+"?saved=credential", nil), http.StatusOK, "The stored credential is set.")
	expectPage(t, admin.send(http.MethodPost, page+"/credential/delete", url.Values{}), http.StatusConflict, "This store has no audience")
	expectPage(t, admin.send(http.MethodPost, page, url.Values{"address": {"https://vault2.example.com"}}), http.StatusConflict,
		"so they change only with a new credential")
	expectRedirect(t, admin.send(http.MethodPost, page, url.Values{"audience": {"vault"}, "address": {"https://vault.example.com"},
		"role": {"tidepool"}}), page+"?saved=saved")
	expectRedirect(t, admin.send(http.MethodPost, page+"/credential/delete", url.Values{}), page+"?saved=uncredential")
	w = admin.send(http.MethodGet, page+"?saved=uncredential", nil)
	expectPage(t, w, http.StatusOK, "The stored credential is removed.", "none, servers present identity tokens", "Set credential")
	if strings.Contains(w.Body.String(), "Remove credential") {
		t.Error("a store without a credential offers removing it")
	}
}
