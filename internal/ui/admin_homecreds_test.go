package ui

import (
	"bytes"
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/josegonzalez/tidepool/internal/config"
)

// TestUserPageHomeCredentials: an admin sets and unsets a user's home
// credentials on the user's page, which lists the names templates need,
// and never shows a value.
func TestUserPageHomeCredentials(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	admin := signedInAdmin(t, s)
	jose := s.addLinkable("jose")
	page := "/admin/users/" + jose.ID
	me := s.user("admin")
	if _, err := s.tpl.Create(context.Background(), me.ID, "nfs", config.TemplateSpec(`{"provider":"docker","home":{"mode":"network"},
		"home_network":{"mount_script":"mount","credentials":["keytab"]}}`)); err != nil {
		t.Fatal(err)
	}
	expectPage(t, admin.send(http.MethodGet, page, nil), http.StatusOK, "Home credentials", `data-credential="keytab"`, "not set", ">nfs<")

	// A binary value, in base64.
	expectRedirect(t, admin.send(http.MethodPost, page+"/home-credentials", url.Values{"name": {"keytab"}, "value": {"BQIA\nAQ=="},
		"base64": {"1"}}), page+"?saved=home_value_set")
	w := admin.send(http.MethodGet, page+"?saved=home_value_set", nil)
	expectPage(t, w, http.StatusOK, "The home credential is set.", "by admin", "Unset keytab")
	if strings.Contains(w.Body.String(), "BQIA") {
		t.Error("the page shows the value")
	}
	if v, _ := s.creds.Values(context.Background(), jose.ID, []string{"keytab"}); !bytes.Equal(v["keytab"], []byte{5, 2, 0, 1}) {
		t.Errorf("value = %v", v)
	}
	// A text value, kept as typed.
	expectRedirect(t, admin.send(http.MethodPost, page+"/home-credentials", url.Values{"name": {" meta_url "}, "value": {"redis://x/1"}}),
		page+"?saved=home_value_set")
	if v, _ := s.creds.Values(context.Background(), jose.ID, []string{"meta_url"}); string(v["meta_url"]) != "redis://x/1" {
		t.Errorf("value = %q", v)
	}
	expectPage(t, admin.send(http.MethodPost, page+"/home-credentials", url.Values{"name": {"keytab"}, "value": {"%%%"}, "base64": {"1"}}),
		http.StatusBadRequest, "isn&#39;t valid base64")
	expectPage(t, admin.send(http.MethodPost, page+"/home-credentials", url.Values{"name": {"Bad"}, "value": {"x"}}),
		http.StatusBadRequest, "The credential&#39;s name must be")

	expectRedirect(t, admin.send(http.MethodPost, page+"/home-credentials/keytab/unset", url.Values{}), page+"?saved=home_value_unset")
	expectPage(t, admin.send(http.MethodGet, page+"?saved=home_value_unset", nil), http.StatusOK, "The home credential is unset.")
	expectPage(t, admin.send(http.MethodPost, page+"/home-credentials/keytab/unset", url.Values{}), http.StatusNotFound,
		"no home credential of that name")
	// A form too large is refused.
	expectPage(t, admin.send(http.MethodPost, page+"/home-credentials", url.Values{"name": {"keytab"},
		"value": {strings.Repeat("x", homeCredFormBody)}}), http.StatusRequestEntityTooLarge)
}
