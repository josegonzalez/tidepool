package ui

import (
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/homeseed"
	"github.com/josegonzalez/tidepool/internal/secrets"
	"github.com/josegonzalez/tidepool/internal/secretstores"
	"github.com/josegonzalez/tidepool/internal/store/storetest"
)

// vaultStore is a store's form as the page posts it.
func vaultStore(name string, userRefs bool) url.Values {
	f := url.Values{"name": {name}, "type": {"vault"}, "audience": {"vault"}, "address": {"https://vault.example.com"},
		"role": {"tidepool"}}
	if userRefs {
		f.Set("user_refs", "true")
	}
	return f
}

func TestSecretStoresPages(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	s.cfg.SecretStores = config.SecretStores{{Name: "corp", Type: secrets.TypeAWS, Audience: "sts.amazonaws.com", Region: "us-east-1",
		Role: "arn:aws:iam::123456789012:role/tidepool"}}
	admin := signedInAdmin(t, s)
	expectPage(t, admin.send(http.MethodGet, adminStoresPage, nil), http.StatusOK, "<title>Secret stores · Tidepool</title>",
		`<a href="/admin/secret-stores" class="active" aria-current="page">Secret stores</a>`,
		`<a href="/admin/secret-stores/config:corp">corp</a>`, `<span class="chip">config</span>`, "templates only", "Add a secret store")
	dev := signedInDeveloper(t, s)
	if w := dev.send(http.MethodGet, adminStoresPage, nil); w.Code != http.StatusForbidden {
		t.Errorf("a developer's GET = %d", w.Code)
	}

	// Mistakes keep the form.
	expectPage(t, admin.send(http.MethodPost, adminStoresPage, vaultStore("Corp", true)), http.StatusConflict, "That name is taken",
		`value="Corp"`, `value="https://vault.example.com"`, `name="user_refs" value="true" checked`)
	noRole := vaultStore("vault", false)
	noRole.Del("role")
	expectPage(t, admin.send(http.MethodPost, adminStoresPage, noRole), http.StatusBadRequest, "The role ", `<option value="vault" selected>`)
	expectPage(t, admin.send(http.MethodPost, adminStoresPage, nil), http.StatusUnsupportedMediaType)

	w := admin.send(http.MethodPost, adminStoresPage, vaultStore("vault", true))
	if w.Code != http.StatusSeeOther {
		t.Fatalf("create = %d: %s", w.Code, w.Body)
	}
	page := w.Header().Get("Location")
	expectPage(t, admin.send(http.MethodGet, page, nil), http.StatusOK, "The secret store is made.", `<span data-store-type>vault</span>`,
		`name="address" value="https://vault.example.com"`, `name="mount"`, `name="namespace"`, "The JWT role's name.",
		"Save secret store", "Delete secret store", `name="user_refs" value="true" checked`)
	page = strings.TrimSuffix(page, "?saved=created")
	expectPage(t, admin.send(http.MethodGet, adminStoresPage, nil), http.StatusOK, ">vault</a>", "allowed", `<span class="muted">database</span>`)

	// Saving changes the fields the form holds, and a mistake keeps
	// what was typed.
	expectRedirect(t, admin.send(http.MethodPost, page, url.Values{"audience": {"vault-2"}, "address": {"https://vault.example.com"},
		"role": {"servers"}, "mount": {"oidc"}, "namespace": {""}}), page+"?saved=saved")
	expectPage(t, admin.send(http.MethodGet, page+"?saved=saved", nil), http.StatusOK, "The secret store is saved.", `value="vault-2"`,
		`value="oidc"`, `name="user_refs" value="true">`)
	expectPage(t, admin.send(http.MethodPost, page, url.Values{"audience": {"vault-2"}, "address": {"ftp://x"}, "role": {"typed"},
		"user_refs": {"true"}}), http.StatusBadRequest, "The address ", `value="ftp://x"`, `value="typed"`, `value="true" checked`)
	expectPage(t, admin.send(http.MethodPost, page, nil), http.StatusUnsupportedMediaType)
	if got, _ := s.stores.Get(t.Context(), strings.TrimPrefix(page, adminStoresPage+"/")); got.Role != "servers" || got.Mount != "oidc" ||
		got.UserRefs {
		t.Errorf("saved = %+v", got.Store)
	}

	// The other kinds show their own fields, and the file's is read only.
	expectPage(t, admin.send(http.MethodGet, adminStoresPage+"/config:corp", nil), http.StatusOK, "Declared in the configuration file",
		`<fieldset class="plain" disabled>`, `name="region" value="us-east-1"`, "The IAM role's ARN.")
	if w := admin.send(http.MethodGet, adminStoresPage+"/config:corp", nil); strings.Contains(w.Body.String(), "Delete secret store") ||
		strings.Contains(w.Body.String(), `name="address"`) {
		t.Errorf("a declared store's page: %s", w.Body)
	}
	expectPage(t, admin.send(http.MethodPost, adminStoresPage+"/config:corp", url.Values{"role": {"x"}}), http.StatusConflict,
		"managed in the configuration file", "arn:aws:iam::123456789012:role/tidepool")
	for kind, in := range map[string]secrets.Store{
		"gcp": {Name: "gcp", Type: secrets.TypeGCP, Audience: "//iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/p/providers/t"},
		"azure": {Name: "azure", Type: secrets.TypeAzure, Audience: "api://AzureADTokenExchange", Address: "https://kv.vault.azure.net",
			Role: "11111111-2222-3333-4444-555555555555", Tenant: "contoso.onmicrosoft.com"},
	} {
		info, err := s.stores.CreateStore(t.Context(), in, nil)
		if err != nil {
			t.Fatal(err)
		}
		want := map[string]string{"gcp": "The service account to act as", "azure": `name="tenant" value="contoso.onmicrosoft.com"`}[kind]
		expectPage(t, admin.send(http.MethodGet, adminStoresPage+"/"+info.ID, nil), http.StatusOK, want)
	}
	// A GCP store that acts as a service account is for templates only
	// too: the form says so and the save is refused.
	for _, in := range func() []secretstores.Info { l, _ := s.stores.List(t.Context()); return l }() {
		if in.Type != secrets.TypeGCP {
			continue
		}
		page := adminStoresPage + "/" + in.ID
		expectPage(t, admin.send(http.MethodGet, page, nil), http.StatusOK, "It can't be on with a role")
		form := url.Values{"audience": {in.Audience}, "role": {"reader@proj.iam.gserviceaccount.com"}, "user_refs": {"true"}}
		expectPage(t, admin.send(http.MethodPost, page, form), http.StatusBadRequest, "The user refs can&#39;t be on for gcp stores with a role")
	}
	// An Azure store is for templates only, and says so.
	az, _, _ := s.stores.Effective(t.Context(), "azure")
	if az.UserRefs {
		t.Error("the azure store takes users' refs")
	}
	list, _ := s.stores.List(t.Context())
	for _, in := range list {
		if in.Type == secrets.TypeAzure {
			w := admin.send(http.MethodGet, adminStoresPage+"/"+in.ID, nil)
			expectPage(t, w, http.StatusOK, "data-shared", "Every server a template lets at this store reads the same secrets")
			if strings.Contains(w.Body.String(), `name="user_refs"`) {
				t.Error("an azure store offers users' refs")
			}
		}
	}
	azure := url.Values{"name": {"kv"}, "type": {"azure"}, "audience": {"api://AzureADTokenExchange"}, "address": {"https://kv.vault.azure.net"},
		"role": {"11111111-2222-3333-4444-555555555555"}, "tenant": {"contoso.onmicrosoft.com"}, "user_refs": {"true"}}
	expectPage(t, admin.send(http.MethodPost, adminStoresPage, azure), http.StatusBadRequest, "The user refs can&#39;t be on for azure stores")

	// Problems show on the list and on the store's page: an http
	// address, an audience shared with a store users may not name, and
	// a store that refs name but is gone.
	for _, in := range []secrets.Store{
		{Name: "plain", Type: secrets.TypeVault, Audience: "vault-2", Address: "http://vault.example.com", Role: "r", UserRefs: true},
	} {
		if _, err := s.stores.CreateStore(t.Context(), in, nil); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.st.DB().Exec(`INSERT INTO secret_refs (id, owner_kind, owner_id, name, store, remote_path, target_kind, created_at,
		updated_at) VALUES ('R9', 'user', 'U9', 'npm', 'retired', 'p', 'none', ?, ?)`, s.clock.Now(), s.clock.Now()); err != nil {
		t.Fatal(err)
	}
	expectPage(t, admin.send(http.MethodGet, adminStoresPage, nil), http.StatusOK, "data-store-problems", "plain: The address is http",
		"vault: It doesn&#39;t take users&#39; own refs but has the audience of plain",
		"No secret store is named retired, but the secret refs of 1 user name it.")
	expectPage(t, admin.send(http.MethodGet, page, nil), http.StatusOK, "data-store-problems", "has the audience of plain")
	if w := admin.send(http.MethodGet, adminStoresPage+"/config:corp", nil); strings.Contains(w.Body.String(), "data-store-problems") {
		t.Error("a store without problems lists some")
	}
	if _, err := s.st.DB().Exec(`DELETE FROM secret_refs WHERE id = 'R9'`); err != nil {
		t.Fatal(err)
	}
	plainStore, _ := s.stores.List(t.Context())
	for _, in := range plainStore {
		if in.Name == "plain" {
			if err := s.stores.DeleteStore(t.Context(), in.ID); err != nil {
				t.Fatal(err)
			}
		}
	}

	// A store the file hides can only be deleted.
	s.cfg.SecretStores = append(s.cfg.SecretStores, secrets.Store{Name: "gcp", Type: secrets.TypeGCP, Audience: "//iam.googleapis.com/x"})
	expectPage(t, admin.send(http.MethodGet, adminStoresPage, nil), http.StatusOK, "hidden by config")

	// A store in use isn't deleted.
	if _, err := s.stores.UpdateStore(t.Context(), strings.TrimPrefix(page, adminStoresPage+"/"),
		secretstores.Change{UserRefs: new(true)}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.stores.CreateRef(t.Context(), admin.userID(t), secrets.Ref{Name: "npm", Store: "vault", Path: "p", Env: "NPM_TOKEN"}); err != nil {
		t.Fatal(err)
	}
	expectPage(t, admin.send(http.MethodPost, page+"/delete", url.Values{}), http.StatusConflict,
		"This secret store is used by the secret refs of 1 user.")
	refs, _ := s.stores.Refs(t.Context(), admin.userID(t))
	if err := s.stores.DeleteRef(t.Context(), admin.userID(t), refs[0].ID); err != nil {
		t.Fatal(err)
	}
	expectRedirect(t, admin.send(http.MethodPost, page+"/delete", url.Values{}), adminStoresPage+"?deleted=1")
	expectPage(t, admin.send(http.MethodGet, adminStoresPage+"?deleted=1", nil), http.StatusOK, "The secret store is deleted.")
	expectPage(t, admin.send(http.MethodGet, page, nil), http.StatusNotFound, "That no longer exists.")
	expectPage(t, admin.send(http.MethodPost, page+"/delete", url.Values{}), http.StatusNotFound)

	// A site without the service has no such pages.
	bare := newSiteOn(t, storetest.New(t), s.clock, nil, func(o *Options) { o.Secrets = nil })
	v := signedInAdmin(t, bare)
	if w := v.send(http.MethodGet, adminStoresPage, nil); w.Code != http.StatusNotFound {
		t.Errorf("without the service = %d", w.Code)
	}
	if w := v.send(http.MethodGet, "/account", nil); strings.Contains(w.Body.String(), secretsPath) {
		t.Error("without the service, the account has a Secrets tab")
	}

	if _, err := s.st.DB().Exec(`DROP TABLE secret_stores`); err != nil {
		t.Fatal(err)
	}
	expectPage(t, admin.send(http.MethodGet, adminStoresPage, nil), http.StatusInternalServerError, "Something went wrong")
}

func TestSecretErrors(t *testing.T) {
	t.Parallel()
	for err, want := range map[error]string{
		&secretstores.InUseError{Templates: []string{"go-dev", "rust"}, Users: 2}: "used by the templates go-dev, rust and the secret refs of 2 users.",
		&secretstores.InUseError{Files: []string{".npmrc"}}:                       "Your home files hold this secret: .npmrc.",
		secretstores.ErrTooMany:       "the most allowed",
		secretstores.ErrConfigManaged: "managed in the configuration file",
	} {
		if _, msg := secretError(err); !strings.Contains(msg, want) {
			t.Errorf("%v = %q", err, msg)
		}
	}
	if status, _ := secretError(errors.New("x")); status != 0 {
		t.Errorf("unknown = %d", status)
	}
}

func TestSecretsTab(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	v := signedInAdmin(t, s)
	expectPage(t, v.send(http.MethodGet, "/account", nil), http.StatusOK, `<a href="/account/secrets">Secrets</a>`)
	// Without a store users may use, there is nothing to add.
	w := v.send(http.MethodGet, secretsPath, nil)
	expectPage(t, w, http.StatusOK, "<title>Secrets · Tidepool</title>", `<a href="/account/secrets" class="active" aria-current="page">Secrets</a>`,
		`data-empty="secret-refs"`, "No secret store is open to users' own refs.", "0 of 50")
	if strings.Contains(w.Body.String(), "Add a secret ref") {
		t.Error("the add form shows without a store")
	}
	for name, userRefs := range map[string]bool{"vault": true, "team": true, "closed": false} {
		if _, err := s.stores.CreateStore(t.Context(), secrets.Store{Name: name, Type: secrets.TypeVault, Audience: "a",
			Address: "https://vault.example.com", Role: "r", UserRefs: userRefs}, nil); err != nil {
			t.Fatal(err)
		}
	}
	w = v.send(http.MethodGet, secretsPath, nil)
	expectPage(t, w, http.StatusOK, "Add a secret ref", `<option value="team">team</option><option value="vault">vault</option>`,
		`name="mode" class="mono w-short" value="0600"`, "{{user.username}}", "Add one to have a token or key")
	if strings.Contains(w.Body.String(), "closed") {
		t.Error("a store that isn't open to users is offered")
	}

	// Adding, with its errors.
	npm := url.Values{"name": {"npm"}, "store": {"vault"}, "path": {"users/{{user.username}}/npm"}, "key": {"token"}, "env": {"NPM_TOKEN"}}
	expectPage(t, v.send(http.MethodPost, secretsPath, url.Values{"name": {"npm"}, "store": {"closed"}, "path": {"typed/path"},
		"env": {"NPM_TOKEN"}}), http.StatusBadRequest, "The store ", `value="typed/path"`, `<option value="closed" selected>closed (not available)</option>`)
	expectRedirect(t, v.send(http.MethodPost, secretsPath, npm), secretsPath+"?done=added")
	w = v.send(http.MethodGet, secretsPath+"?done=added", nil)
	expectPage(t, w, http.StatusOK, "The secret ref is added.", `data-ref="npm"`, "$NPM_TOKEN", "1 of 50",
		`<option value="vault" selected>vault</option>`)
	expectPage(t, v.send(http.MethodPost, secretsPath, url.Values{"name": {"npm"}, "store": {"vault"}, "path": {"p"}}), http.StatusConflict, "That name is taken")
	expectPage(t, v.send(http.MethodPost, secretsPath, nil), http.StatusUnsupportedMediaType)
	id := regexp.MustCompile(`action="/account/secrets/([^/"]+)"`).FindStringSubmatch(w.Body.String())
	if id == nil {
		t.Fatal("no edit form")
	}
	ref := secretsPath + "/" + id[1]

	// Editing: a file instead of the variable, and a failed edit keeps
	// what was typed open.
	expectRedirect(t, v.send(http.MethodPost, ref, url.Values{"store": {"team"}, "path": {"netrc"}, "file": {".netrc"}, "mode": {"0600"}}),
		secretsPath+"?done=saved")
	expectPage(t, v.send(http.MethodGet, secretsPath+"?done=saved", nil), http.StatusOK, "The secret ref is saved.", "~/.netrc",
		`<option value="team" selected>team</option>`)
	refs, _ := s.stores.Refs(t.Context(), v.userID(t))
	if len(refs) != 1 || refs[0].Ref != (secrets.Ref{Name: "npm", Store: "team", Path: "netrc", File: ".netrc"}) {
		t.Errorf("refs = %+v", refs)
	}
	expectPage(t, v.send(http.MethodPost, ref, url.Values{"store": {"team"}, "path": {"netrc"}, "file": {"../kept"}, "mode": {"0400"}}),
		http.StatusBadRequest, "The file ", "<details open>", `value="../kept"`, `value="0400"`)
	expectPage(t, v.send(http.MethodPost, ref, nil), http.StatusUnsupportedMediaType)
	expectPage(t, v.send(http.MethodPost, secretsPath+"/nope", url.Values{"store": {"team"}, "path": {"p"}}), http.StatusNotFound,
		"That no longer exists.")

	// A ref with neither is for a home file, which then holds it.
	expectRedirect(t, v.send(http.MethodPost, ref, url.Values{"store": {"team"}, "path": {"netrc"}}), secretsPath+"?done=saved")
	expectPage(t, v.send(http.MethodGet, secretsPath, nil), http.StatusOK, "for home files")
	w = v.send(http.MethodGet, homeFilesPath, nil)
	expectPage(t, w, http.StatusOK, "From a secret", `<option value="npm">npm</option>`)
	expectPage(t, v.send(http.MethodPost, homeFilesPath+"/files", url.Values{"path": {".netrc"}, "mode": {"0600"}, "secret": {"gone"}}),
		http.StatusBadRequest)
	expectRedirect(t, v.send(http.MethodPost, homeFilesPath+"/files", url.Values{"path": {".netrc"}, "mode": {"0600"},
		"content": {"dropped"}, "secret": {"npm"}}), homeFilesPath+"?done=added")
	w = v.send(http.MethodGet, homeFilesPath, nil)
	expectPage(t, w, http.StatusOK, `<span class="chip" data-secret>secret npm</span>`, `<option value="npm" selected>npm</option>`)
	files, _ := s.homes.Files(t.Context(), v.userID(t))
	if len(files) != 1 || files[0].Secret != "npm" || files[0].Content != "" {
		t.Errorf("files = %+v", files)
	}
	expectPage(t, v.send(http.MethodPost, ref+"/delete", url.Values{}), http.StatusConflict, "Your home files hold this secret: .netrc.")
	// The file goes back to content of its own.
	fid := regexp.MustCompile(`action="/account/home/files/([^/"]+)"`).FindStringSubmatch(w.Body.String())
	if fid == nil {
		t.Fatal("no file form")
	}
	expectPage(t, v.send(http.MethodPost, homeFilesPath+"/files/"+fid[1], url.Values{"path": {".netrc"}, "mode": {"0600"},
		"secret": {"gone"}}), http.StatusBadRequest, "<details open>")
	expectRedirect(t, v.send(http.MethodPost, homeFilesPath+"/files/"+fid[1], url.Values{"path": {".netrc"}, "mode": {"0600"},
		"content": {"mine"}, "secret": {""}}), homeFilesPath+"?done=saved")
	if files, _ = s.homes.Files(t.Context(), v.userID(t)); files[0].Secret != "" || files[0].Content != "mine" {
		t.Errorf("files = %+v", files)
	}

	expectRedirect(t, v.send(http.MethodPost, ref+"/delete", url.Values{}), secretsPath+"?done=deleted")
	expectPage(t, v.send(http.MethodGet, secretsPath+"?done=deleted", nil), http.StatusOK, "The secret ref is deleted.")
	expectPage(t, v.send(http.MethodPost, ref+"/delete", url.Values{}), http.StatusNotFound)

	if _, err := s.st.DB().Exec(`DROP TABLE secret_refs`); err != nil {
		t.Fatal(err)
	}
	expectPage(t, v.send(http.MethodGet, secretsPath, nil), http.StatusInternalServerError, "Something went wrong")
	expectPage(t, v.send(http.MethodPost, secretsPath, npm), http.StatusInternalServerError, "Something went wrong")
	expectPage(t, v.send(http.MethodGet, homeFilesPath, nil), http.StatusInternalServerError)
}

// TestTemplateSecretRefs: a template's secret refs are edited on its
// home files page, where a file can name one.
func TestTemplateSecretRefs(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	admin := signedInAdmin(t, s)
	for _, name := range []string{"vault", "team"} {
		if _, err := s.stores.CreateStore(t.Context(), secrets.Store{Name: name, Type: secrets.TypeVault, Audience: "a",
			Address: "https://vault.example.com", Role: "r"}, nil); err != nil {
			t.Fatal(err)
		}
	}
	spec, err := config.SpecFromMap(map[string]any{"provider": "docker"})
	if err != nil {
		t.Fatal(err)
	}
	tpl, err := s.tpl.Create(t.Context(), admin.userID(t), "go-dev", spec)
	if err != nil {
		t.Fatal(err)
	}
	page := templatesPage + "/" + tpl.ID
	expectPage(t, admin.send(http.MethodGet, page, nil), http.StatusOK, `data-secret-refs="0"`, "Secret refs (0)", `href="`+page+`/home-files#secrets"`)
	expectPage(t, admin.send(http.MethodGet, templatesPage+"/new", nil), http.StatusOK, "Secret refs: add them once the template is created")
	expectPage(t, admin.send(http.MethodGet, page+"/home-files", nil), http.StatusOK, `<h2 id="secrets">Secret refs</h2>`,
		"Add a secret ref", `<option value="team">team</option><option value="vault">vault</option>`, `name="ref_mode"`)

	form := url.Values{"base_version": {"1"}, "path": {".npmrc", ""}, "mode": {"0600", "0644"}, "content": {"", ""}, "secret": {"npm", ""},
		"ref_name": {"npm", "deploy", "cert", ""}, "ref_store": {"vault", "team", "vault", "team"},
		"ref_path": {"teams/{{template.name}}/npm", "deploy", "cert", ""}, "ref_key": {"token", "", "", ""},
		"ref_env": {"", "DEPLOY_KEY", "", ""}, "ref_file": {"", "", ".cert", ""}, "ref_mode": {"0600", "0600", "0400", "0600"}}
	expectRedirect(t, admin.send(http.MethodPost, page+"/home-files", form), page+"/home-files?published=2")
	got, _ := s.tpl.Get(t.Context(), tpl.ID)
	want := []secrets.Ref{{Name: "npm", Store: "vault", Path: "teams/{{template.name}}/npm", Key: "token"},
		{Name: "deploy", Store: "team", Path: "deploy", Env: "DEPLOY_KEY"}, {Name: "cert", Store: "vault", Path: "cert", File: ".cert", Mode: "0400"}}
	if len(got.Settings.SecretRefs) != 3 || got.Settings.SecretRefs[0] != want[0] || got.Settings.SecretRefs[1] != want[1] ||
		got.Settings.SecretRefs[2] != want[2] {
		t.Errorf("refs = %+v", got.Settings.SecretRefs)
	}
	if len(got.Settings.HomeFiles) != 1 || got.Settings.HomeFiles[0] != (homeseed.File{Path: ".npmrc", Mode: "0600", Secret: "npm"}) {
		t.Errorf("files = %+v", got.Settings.HomeFiles)
	}
	expectPage(t, admin.send(http.MethodGet, page+"/home-files", nil), http.StatusOK, `data-ref="deploy"`, `value="DEPLOY_KEY"`,
		`<option value="team" selected>team</option>`, "Remove this secret ref", `name="secret" class="mono" value="npm"`,
		`name="ref_mode" class="mono w-short" value="0400"`)
	expectPage(t, admin.send(http.MethodGet, page, nil), http.StatusOK, "Secret refs (3)")
	// Saving the editor keeps them, and a store they name stays.
	keep := editorForm(got.Settings.FlatValues())
	keep.Set("name", "go-dev")
	keep.Set("f.idle_timeout", "3h")
	keep.Set("base_version", "2")
	expectRedirect(t, admin.send(http.MethodPost, page, keep), page+"?published=3")
	if got, _ = s.tpl.Get(t.Context(), tpl.ID); len(got.Settings.SecretRefs) != 3 {
		t.Errorf("the editor dropped the refs: %+v", got.Settings.SecretRefs)
	}
	list, _ := s.stores.List(t.Context())
	expectPage(t, admin.send(http.MethodPost, adminStoresPage+"/"+list[0].ID+"/delete", url.Values{}), http.StatusConflict,
		"This secret store is used by the templates go-dev.")

	// Problems keep what was typed, a store that is gone included.
	bad := url.Values{"base_version": {"3"}, "ref_name": {"npm"}, "ref_store": {"gone"}, "ref_path": {"p"}, "ref_env": {"lower case"}}
	expectPage(t, admin.send(http.MethodPost, page+"/home-files", bad), http.StatusBadRequest, "home files and secret refs can&#39;t be published",
		"secret_refs[0]", `<option value="gone" selected>gone (no such store)</option>`, `value="lower case"`)
	// Removing one a file names is a problem too; removing all isn't.
	gone := url.Values{"base_version": {"3"}, "path": {".npmrc"}, "mode": {"0600"}, "content": {""}, "secret": {"npm"},
		"ref_name": {"npm", "deploy", "cert"}, "ref_store": {"vault", "team", "vault"}, "ref_path": {"p", "p", "p"}, "ref_remove": {"0", "1", "2"}}
	expectPage(t, admin.send(http.MethodPost, page+"/home-files", gone), http.StatusBadRequest, "home_files[0].secret")
	gone.Set("remove", "0")
	expectRedirect(t, admin.send(http.MethodPost, page+"/home-files", gone), page+"/home-files?published=4")
	if got, _ = s.tpl.Get(t.Context(), tpl.ID); len(got.Settings.SecretRefs) != 0 || len(got.Settings.HomeFiles) != 0 {
		t.Errorf("after removing = %+v", got.Settings)
	}
}
