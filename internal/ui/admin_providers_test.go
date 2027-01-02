package ui

import (
	"context"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/exectest"
	"github.com/josegonzalez/tidepool/internal/providers"
	"github.com/josegonzalez/tidepool/internal/vms"
)

// addScript puts an executable script called name in the site's scripts
// folder.
func (s *site) addScript(name string) {
	s.t.Helper()
	dir := providers.ScriptDir(s.cfg.Storage.DataDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		s.t.Fatal(err)
	}
	exectest.Write(s.t, filepath.Join(dir, name), "#!/bin/sh\n")
}

func TestProvidersPage(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	admin := signedInAdmin(t, s)
	expectPage(t, admin.send(http.MethodGet, "/admin/providers", nil), http.StatusOK, "<title>Providers · Tidepool</title>",
		`<a href="/admin/providers" class="active" aria-current="page">Providers</a>`,
		`<a href="/admin/providers/config:docker">docker</a>`, `<span class="chip">config</span>`,
		"No scripts or modules to choose from", providers.ScriptDir(s.cfg.Storage.DataDir))
	dev := signedInDeveloper(t, s)
	if w := dev.send(http.MethodGet, "/admin/providers", nil); w.Code != http.StatusForbidden {
		t.Errorf("a developer's GET = %d", w.Code)
	}

	s.addScript("aws.sh")
	s.addScript("gcp.sh")
	expectPage(t, admin.send(http.MethodGet, "/admin/providers", nil), http.StatusOK,
		`<option value="aws.sh">aws.sh</option><option value="gcp.sh">gcp.sh</option>`, "Add provider")

	// Mistakes keep the form.
	expectPage(t, admin.send(http.MethodPost, "/admin/providers", url.Values{"name": {"Docker"}, "script": {"aws.sh"}}),
		http.StatusConflict, "That name is taken", `value="Docker"`, `<option value="aws.sh" selected>`)
	expectPage(t, admin.send(http.MethodPost, "/admin/providers", url.Values{"name": {"aws"}, "script": {"aws.sh"}, "timeout": {"soon"}}),
		http.StatusBadRequest, "The timeout must be a duration such as 10m or 1h.", `value="soon"`)
	expectPage(t, admin.send(http.MethodPost, "/admin/providers", url.Values{"name": {"aws"}}), http.StatusBadRequest, "Choose one first.")
	expectPage(t, admin.send(http.MethodPost, "/admin/providers", url.Values{"name": {"aws"}, "script": {"../x"}}),
		http.StatusBadRequest, "The script must be the name of a file in the scripts folder, without a slash.")
	expectPage(t, admin.send(http.MethodPost, "/admin/providers", url.Values{"name": {"-aws"}, "script": {"aws.sh"}}),
		http.StatusBadRequest, "The name must be 1-64 letters")

	w := admin.send(http.MethodPost, "/admin/providers", url.Values{"name": {"aws"}, "script": {"aws.sh"}, "timeout": {"30m"}})
	if w.Code != http.StatusSeeOther {
		t.Fatalf("create = %d: %s", w.Code, w.Body)
	}
	page := w.Header().Get("Location")
	expectPage(t, admin.send(http.MethodGet, page, nil), http.StatusOK, "The provider is made.", `value="30m"`,
		`<option value="aws.sh" selected>aws.sh</option>`, "No variables.", "Save provider", "Delete provider", "healthy")
	expectPage(t, admin.send(http.MethodGet, "/admin/providers", nil), http.StatusOK, ">aws</a>", "<code>aws.sh</code>",
		`<span class="muted">database</span>`)
}

func TestProviderEditor(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	admin := signedInAdmin(t, s)
	s.cfg.ProvidersAllowedEnv = []string{"AWS_KEY", "EMPTY", "REGION", "SPARE"}
	s.addScript("aws.sh")
	s.addScript("aws2.sh")
	ctx := context.Background()
	key := "secret-value-1"
	p, err := s.prov.Create(ctx, providers.Input{Name: new("aws"), Script: new("aws.sh"),
		Env: map[string]*string{"AWS_KEY": &key, "EMPTY": new("")}})
	if err != nil {
		t.Fatal(err)
	}
	page := "/admin/providers/" + p.ID
	w := admin.send(http.MethodGet, page, nil)
	// The new variable is picked from the allowed ones it doesn't set.
	expectPage(t, w, http.StatusOK, "<code>AWS_KEY</code>", "***</span> set", "not set", `name="env.AWS_KEY"`,
		`<option value="REGION">REGION</option><option value="SPARE">SPARE</option>`, "providers_allowed_env")
	for _, unwanted := range []string{key, `<option value="AWS_KEY">`, `name="pass_env"`, "Passed variables"} {
		if strings.Contains(w.Body.String(), unwanted) {
			t.Errorf("the page has %q", unwanted)
		}
	}

	// Replace one, remove another and add one, keeping the script; the
	// blank value keeps its variable.
	form := url.Values{"script": {"aws.sh"}, "timeout": {""},
		"env.AWS_KEY": {"secret-value-2"}, "env_remove": {"EMPTY"}, "env_new_name": {"REGION"}, "env_new_value": {"eu"}}
	expectRedirect(t, admin.send(http.MethodPost, page, form), page+"?saved=saved")
	expectPage(t, admin.send(http.MethodGet, page+"?saved=saved", nil), http.StatusOK, "The provider is saved.",
		"<code>REGION</code>", `<option value="aws.sh" selected>`)
	got, err := s.prov.Get(ctx, p.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Env) != 2 || got.Env[0] != (providers.EnvInfo{Name: "AWS_KEY", Set: true}) || got.Env[1] != (providers.EnvInfo{Name: "REGION", Set: true}) ||
		got.Script.Path != "aws.sh" {
		t.Errorf("saved %+v", got)
	}

	// Another script clears the values, and says so.
	expectRedirect(t, admin.send(http.MethodPost, page, url.Values{"script": {"aws2.sh"}}), page+"?saved=rescripted")
	expectPage(t, admin.send(http.MethodGet, page+"?saved=rescripted", nil), http.StatusOK, "Its script changed",
		`<option value="aws2.sh" selected>`)
	if got, _ := s.prov.Get(ctx, p.ID); got.Env[0].Set || got.Env[1].Set {
		t.Errorf("after another script %+v", got)
	}
	// With no values left to clear, it is only saved.
	expectRedirect(t, admin.send(http.MethodPost, page, url.Values{"script": {"aws.sh"}}), page+"?saved=saved")

	// A mistake keeps what was typed, but no secret. Variables that make
	// a script run other code are refused, whatever the form sends.
	for name, msg := range map[string]string{
		"HOME":       "The env &#34;HOME&#34; is set by Tidepool",
		"BASH_ENV":   "The env &#34;BASH_ENV&#34; can make the script run other code",
		"SHELLOPTS":  "The env &#34;SHELLOPTS&#34; can make the script run other code",
		"AWS_REGION": "The env &#34;AWS_REGION&#34; isn&#39;t one the configuration file lets",
	} {
		w = admin.send(http.MethodPost, page, url.Values{"script": {"aws2.sh"}, "timeout": {"5m"}, "env_new_name": {name},
			"env_new_value": {"typed-secret"}})
		expectPage(t, w, http.StatusBadRequest, msg, `<option value="aws2.sh" selected>`, `value="5m"`)
		if strings.Contains(w.Body.String(), "typed-secret") {
			t.Errorf("%s: the page shows a typed secret", name)
		}
	}
	expectPage(t, admin.send(http.MethodPost, page, url.Values{"script": {"aws.sh"}, "timeout": {"later"}}), http.StatusBadRequest,
		"The timeout must be a duration")

	// With every allowed variable set, there are none to add.
	s.cfg.ProvidersAllowedEnv = []string{"AWS_KEY", "REGION"}
	w = admin.send(http.MethodGet, page, nil)
	expectPage(t, w, http.StatusOK, "there are no more to add")
	if strings.Contains(w.Body.String(), `name="env_new_name"`) {
		t.Error("a new variable can be picked with none allowed")
	}

	// A script gone from the folder is shown, and calls fail until it is
	// back.
	if err := os.Remove(filepath.Join(providers.ScriptDir(s.cfg.Storage.DataDir), "aws.sh")); err != nil {
		t.Fatal(err)
	}
	expectPage(t, admin.send(http.MethodGet, page, nil), http.StatusOK, "data-script-problem", "isn&#39;t in the scripts folder",
		`<option value="aws.sh" selected>aws.sh (not in the folder)</option>`)

	expectPage(t, admin.send(http.MethodGet, "/admin/providers/nope", nil), http.StatusNotFound, "That provider no longer exists.")
	expectPage(t, admin.send(http.MethodPost, "/admin/providers/nope", url.Values{"script": {"aws.sh"}}), http.StatusNotFound,
		"That provider no longer exists.")
}

func TestProviderPagesReadOnly(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	admin := signedInAdmin(t, s)
	s.cfg.Providers[0].Env = config.EnvVars{{Name: "TOKEN", Value: "declared-secret"}}
	s.cfg.Providers[0].Script.Timeout = config.DefaultProviderTimeout
	s.cfg.Providers[0].PassEnv = []string{"AWS_PROFILE"}
	w := admin.send(http.MethodGet, "/admin/providers/config:docker", nil)
	expectPage(t, w, http.StatusOK, "Declared in the configuration file", `<code id="provider_script">/docker.sh</code>`, "<code>TOKEN</code>", " disabled>",
		"Passed variables", "<code>AWS_PROFILE</code>")
	for _, unwanted := range []string{"declared-secret", "Save provider", "Delete provider", `name="env.TOKEN"`} {
		if strings.Contains(w.Body.String(), unwanted) {
			t.Errorf("a declared provider's page has %q", unwanted)
		}
	}
	expectPage(t, admin.send(http.MethodPost, "/admin/providers/config:docker", url.Values{"script": {"x"}}), http.StatusConflict,
		"managed in the configuration file")
	expectPage(t, admin.send(http.MethodPost, "/admin/providers/config:docker/delete", nil), http.StatusConflict,
		"managed in the configuration file")

	// A database provider the file comes to declare is hidden, and can
	// only be deleted.
	s.addScript("extra.sh")
	p, err := s.prov.Create(context.Background(), providers.Input{Name: new("extra"), Script: new("extra.sh")})
	if err != nil {
		t.Fatal(err)
	}
	s.cfg.Providers = append(s.cfg.Providers, config.Provider{Name: "Extra", Type: config.ProviderTypeScript})
	page := "/admin/providers/" + p.ID
	expectPage(t, admin.send(http.MethodGet, "/admin/providers", nil), http.StatusOK, "hidden by config")
	expectPage(t, admin.send(http.MethodGet, page, nil), http.StatusOK, "is used instead", "not used", "Delete provider")
	expectPage(t, admin.send(http.MethodPost, page, url.Values{"script": {"extra.sh"}}), http.StatusConflict, "so this one can only be deleted")
	expectRedirect(t, admin.send(http.MethodPost, page+"/delete", nil), "/admin/providers?deleted=1")
	expectPage(t, admin.send(http.MethodGet, "/admin/providers?deleted=1", nil), http.StatusOK, "The provider is deleted.")
}

func TestProviderInUse(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	admin := signedInAdmin(t, s)
	s.addScript("aws.sh")
	ctx := context.Background()
	p, err := s.prov.Create(ctx, providers.Input{Name: new("aws"), Script: new("aws.sh")})
	if err != nil {
		t.Fatal(err)
	}
	me := s.user("admin")
	if _, err := s.tpl.Create(ctx, me.ID, "go-dev", config.TemplateSpec(`{"provider":"AWS"}`)); err != nil {
		t.Fatal(err)
	}
	page := "/admin/providers/" + p.ID
	expectPage(t, admin.send(http.MethodPost, page+"/delete", nil), http.StatusConflict, "Templates use this provider: go-dev.")
}

// A provider's page names what a delete leaves there, and a refused delete
// what needs it.
func TestProviderStillNeeded(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	admin := signedInAdmin(t, s)
	s.addScript("aws.sh")
	p, err := s.prov.Create(context.Background(), providers.Input{Name: new("aws"), Script: new("aws.sh")})
	if err != nil {
		t.Fatal(err)
	}
	now := s.clock.Now().UTC()
	volume := func(id, kind string, name, problem any) {
		t.Helper()
		if _, err := s.st.DB().Exec(`INSERT INTO volumes (id, owner_id, kind, vm_name, provider_id, region, size_bytes, state, error, created_at, updated_at)
			VALUES (?, ?, ?, ?, ?, 'local', 1, 'available', ?, ?, ?)`, id, s.user("admin").ID, kind, name, p.ID, problem, now, now); err != nil {
			t.Fatal(err)
		}
	}
	volume("v1", "data", "web", vms.ErrorDeleteUnsupported)
	page := "/admin/providers/" + p.ID
	expectPage(t, admin.send(http.MethodGet, page, nil), http.StatusOK,
		"<span data-left>volume admin/web in local (v1)</span>", "These may stay at the provider: volume admin/web in local (v1).")
	volume("v2", "home", nil, nil)
	expectPage(t, admin.send(http.MethodPost, page+"/delete", nil), http.StatusConflict,
		"This provider is still needed. Volumes: admin/home in local (v2).", "may stay at the provider: volume admin/web in local (v1).")
	if _, err := s.st.DB().Exec(`DROP TABLE snapshots`); err != nil {
		t.Fatal(err)
	}
	expectPage(t, admin.send(http.MethodGet, page, nil), http.StatusInternalServerError, "Something went wrong")
}

func TestProvidersPageFails(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	admin := signedInAdmin(t, s)
	// A scripts folder that can't be read fails the pages.
	dir := providers.ScriptDir(s.cfg.Storage.DataDir)
	if err := os.WriteFile(dir, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	expectPage(t, admin.send(http.MethodGet, "/admin/providers", nil), http.StatusInternalServerError, "Something went wrong")
	if err := os.Remove(dir); err != nil {
		t.Fatal(err)
	}
	s.addScript("aws.sh")
	p, err := s.prov.Create(context.Background(), providers.Input{Name: new("aws"), Script: new("aws.sh")})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(dir); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dir, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	expectPage(t, admin.send(http.MethodGet, "/admin/providers/"+p.ID, nil), http.StatusInternalServerError, "Something went wrong")
	// The store going away fails the list.
	if err := s.st.Close(); err != nil {
		t.Fatal(err)
	}
	expectPage(t, admin.send(http.MethodGet, "/admin/providers", nil), http.StatusInternalServerError)
}

// addModule puts an OpenTofu module folder called name in the site's
// scripts folder.
func (s *site) addModule(name string) {
	s.t.Helper()
	dir := filepath.Join(providers.ScriptDir(s.cfg.Storage.DataDir), name)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		s.t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "main.tf"), []byte("# module\n"), 0o600); err != nil {
		s.t.Fatal(err)
	}
}

func TestOpenTofuProviderPages(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	admin := signedInAdmin(t, s)
	s.cfg.ProvidersAllowedEnv = []string{"DO_TOKEN"}
	s.addModule("do")
	s.addModule("do2")
	expectPage(t, admin.send(http.MethodGet, "/admin/providers", nil), http.StatusOK, `x-data="providerForm"`,
		`<option value="do">do</option><option value="do2">do2</option>`, "There are no executable files in", `value="opentofu"`)

	expectPage(t, admin.send(http.MethodPost, "/admin/providers", url.Values{"name": {"do"}, "type": {"opentofu"}}),
		http.StatusBadRequest, "Choose one first.", `value="opentofu" checked`)
	expectPage(t, admin.send(http.MethodPost, "/admin/providers", url.Values{"name": {"do"}, "type": {"opentofu"}, "module": {"../x"}}),
		http.StatusBadRequest, "The module must be the name of a folder in the scripts folder, without a slash.")
	expectPage(t, admin.send(http.MethodPost, "/admin/providers", url.Values{"name": {"do"}, "type": {"pulumi"}, "script": {"x"}}),
		http.StatusBadRequest, "The type must be script or opentofu.")
	w := admin.send(http.MethodPost, "/admin/providers", url.Values{"name": {"do"}, "type": {"opentofu"}, "module": {"do"},
		"script": {"ignored.sh"}})
	if w.Code != http.StatusSeeOther {
		t.Fatalf("create = %d: %s", w.Code, w.Body)
	}
	created := w.Header().Get("Location")
	page, _, _ := strings.Cut(created, "?")
	expectPage(t, admin.send(http.MethodGet, created, nil), http.StatusOK, "The provider is made.", ">OpenTofu</span>",
		`<label class="caption" for="provider_script">Module</label>`, `<option value="do" selected>do</option>`,
		"environment OpenTofu runs in", "Its stored OpenTofu states are deleted with it")
	expectPage(t, admin.send(http.MethodGet, "/admin/providers", nil), http.StatusOK, "<code>do</code>", "OpenTofu</td>")

	// Another module clears the values, and says so.
	expectRedirect(t, admin.send(http.MethodPost, page, url.Values{"script": {"do"}, "env_new_name": {"DO_TOKEN"},
		"env_new_value": {"tok"}}), page+"?saved=saved")
	expectRedirect(t, admin.send(http.MethodPost, page, url.Values{"script": {"do2"}}), page+"?saved=remoduled")
	expectPage(t, admin.send(http.MethodGet, page+"?saved=remoduled", nil), http.StatusOK, "Its module changed",
		`<option value="do2" selected>`)
	expectPage(t, admin.send(http.MethodPost, page, url.Values{"script": {"x/y"}}), http.StatusBadRequest, "The module must be")

	// A module gone from the folder is shown.
	if err := os.RemoveAll(filepath.Join(providers.ScriptDir(s.cfg.Storage.DataDir), "do2")); err != nil {
		t.Fatal(err)
	}
	expectPage(t, admin.send(http.MethodGet, page, nil), http.StatusOK, "data-script-problem", "Its module",
		`<option value="do2" selected>do2 (not in the folder)</option>`)

	// A declared one shows its source.
	s.cfg.Providers = append(s.cfg.Providers, config.Provider{Name: "reg", Type: config.ProviderTypeOpenTofu,
		Module: config.ProviderModule{Source: "git::https://u:s3cret@example.com/aws.git?ref=v1", Timeout: config.DefaultProviderTimeout}})
	expectPage(t, admin.send(http.MethodGet, "/admin/providers/config:reg", nil), http.StatusOK,
		`<code id="provider_script">git::https://***@example.com/aws.git?ref=***</code>`)
}
