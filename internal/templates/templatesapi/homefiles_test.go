package templatesapi

import (
	"net/http"
	"strings"
	"testing"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/config"
)

func TestTemplateHomeFiles(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	var created gen.Template
	h.expect("ada", http.MethodPost, "/api/admin/templates", `{"name":"go-dev","spec":{"provider":"docker"}}`,
		http.StatusCreated).JSON(t, &created)
	base := "/api/admin/templates/" + created.Id + "/home-files"
	var files gen.TemplateHomeFiles
	h.expect("ada", http.MethodGet, base, "", http.StatusOK).JSON(t, &files)
	if files.Version != 1 || len(files.Files) != 0 || files.ReadOnly {
		t.Errorf("files = %+v", files)
	}
	var pub gen.TemplatePublished
	h.expect("ada", http.MethodPut, base, `{"files":[{"path":".bashrc","content":"hi {{user.name}}","mode":"0600"}],"base_version":1}`,
		http.StatusCreated).JSON(t, &pub)
	if pub.Template.Version != 2 || strings.Join(pub.Changed, ",") != "home_files" || *pub.Template.Spec.Provider != "docker" {
		t.Errorf("published = %+v", pub)
	}
	h.expect("ada", http.MethodPut, base, `{"files":[{"path":".bashrc","content":"hi {{user.name}}","mode":"0600"}]}`, http.StatusOK)
	if c := code(t, h.expect("ada", http.MethodPut, base, `{"files":[],"base_version":1}`, http.StatusConflict)); c != "version_conflict" {
		t.Errorf("code = %s", c)
	}
	h.expect("ada", http.MethodGet, base, "", http.StatusOK).JSON(t, &files)
	if files.Version != 2 || len(files.Files) != 1 || *files.Files[0].Mode != "0600" || files.Files[0].Path != ".bashrc" {
		t.Errorf("files = %+v", files)
	}
	for _, body := range []string{`{"files":[{"path":"../x"}]}`, `{"files":[{"path":"x","secret":"s"}]}`,
		`{"files":[{"path":"x","mode":"4755"}]}`, `{"files":[{"path":"a"},{"path":"a"}]}`} {
		if c := code(t, h.expect("ada", http.MethodPut, base, body, http.StatusBadRequest)); c != "bad_request" {
			t.Errorf("%s = %s", body, c)
		}
	}
	pub = gen.TemplatePublished{}
	h.expect("ada", http.MethodPut, base, `{"files":[]}`, http.StatusCreated).JSON(t, &pub)
	if pub.Template.Spec.HomeFiles != nil {
		t.Errorf("an empty list stayed in the spec: %+v", pub.Template.Spec)
	}
	h.expect("ada", http.MethodPut, base, `nope`, http.StatusBadRequest)
	h.expect("ada", http.MethodGet, "/api/admin/templates/nope/home-files", "", http.StatusNotFound)
	h.expect("ada", http.MethodPut, "/api/admin/templates/nope/home-files", `{"files":[]}`, http.StatusNotFound)
	h.expect("bob", http.MethodGet, base, "", http.StatusForbidden)
}

func TestTemplateHomeFilesDeclared(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.mu.Lock()
	spec, _ := config.ParseTemplateSpec([]byte(`{"provider":"docker","home_files":[{"path":".x"}]}`))
	h.cfg.Templates = []config.Template{{Name: "decl", Spec: spec}}
	h.mu.Unlock()
	if _, err := h.svc.SyncConfig(t.Context()); err != nil {
		t.Fatal(err)
	}
	var files gen.TemplateHomeFiles
	h.expect("ada", http.MethodGet, "/api/admin/templates/config:decl/home-files", "", http.StatusOK).JSON(t, &files)
	if !files.ReadOnly || len(files.Files) != 1 {
		t.Errorf("files = %+v", files)
	}
	if c := code(t, h.expect("ada", http.MethodPut, "/api/admin/templates/config:decl/home-files", `{"files":[]}`,
		http.StatusConflict)); c != "config_managed" {
		t.Errorf("code = %s", c)
	}
}
