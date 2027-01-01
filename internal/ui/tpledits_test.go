package ui

import (
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/templates"
)

// newTemplate makes a template that an admin's page then shows.
func (s *editorSite) newTemplate(name, spec string) (templates.Template, string) {
	s.t.Helper()
	tpl, err := s.svc.Create(s.t.Context(), "U1", name, config.TemplateSpec(spec))
	if err != nil {
		s.t.Fatal(err)
	}
	return tpl, "/admin/templates/" + tpl.ID
}

// pageForm is the form of a page made from name and version, untouched.
func pageForm(tpl templates.Template, name string, version int) url.Values {
	f := editorForm(tpl.Settings.FlatValues())
	f.Set("name", name)
	f.Set("base_name", name)
	f.Set("base_version", strconv.Itoa(version))
	return f
}

// stored fails the test unless the template has the name, version and spec.
func (s *editorSite) stored(id, name string, version int, spec string) {
	s.t.Helper()
	got, err := s.svc.Get(s.t.Context(), id)
	if err != nil || got.Name != name || got.Version != version || string(got.Spec) != spec {
		s.t.Errorf("stored %s v%d %s (%v), want %s v%d %s", got.Name, got.Version, got.Spec, err, name, version, spec)
	}
}

const renamedSince = "Nothing was published: someone renamed the template since you opened this page. Your changes are kept below."

// TestTemplateRenamedByAnother: two admins have the page open, and the second
// save is refused with what was typed once the first renamed the template.
func TestTemplateRenamedByAnother(t *testing.T) {
	t.Parallel()
	const spec = `{"provider":"docker"}`
	for what, c := range map[string]struct {
		// typed is the name in the second admin's form, and base the one the
		// page sends as shown, "" from a page that doesn't.
		typed, base string
		// publish is that the first admin published too.
		publish bool
		want    string
	}{
		"another field":     {typed: "web", base: "web", want: renamedSince},
		"another name":      {typed: "rust", base: "web", want: renamedSince},
		"the same name":     {typed: "golang", base: "web", want: renamedSince},
		"an older page":     {typed: "web", want: renamedSince},
		"a new version too": {typed: "web", base: "web", publish: true, want: "Someone published a new version since you opened this page"},
	} {
		t.Run(what, func(t *testing.T) {
			t.Parallel()
			s := newEditorSite(t)
			tpl, page := s.newTemplate("web", spec)
			expectPage(t, s.send(http.MethodGet, page, nil), http.StatusOK, `name="base_name" value="web"`, `name="name" value="web" data-published="web"`, `name="apply_policy" value="true">`)
			first := pageForm(tpl, "web", 1)
			first.Set("name", "golang")
			version, left := 1, spec
			if c.publish {
				first.Set("f.image", "theirs")
				version, left = 2, `{"image":"theirs","provider":"docker"}`
			}
			if w := s.send(http.MethodPost, page, first); w.Code != http.StatusSeeOther {
				t.Fatalf("the first save = %d", w.Code)
			}
			second := pageForm(tpl, "web", 1)
			second.Set("name", c.typed)
			second.Set("base_name", c.base)
			second.Set("f.image", "typed")
			second.Set("apply_policy", "true")
			made := c.base
			if made == "" {
				made = c.typed
			}
			// Sent again from the page it got, it is refused again.
			for range 2 {
				expectPage(t, s.send(http.MethodPost, page, second), http.StatusConflict, c.want, "Open the current version", "<h1>Template: golang</h1>", "Delete golang",
					`name="base_name" value="`+made+`"`, `name="name" value="`+c.typed+`" data-published="`+made+`"`, `name="f.image" value="typed"`, `name="apply_policy" value="true" checked>`)
				second.Set("base_name", made)
			}
			s.stored(tpl.ID, "golang", version, left)
		})
	}
}

// TestTemplateOlderPage: a page that doesn't send the name it showed still
// publishes, but can't rename.
func TestTemplateOlderPage(t *testing.T) {
	t.Parallel()
	s := newEditorSite(t)
	tpl, page := s.newTemplate("web", `{"provider":"docker"}`)
	f := pageForm(tpl, "web", 1)
	f.Del("base_name")
	f.Set("f.image", "typed")
	expectRedirect(t, s.send(http.MethodPost, page, f), page+"?published=2")
	f.Set("base_version", "2")
	f.Set("name", "golang")
	expectPage(t, s.send(http.MethodPost, page, f), http.StatusConflict, renamedSince)
	s.stored(tpl.ID, "web", 2, `{"image":"typed","provider":"docker"}`)

	// It didn't say that publishing removes fields, so the page that answers
	// does before anything is published.
	const newer = `{"provider":"docker","relay":1}`
	if _, err := s.st.DB().Exec(`UPDATE template_versions SET spec = ? WHERE version = 2`, newer); err != nil {
		t.Fatal(err)
	}
	f.Set("name", "web")
	f.Set("f.size", "big")
	expectPage(t, s.send(http.MethodPost, page, f), http.StatusConflict, "that publishing removes the fields named below. Publish again to remove them.", `<code data-unknown="relay">relay</code>`,
		"<p>Removed: relay</p>", `name="base_name" value="web"`, `name="base_version" value="2"`, `name="f.size" value="big"`)
	s.stored(tpl.ID, "web", 2, newer)
	f.Set("base_name", "web")
	expectRedirect(t, s.send(http.MethodPost, page, f), page+"?published=3")
	s.stored(tpl.ID, "web", 3, `{"image":"typed","provider":"docker","size":"big"}`)
}

// TestTemplateHiddenMeanwhile: a page with fields, whose template the
// configuration file hides by now, is refused with what was typed.
func TestTemplateHiddenMeanwhile(t *testing.T) {
	t.Parallel()
	const spec = `{"provider":"docker"}`
	s := newEditorSite(t)
	tpl, page := s.newTemplate("web", spec)
	s.declare("web")
	f := pageForm(tpl, "web", 1)
	f.Set("f.image", "typed")
	for _, name := range []string{"web", "golang"} {
		f.Set("name", name)
		w := s.send(http.MethodPost, page, f)
		expectPage(t, w, http.StatusConflict, "Nothing was published: the configuration file declares a template with this name since you opened this page. Your changes are kept below.",
			"Rename it or delete it.", "Open the current version", "<h1>Template: web</h1>", `name="name" value="`+name+`"`, `name="f.image" value="typed"`)
		if strings.Contains(w.Body.String(), `<fieldset class="tpl-fieldset" disabled>`) {
			t.Error("what was typed is in fields that can't be copied from")
		}
		s.stored(tpl.ID, "web", 1, spec)
	}
}

// declare has the configuration file declare a template with the name.
func (s *editorSite) declare(name string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cfg = testConfig()
	s.cfg.Templates = config.Templates{{Name: name, Spec: `{"provider":"docker"}`}}
}

// TestTemplateRenameOnly: a page that could only rename sends no fields, and
// they stay when the template can be published by now.
func TestTemplateRenameOnly(t *testing.T) {
	t.Parallel()
	const spec = `{"image":"mine","provider":"docker"}`
	s := newEditorSite(t)
	tpl, page := s.newTemplate("web", spec)
	s.declare("web")
	form := func(name, base string) url.Values {
		return url.Values{"name": {name}, "base_name": {base}, "base_version": {"1"}, "fields": {"image provider size"}, "inherit": {"size"}}
	}
	expectRedirect(t, s.send(http.MethodPost, page, form("golang", "web")), page+"?renamed=1")
	w := s.send(http.MethodPost, page, form("rust", "web"))
	expectPage(t, w, http.StatusConflict, renamedSince, `name="name" value="rust" data-published="web"`, `name="f.image" value="mine"`)
	if strings.Contains(w.Body.String(), "problems-heading") {
		t.Error("a refused rename lists problems with the fields")
	}
	expectRedirect(t, s.send(http.MethodPost, page, form("rust", "golang")), page+"?renamed=1")
	s.stored(tpl.ID, "rust", 1, spec)
}

// TestTemplateUnknownFields: what publishing removes is named on the page and
// in the dialog, with what can't be seen in a name as an escape.
func TestTemplateUnknownFields(t *testing.T) {
	t.Parallel()
	s := newEditorSite(t)
	tpl, page := s.newTemplate("web", `{"provider":"docker"}`)
	const newer = `{"home_files":[{"path":".a","content":"x","owner":"root"}],"pool":{"burst":2},"provider":"docker","re\u202elay <b>":{"site":"dc1"}}`
	if _, err := s.st.DB().Exec(`UPDATE template_versions SET spec = ?`, newer); err != nil {
		t.Fatal(err)
	}
	tpl, err := s.svc.Get(t.Context(), tpl.ID)
	if err != nil {
		t.Fatal(err)
	}
	const notice = `It sets fields that this version of Tidepool doesn't know: <code data-unknown="home_files[0].owner">home_files[0].owner</code>, ` +
		`<code data-unknown="pool.burst">pool.burst</code>, <code data-unknown="re\u202elay &lt;b&gt;">re\u202elay &lt;b&gt;</code>. Publishing removes them.`
	const dialog = `<p x-text="changedSummary" x-show="hasChanges">Changed: nothing</p>
    <p>Removed: home_files[0].owner, pool.burst, re\u202elay &lt;b&gt;</p>`
	expectPage(t, s.send(http.MethodGet, page, nil), http.StatusOK, notice, dialog)
	// Also after a save that was refused.
	bad := pageForm(tpl, "web", 1)
	bad.Set("f.idle_timeout", "soon")
	expectPage(t, s.send(http.MethodPost, page, bad), http.StatusBadRequest, notice, dialog)
	// A rename alone publishes too, as the page sends every field.
	f := pageForm(tpl, "golang", 1)
	f.Set("base_name", "web")
	expectRedirect(t, s.send(http.MethodPost, page, f), page+"?published=2")
	s.stored(tpl.ID, "golang", 2, `{"home_files":[{"content":"x","path":".a"}],"provider":"docker"}`)
	if body := s.send(http.MethodGet, page, nil).Body.String(); strings.Contains(body, "data-unknown") || strings.Contains(body, "Removed:") {
		t.Error("the new version still has fields to remove")
	}
	// A page that can't publish removes nothing.
	if _, err := s.st.DB().Exec(`UPDATE template_versions SET spec = ? WHERE version = 2`, newer); err != nil {
		t.Fatal(err)
	}
	s.declare("golang")
	w := s.send(http.MethodGet, page, nil)
	expectPage(t, w, http.StatusOK, `pool.burst: is not a template field`)
	if strings.Contains(w.Body.String(), "Publishing removes them") {
		t.Error("a page that can't publish says what publishing removes")
	}
}

// TestTemplateRenamedWhileSaving: a save that read the template before another
// one renamed it shows the name that is stored now.
func TestTemplateRenamedWhileSaving(t *testing.T) {
	t.Parallel()
	s := newEditorSite(t)
	tpl, page := s.newTemplate("web", `{"provider":"docker"}`)
	f := pageForm(tpl, "web", 1)
	f.Set("f.image", "typed")
	// The save reads the template, then the defaults, and then it writes.
	reads, golang := 0, "golang"
	s.reading = func() {
		if reads++; reads != 2 {
			return
		}
		s.reading = nil
		if _, err := s.svc.Update(t.Context(), "U2", tpl.ID, templates.Change{Name: &golang}); err != nil {
			t.Error(err)
		}
	}
	expectPage(t, s.send(http.MethodPost, page, f), http.StatusConflict, renamedSince, "<title>Template golang", "<h1>Template: golang</h1>", "Publish golang v2", "Delete golang",
		`name="name" value="web" data-published="web"`, `name="f.image" value="typed"`)
}

// unknownField gives the template's current version a field that this version
// of Tidepool doesn't know.
func (s *editorSite) unknownField() {
	s.t.Helper()
	if _, err := s.st.DB().Exec(`UPDATE template_versions SET spec = ?`, withRelay); err != nil {
		s.t.Fatal(err)
	}
}

const (
	withRelay   = `{"image":"old","provider":"docker","relay":1}`
	removeRelay = "<p>Removed: relay</p>"
)

// TestTemplateRemovalIsNamed: no page that can publish removes an unknown field
// without naming it, whatever the template was when the page was sent.
func TestTemplateRemovalIsNamed(t *testing.T) {
	t.Parallel()
	older := func(tpl templates.Template) url.Values {
		f := pageForm(tpl, "web", 1)
		f.Del("base_name")
		f.Set("f.image", "typed")
		return f
	}
	visible := func(s *editorSite) {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.cfg = testConfig()
	}
	// publishes checks that the page that was answered publishes.
	publishes := func(t *testing.T, s *editorSite, tpl templates.Template, page string) {
		t.Helper()
		f := older(tpl)
		f.Set("base_name", "web")
		expectRedirect(t, s.send(http.MethodPost, page, f), page+"?published=2")
		s.stored(tpl.ID, "web", 2, `{"image":"typed","provider":"docker"}`)
	}
	t.Run("hidden", func(t *testing.T) {
		t.Parallel()
		s := newEditorSite(t)
		tpl, page := s.newTemplate("web", `{"image":"old","provider":"docker"}`)
		s.unknownField()
		s.declare("web")
		f := older(tpl)
		f.Set("base_name", "web")
		expectPage(t, s.send(http.MethodPost, page, f), http.StatusConflict, "the configuration file declares a template with this name", `value="typed"`, `data-unknown="relay"`, removeRelay)
		expectPage(t, s.send(http.MethodPost, page, older(tpl)), http.StatusConflict, "Publish again to remove them.", `value="typed"`, removeRelay, `name="base_name" value="web"`)
		visible(s)
		publishes(t, s, tpl, page)
	})
	t.Run("hidden at the read alone", func(t *testing.T) {
		t.Parallel()
		s := newEditorSite(t)
		tpl, page := s.newTemplate("web", `{"image":"old","provider":"docker"}`)
		s.unknownField()
		s.declare("web")
		// The save reads the template, then the defaults, and then it writes.
		reads := 0
		s.reading = func() {
			if reads++; reads == 2 {
				visible(s)
			}
		}
		expectPage(t, s.send(http.MethodPost, page, older(tpl)), http.StatusConflict, "Publish again to remove them.", `value="typed"`, removeRelay)
		s.stored(tpl.ID, "web", 1, withRelay)
		publishes(t, s, tpl, page)
	})
	t.Run("without a name", func(t *testing.T) {
		t.Parallel()
		s := newEditorSite(t)
		tpl, page := s.newTemplate("web", `{"image":"old","provider":"docker"}`)
		s.unknownField()
		f := older(tpl)
		f.Del("name")
		expectPage(t, s.send(http.MethodPost, page, f), http.StatusConflict, "Publish again to remove them.", removeRelay, `name="base_name" value="web"`, `name="name" value="web"`)
		s.stored(tpl.ID, "web", 1, withRelay)
		publishes(t, s, tpl, page)
	})
}

// TestTemplateIncompleteForm: a form with some of the fields is neither a
// publish nor a rename, and the fields it lacks show what is stored.
func TestTemplateIncompleteForm(t *testing.T) {
	t.Parallel()
	const spec = `{"image":"old","provider":"docker","size":"big"}`
	s := newEditorSite(t)
	tpl, page := s.newTemplate("web", spec)
	f := url.Values{"name": {"golang"}, "base_name": {"web"}, "base_version": {"1"}, "f.image": {"typed"}}
	expectPage(t, s.send(http.MethodPost, page, f), http.StatusBadRequest, "Nothing was published: some of the fields", `name="name" value="golang" data-published="web"`,
		`name="f.image" value="typed"`, `name="f.provider" value="docker"`, `tf tf-set" data-key="size"`, `name="f.size" value="big"`, `name="f.sudo" value="true" checked`)
	// A box that the page's script lists and that wasn't sent is unchecked.
	f.Set("fields", "image size sudo activity_signals")
	expectPage(t, s.send(http.MethodPost, page, f), http.StatusBadRequest, `tf tf-set" data-key="sudo"`, `name="f.sudo" value="true">`,
		`name="f.activity_signals" value="input">`, `name="f.sharing" value="true" checked`, `name="f.size" value="big"`)
	s.stored(tpl.ID, "web", 1, spec)
}

// TestTemplateRenameOnlyBoxes: the script lists the disabled boxes of a page
// that can only rename, and they aren't unchecked when the rename is refused.
func TestTemplateRenameOnlyBoxes(t *testing.T) {
	t.Parallel()
	const spec = `{"devcontainers":true,"provider":"docker","sudo":true}`
	s := newEditorSite(t)
	s.newTemplate("taken", `{"provider":"docker"}`)
	// The configuration file hid the template when the page was opened, and
	// doesn't any more.
	tpl, page := s.newTemplate("web", spec)
	f := url.Values{"name": {"taken"}, "base_name": {"web"}, "base_version": {"1"}, "fields": {"devcontainers provider sharing sudo"}, "inherit": {"sharing"}}
	expectPage(t, s.send(http.MethodPost, page, f), http.StatusConflict, "Another template has that name", `tf tf-set" data-key="sudo"`, `name="f.sudo" value="true" checked`,
		`name="f.devcontainers" value="true" checked`, `name="f.sharing" value="true" checked`)
	// The page that answered has its fields, and sends the boxes as it shows them.
	next := pageForm(tpl, "web", 1)
	next.Set("name", "golang")
	expectRedirect(t, s.send(http.MethodPost, page, next), page+"?renamed=1")
	s.stored(tpl.ID, "golang", 1, spec)
}
