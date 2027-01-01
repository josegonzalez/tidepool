package ui

import (
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/store"
	"github.com/josegonzalez/tidepool/internal/store/storetest"
	"github.com/josegonzalez/tidepool/internal/templates"
)

// editorSite serves the templates pages to a signed-in admin.
type editorSite struct {
	t   *testing.T
	st  *store.Store
	svc *templates.Service
	h   http.Handler
	mu  sync.Mutex
	cfg *config.Config
	// reading, when set, runs at each read of the configuration.
	reading func()
}

func newEditorSite(t *testing.T) *editorSite {
	t.Helper()
	s := &editorSite{t: t, st: storetest.New(t), cfg: testConfig()}
	if _, err := s.st.DB().Exec(`INSERT INTO users (id, username, role, source, must_change_password, uid, gid, created_at)
		VALUES ('U1', 'ada', 'admin', 'builtin', 0, 10000, 10000, ?)`, time.Now()); err != nil {
		t.Fatal(err)
	}
	logger := slog.New(slog.DiscardHandler)
	fake := clock.NewFake(time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC))
	rec := audit.New(audit.Options{Store: s.st, Clock: fake, Logger: logger})
	cfg := func() *config.Config {
		if s.reading != nil {
			s.reading()
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		return s.cfg
	}
	s.svc = templates.New(templates.Options{Store: s.st, Recorder: rec, Clock: fake, Logger: logger, Config: cfg})
	u, err := New(Options{Logger: logger, Templates: s.svc, Config: cfg})
	if err != nil {
		t.Fatal(err)
	}
	r := chi.NewRouter()
	r.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			p := &auth.Principal{User: auth.User{ID: "U1", Username: "ada"}, Role: auth.RoleAdmin, Method: auth.MethodSession}
			next.ServeHTTP(w, r.WithContext(auth.WithPrincipal(r.Context(), p)))
		})
	})
	u.Mount(r)
	s.h = r
	return s
}

func (s *editorSite) send(method, target string, form url.Values) *httptest.ResponseRecorder {
	s.t.Helper()
	var req *http.Request
	if form != nil {
		req = httptest.NewRequest(method, target, strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	} else {
		req = httptest.NewRequest(method, target, nil)
	}
	w := httptest.NewRecorder()
	s.h.ServeHTTP(w, req)
	return w
}

// editorForm is the editor's form as a browser sends it untouched: every
// field with the value shown.
func editorForm(values map[string]string) url.Values {
	form := url.Values{}
	for _, row := range editorRows {
		for _, f := range row.Fields {
			v := values[f.Key]
			switch f.Input {
			case inputCheck:
				if v == "true" {
					form.Set("f."+f.Key, "true")
				}
			case inputChecks:
				for _, o := range splitList(v) {
					form.Add("f."+f.Key, o)
				}
			default:
				form.Set("f."+f.Key, v)
			}
		}
	}
	return form
}

func TestEditorCoversEveryField(t *testing.T) {
	t.Parallel()
	seen := map[string]bool{}
	for _, row := range editorRows {
		for _, f := range row.Fields {
			if seen[f.Key] {
				t.Errorf("%s is in the editor twice", f.Key)
			}
			seen[f.Key] = true
		}
	}
	for key := range config.TemplateFieldKinds() {
		if !seen[key] {
			t.Errorf("the editor lacks %s", key)
		}
	}
	if len(seen) != len(config.TemplateFieldKinds()) {
		t.Errorf("the editor has %d fields for %d template fields", len(seen), len(config.TemplateFieldKinds()))
	}
}

func TestTemplatePages(t *testing.T) {
	t.Parallel()
	s := newEditorSite(t)
	base := s.svc.Base().FlatValues()

	expectPage(t, s.send(http.MethodGet, "/admin/templates", nil), http.StatusOK, "No templates yet", "New template")
	expectPage(t, s.send(http.MethodGet, "/admin/templates/new", nil), http.StatusOK, "New template", "Create template",
		`name="f.idle_timeout" value="`+base["idle_timeout"]+`"`, "↺", `x-data="templateEditor"`,
		`name="f.home_network.unreachable"`, `name="f.home_network.mount_script"`, `name="f.home_network.unmount_script"`)

	// Creating: only fields that differ from the defaults are set.
	form := editorForm(base)
	form.Set("name", "go-dev")
	form.Set("f.provider", "docker")
	form.Set("f.regions", "nyc3, sfo3")
	form.Set("f.setup_script", "#!/bin/sh\r\necho hi\r\n")
	w := s.send(http.MethodPost, "/admin/templates", form)
	if w.Code != http.StatusSeeOther {
		t.Fatalf("create = %d %s", w.Code, w.Body)
	}
	list, _ := s.svc.List(t.Context())
	if len(list) != 1 || strings.Join(list[0].Spec.Keys(), ",") != "provider,regions,setup_script" || list[0].Settings.SetupScript != "#!/bin/sh\necho hi\n" {
		t.Fatalf("created = %+v", list)
	}
	tpl := list[0]
	page := "/admin/templates/" + tpl.ID
	expectRedirect(t, w, page+"?created=1")
	expectPage(t, s.send(http.MethodGet, page+"?created=1", nil), http.StatusOK, "Template: go-dev", "v1 published", "Created the template.",
		`class="tf tf-set" data-key="provider"`, "Publish v2", "Delete go-dev")
	expectPage(t, s.send(http.MethodGet, "/admin/templates", nil), http.StatusOK, "go-dev", "usable", "docker")

	// Creating with problems shows them against their fields.
	bad := editorForm(base)
	bad.Set("name", "bad")
	bad.Set("f.idle_timeout", "soon")
	expectPage(t, s.send(http.MethodPost, "/admin/templates", bad), http.StatusBadRequest, "fix the fields below",
		`tf tf-set tf-error" data-key="idle_timeout"`, `value="soon"`)
	// So does a longest pause past the pause total, which only saving
	// refuses.
	long := editorForm(base)
	long.Set("name", "long")
	long.Set("f.provider", "docker")
	long.Set("f.pause.max", "2d")
	long.Set("f.pause.max_total", "30h")
	expectPage(t, s.send(http.MethodPost, "/admin/templates", long), http.StatusBadRequest, "fix the fields below",
		`tf tf-set tf-error" data-key="pause.max"`, "must be at most pause.max_total (30h); got 2d")
	taken := editorForm(base)
	taken.Set("name", "GO-DEV")
	taken.Set("f.provider", "docker")
	expectPage(t, s.send(http.MethodPost, "/admin/templates", taken), http.StatusConflict, "Another template has that name")

	// Saving the form untouched publishes nothing, even without
	// JavaScript sending a group of checkboxes in another order, and with
	// CRLF line endings in the script.
	current := editorForm(tpl.Settings.FlatValues())
	current.Set("name", "go-dev")
	current.Set("f.setup_script", "#!/bin/sh\r\necho hi\r\n")
	signals := current["f.activity_signals"]
	slices.Reverse(signals)
	current["f.activity_signals"] = signals
	current.Set("base_version", "1")
	expectRedirect(t, s.send(http.MethodPost, page, current), page+"?saved=1")
	expectPage(t, s.send(http.MethodGet, page+"?saved=1", nil), http.StatusOK, "Nothing changed, so no version was published.",
		`data-published="go-dev"`, `name="base_version" value="1"`, `data-key="regions" data-default="" data-published="nyc3, sfo3" data-published-set="true"`)
	// A version number the template doesn't have, or anything else, shows
	// no notice.
	for _, q := range []string{"?published=9", "?published=%3Cb%3E"} {
		if w := s.send(http.MethodGet, page+q, nil); strings.Contains(w.Body.String(), "Published version") || strings.Contains(w.Body.String(), "<b>") {
			t.Errorf("%s shows %s", q, w.Body)
		}
	}

	// Publishing a change, resetting a field to inherit and renaming.
	next := editorForm(tpl.Settings.FlatValues())
	next.Set("name", "golang")
	next.Set("base_name", "go-dev")
	next.Set("f.idle_timeout", "3h")
	next.Set("f.recording", "output_input")
	next.Set("inherit", "regions")
	next.Set("apply_policy", "true")
	expectRedirect(t, s.send(http.MethodPost, page, next), page+"?published=2")
	got, _ := s.svc.Get(t.Context(), tpl.ID)
	if got.Name != "golang" || got.Version != 2 || strings.Join(got.Spec.Keys(), ",") != "idle_timeout,provider,recording,setup_script" {
		t.Errorf("published = %+v", got)
	}
	expectPage(t, s.send(http.MethodGet, page+"?published=2", nil), http.StatusOK, "Published version 2.", "policy applied", "on recreate", "current")

	// A number is set however it is written, and what the script says is
	// set is, also to the default.
	numbers := editorForm(got.Settings.FlatValues())
	numbers.Set("name", "golang")
	numbers.Set("f.snapshots.keep", "010")
	var fields, inherit []string
	for key := range config.TemplateFieldKinds() {
		fields = append(fields, key)
		if key != "snapshots.keep" && key != "size" && !slices.Contains(got.Spec.Keys(), key) {
			inherit = append(inherit, key)
		}
	}
	numbers.Set("inherit", strings.Join(inherit, " "))
	numbers.Set("fields", strings.Join(fields, " "))
	other, err := s.svc.Create(t.Context(), "U1", "numbers", got.Spec)
	if err != nil {
		t.Fatal(err)
	}
	numbers.Set("name", "numbers")
	expectRedirect(t, s.send(http.MethodPost, "/admin/templates/"+other.ID, numbers), "/admin/templates/"+other.ID+"?published=2")
	if other, _ = s.svc.Get(t.Context(), other.ID); other.Settings.Snapshots.Keep != 10 || strings.Join(other.Spec.Keys(), ",") != "idle_timeout,provider,recording,setup_script,size,snapshots.keep" {
		t.Errorf("numbers published %s", other.Spec)
	}

	// A page loaded before that publish can't undo it: its draft is shown
	// again with a link to the current version, counted from version 2.
	stale := editorForm(tpl.Settings.FlatValues())
	stale.Set("name", "golang")
	stale.Set("f.image", "stale")
	stale.Set("base_version", "1")
	expectPage(t, s.send(http.MethodPost, page, stale), http.StatusConflict, "Someone published a new version", "Open the current version",
		`value="stale"`, `name="base_version" value="1"`, `data-key="idle_timeout" data-default="1h" data-published="3h" data-published-set="true"`)
	if again, _ := s.svc.Get(t.Context(), tpl.ID); again.Version != 2 {
		t.Errorf("a stale page published = %+v", again)
	}

	// Invalid values and a taken name re-render the editor.
	broken := editorForm(got.Settings.FlatValues())
	broken.Set("name", "golang")
	broken.Set("f.warnings", "5h")
	expectPage(t, s.send(http.MethodPost, page, broken), http.StatusBadRequest, "fix the fields below", "warnings[0]", `value="5h"`)
	if _, err := s.svc.Create(t.Context(), "U1", "rust", config.TemplateSpec(`{"provider":"docker"}`)); err != nil {
		t.Fatal(err)
	}
	clash := editorForm(got.Settings.FlatValues())
	clash.Set("name", "rust")
	clash.Set("base_name", "golang")
	expectPage(t, s.send(http.MethodPost, page, clash), http.StatusConflict, "Another template has that name", `value="rust"`, `aria-describedby="editor-error"`)

	// A declared template is read-only; the database one it hides can
	// only be renamed or deleted.
	s.mu.Lock()
	cfg := testConfig()
	cfg.Templates = config.Templates{{Name: "golang", Spec: `{"provider":"podman"}`}}
	s.cfg = cfg
	s.mu.Unlock()
	if _, err := s.svc.SyncConfig(t.Context()); err != nil {
		t.Fatal(err)
	}
	expectPage(t, s.send(http.MethodGet, "/admin/templates/config:golang", nil), http.StatusOK, "declared in the configuration file",
		`<fieldset class="tpl-fieldset" disabled>`)
	expectPage(t, s.send(http.MethodGet, page, nil), http.StatusOK, "can't be used", "Rename")
	expectPage(t, s.send(http.MethodGet, "/admin/templates", nil), http.StatusOK, "hidden by configuration", "configuration file")
	declared := editorForm(cfg.TemplateBase().FlatValues())
	expectPage(t, s.send(http.MethodPost, "/admin/templates/config:golang", declared), http.StatusConflict, "managed in the configuration file")
	renamed := url.Values{"name": {"golang-old"}, "base_name": {"golang"}, "base_version": {"2"}}
	expectRedirect(t, s.send(http.MethodPost, page, renamed), page+"?renamed=1")
	expectPage(t, s.send(http.MethodGet, page+"?renamed=1", nil), http.StatusOK, "Renamed the template.")
	if hidden, _ := s.svc.Get(t.Context(), tpl.ID); hidden.Name != "golang-old" || hidden.Version != 2 {
		t.Errorf("renamed = %+v", hidden)
	}
	expectPage(t, s.send(http.MethodPost, "/admin/templates/config:golang/delete", url.Values{}), http.StatusConflict)

	// Deleting: not while a server uses it.
	if _, err := s.st.DB().Exec(`INSERT INTO vms (id, seq, owner_id, name, template_id, template_version, provider_id, region, arch, state,
		created_at, updated_at) VALUES ('v1', 1, 'u1', 'web', ?, 1, 'config:docker', 'local', 'amd64', 'running', ?, ?)`, tpl.ID, time.Now(), time.Now()); err != nil {
		t.Fatal(err)
	}
	expectPage(t, s.send(http.MethodPost, page+"/delete", url.Values{}), http.StatusConflict, "A server uses this template")
	if _, err := s.st.DB().Exec(`UPDATE vms SET state = 'terminated'`); err != nil {
		t.Fatal(err)
	}
	expectRedirect(t, s.send(http.MethodPost, page+"/delete", url.Values{}), "/admin/templates?deleted=1")
	if w := s.send(http.MethodGet, "/admin/templates?deleted=%3Cb%3Eevil", nil); !strings.Contains(w.Body.String(), "Deleted the template.") ||
		strings.Contains(w.Body.String(), "evil") {
		t.Errorf("deleted notice = %s", w.Body)
	}
	expectPage(t, s.send(http.MethodGet, page, nil), http.StatusNotFound)
	expectPage(t, s.send(http.MethodPost, page, current), http.StatusNotFound)
}

func TestTemplatePageErrors(t *testing.T) {
	t.Parallel()
	s := newEditorSite(t)
	tpl, err := s.svc.Create(t.Context(), "U1", "go", config.TemplateSpec(`{"provider":"docker"}`))
	if err != nil {
		t.Fatal(err)
	}
	page := "/admin/templates/" + tpl.ID
	req := httptest.NewRequest(http.MethodPost, page, strings.NewReader("name=x"))
	req.Header.Set("Content-Type", "text/plain")
	w := httptest.NewRecorder()
	s.h.ServeHTTP(w, req)
	if w.Code != http.StatusUnsupportedMediaType {
		t.Errorf("text/plain = %d", w.Code)
	}
	req = httptest.NewRequest(http.MethodPost, page, strings.NewReader("name=%zz"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w = httptest.NewRecorder()
	s.h.ServeHTTP(w, req)
	if w.Code != http.StatusBadRequest {
		t.Errorf("a broken form = %d", w.Code)
	}

	// The store failing.
	if _, err := s.st.DB().Exec(`CREATE TRIGGER fail_versions BEFORE INSERT ON template_versions BEGIN SELECT RAISE(ABORT, 'boom'); END`); err != nil {
		t.Fatal(err)
	}
	form := editorForm(tpl.Settings.FlatValues())
	form.Set("name", "go")
	form.Set("f.image", "other")
	expectPage(t, s.send(http.MethodPost, page, form), http.StatusInternalServerError, "Something went wrong")
	form.Set("name", "new")
	expectPage(t, s.send(http.MethodPost, "/admin/templates", form), http.StatusInternalServerError)
	if err := s.st.Close(); err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{"/admin/templates", page} {
		expectPage(t, s.send(http.MethodGet, target, nil), http.StatusInternalServerError)
	}
}

func TestEditorProviderOptions(t *testing.T) {
	t.Parallel()
	s := newEditorSite(t)
	tpl, err := s.svc.Create(t.Context(), "U1", "go", config.TemplateSpec(`{"provider":"docker","provider_options":{"runtime":"runsc"}}`))
	if err != nil {
		t.Fatal(err)
	}
	page := "/admin/templates/" + tpl.ID
	expectPage(t, s.send(http.MethodGet, page, nil), http.StatusOK, `name="f.provider_options"`, ">runtime=runsc</textarea>")

	// The same options in another order and spacing change nothing.
	form := editorForm(tpl.Settings.FlatValues())
	form.Set("name", "go")
	form.Set("f.provider_options", "\r\n runtime = runsc \r\n")
	expectRedirect(t, s.send(http.MethodPost, page, form), page+"?saved=1")

	// A bad entry is shown on the field, naming the entry.
	form.Set("f.provider_options", "runtime=runsc\nbad-name=x")
	expectPage(t, s.send(http.MethodPost, page, form), http.StatusBadRequest, "bad-name: the name must be")

	form.Set("f.provider_options", "storage=bind\nruntime=runc")
	expectRedirect(t, s.send(http.MethodPost, page, form), page+"?published=2")
	got, err := s.svc.Get(t.Context(), tpl.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Settings.ProviderOptions["storage"] != "bind" || got.Settings.ProviderOptions["runtime"] != "runc" {
		t.Errorf("options = %v", got.Settings.ProviderOptions)
	}
	// The privileged warning is there but hidden until the options set it.
	expectPage(t, s.send(http.MethodGet, page, nil), http.StatusOK, `data-privileged-warning x-show="privileged" x-cloak>`)
	form.Set("base_version", "2")
	form.Set("f.provider_options", " runtime = privileged ")
	expectRedirect(t, s.send(http.MethodPost, page, form), page+"?published=3")
	expectPage(t, s.send(http.MethodGet, page, nil), http.StatusOK, `data-privileged-warning x-show="privileged">`, "root on its Docker host")

	// The docker group warning is hidden too, until devcontainers are on
	// and owner sudo is off: the docker group makes the owner root
	// whatever sudo says.
	expectPage(t, s.send(http.MethodGet, page, nil), http.StatusOK, `data-docker-root-warning x-show="dockerRoot" x-cloak>`)
	form.Set("base_version", "3")
	form.Set("f.devcontainers", "true")
	expectRedirect(t, s.send(http.MethodPost, page, form), page+"?published=4")
	expectPage(t, s.send(http.MethodGet, page, nil), http.StatusOK, `data-docker-root-warning x-show="dockerRoot" x-cloak>`)
	form.Set("base_version", "4")
	form.Del("f.sudo")
	expectRedirect(t, s.send(http.MethodPost, page, form), page+"?published=5")
	expectPage(t, s.send(http.MethodGet, page, nil), http.StatusOK, `data-docker-root-warning x-show="dockerRoot">`,
		"the docker group makes the owner root on the server")
}

func TestEditorFieldHelpers(t *testing.T) {
	t.Parallel()
	f := editorField{fieldDef: fieldDef{Input: inputChecks}, Value: "sessions, input"}
	if !f.Checked("input") || f.Checked("previews") {
		t.Error("checks")
	}
	for value, want := range map[string]bool{"runtime=privileged": true, "a=b\r\n runtime = privileged \n": true,
		"runtime=runc": false, "runtime=privileged-ish": false, "xruntime=privileged": false} {
		if got := (editorField{fieldDef: fieldDef{Key: "provider_options"}, Value: value}).Privileged(); got != want {
			t.Errorf("Privileged(%q) = %v, want %v", value, got, want)
		}
	}
	if (editorField{fieldDef: fieldDef{Key: "description"}, Value: "runtime=privileged"}).Privileged() {
		t.Error("Privileged on another field")
	}
	if normalize("x", config.FieldInt, " 4 ") != "4" || normalize("x", config.FieldText, " a ") != " a " ||
		normalize("home.excludes", config.FieldList, "b, a") != "a, b" || normalize("regions", config.FieldList, "b, a") != "b, a" {
		t.Error("normalize")
	}
}
