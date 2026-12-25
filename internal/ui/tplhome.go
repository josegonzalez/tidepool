package ui

import (
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/go-chi/chi/v5"

	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/homeseed"
	"github.com/josegonzalez/tidepool/internal/secrets"
	"github.com/josegonzalez/tidepool/internal/templates"
)

// A template's home files page (PRD §7.9.2.1): the files of the current
// version, each with its path, mode and content, and a blank one to add.
// Saving publishes a version with the files, as the editor publishes its
// fields.

// templateHome is the page's data.
type templateHome struct {
	adminFrame
	ID          string
	Name        string
	Version     int
	BaseVersion int
	ReadOnly    bool
	Files       []homeFileRow
	MaxFiles    int
	// Refs are the template's secret refs, ending with a blank one to
	// add, and Stores the secret stores they can name.
	Refs     []tplRefRow
	Stores   []string
	MaxRefs  int
	Notice   string
	Error    string
	Problems []string
}

// tplRefRow is one of a template's secret refs in the page's form.
type tplRefRow struct {
	secrets.Ref
	// N is the row's number, and Stores the form's choices.
	N      int
	Stores []string
}

// refFormRows are a template's secret refs as the page's form shows
// them, ending with a blank one to add unless the template is full.
func refFormRows(refs []secrets.Ref, stores []string, readOnly bool) []tplRefRow {
	rows := make([]tplRefRow, 0, len(refs)+1)
	for i, r := range refs {
		rows = append(rows, tplRefRow{Ref: r, N: i, Stores: stores})
	}
	if !readOnly && len(refs) < secrets.MaxRefs {
		rows = append(rows, tplRefRow{N: len(refs), Stores: stores})
	}
	return rows
}

// NextVersion is the version publishing makes.
func (h *templateHome) NextVersion() int { return h.Version + 1 }

// homeFormRows are the files of a template as the page's form shows
// them, ending with a blank one to add unless the template is full.
func homeFormRows(files []homeseed.File, readOnly bool) []homeFileRow {
	rows := make([]homeFileRow, 0, len(files)+1)
	for i, f := range files {
		mode := f.Mode
		if mode == "" {
			mode = homeseed.FormatMode(homeseed.DefaultMode)
		}
		rows = append(rows, homeFileRow{ID: strconv.Itoa(i), Path: f.Path, Mode: mode, Content: f.Content, Secret: f.Secret})
	}
	if !readOnly && len(files) < homeseed.MaxFiles {
		rows = append(rows, homeFileRow{ID: strconv.Itoa(len(files)), Mode: homeseed.FormatMode(homeseed.DefaultMode)})
	}
	return rows
}

func (u *UI) renderTemplateHome(w http.ResponseWriter, r *http.Request, status int, t templates.Template, files []homeseed.File,
	refs []secrets.Ref, h *templateHome) {
	h.ID, h.Name, h.Version, h.ReadOnly, h.MaxFiles, h.MaxRefs = t.ID, t.Name, t.Version, t.ReadOnly(), homeseed.MaxFiles, secrets.MaxRefs
	if u.secrets != nil {
		// A list that can't be read leaves the stores to be typed.
		list, _ := u.secrets.List(r.Context())
		for _, s := range list {
			if !s.HiddenByConfig {
				h.Stores = append(h.Stores, s.Name)
			}
		}
	}
	h.Refs = refFormRows(refs, h.Stores, h.ReadOnly)
	if h.BaseVersion == 0 {
		h.BaseVersion = t.Version
	}
	h.Files = homeFormRows(files, h.ReadOnly)
	h.adminFrame = u.editorFrame()
	h.Back = &link{Label: "Template " + t.Name, Href: templatesPage + "/" + url.PathEscape(t.ID)}
	u.renderStatus(w, r, status, "template-home", pageData{Title: "Home files and secrets of " + t.Name, Nav: nav("Admin"), Page: h})
}

func (u *UI) templateHomePage(w http.ResponseWriter, r *http.Request) {
	t, err := u.templates.Get(r.Context(), chi.URLParam(r, "id"))
	if err != nil {
		u.failTemplates(w, r, err)
		return
	}
	h := &templateHome{}
	if n, err := strconv.Atoi(r.URL.Query().Get("published")); err == nil && n >= 1 && n <= t.Version {
		h.Notice = "Published version " + strconv.Itoa(n) + "."
	} else if r.URL.Query().Get("saved") != "" {
		h.Notice = "Nothing changed, so no version was published."
	}
	u.renderTemplateHome(w, r, http.StatusOK, t, t.Settings.HomeFiles, t.Settings.SecretRefs, h)
}

// postedSecretRefs reads the form's secret refs: the rows not marked
// removed whose name isn't blank.
func postedSecretRefs(r *http.Request) []secrets.Ref {
	f := r.PostForm
	removed := keySet(f["ref_remove"])
	at := func(key string, i int) string {
		if vals := f[key]; i < len(vals) {
			return strings.TrimSpace(vals[i])
		}
		return ""
	}
	var out []secrets.Ref
	for i, name := range f["ref_name"] {
		name = strings.TrimSpace(name)
		if name == "" || removed[strconv.Itoa(i)] {
			continue
		}
		ref := secrets.Ref{Name: name, Store: at("ref_store", i), Path: at("ref_path", i), Key: at("ref_key", i),
			Env: at("ref_env", i), File: at("ref_file", i), Mode: at("ref_mode", i)}
		if ref.File == "" || ref.Mode == secrets.DefaultFileMode {
			ref.Mode = ""
		}
		out = append(out, ref)
	}
	return out
}

// postedHomeFiles reads the form's files: the rows not marked removed
// whose path isn't blank.
func postedHomeFiles(r *http.Request) []homeseed.File {
	paths, modes, contents, refs := r.PostForm["path"], r.PostForm["mode"], r.PostForm["content"], r.PostForm["secret"]
	removed := keySet(r.PostForm["remove"])
	var out []homeseed.File
	for i, p := range paths {
		p = strings.TrimSpace(p)
		if p == "" || removed[strconv.Itoa(i)] {
			continue
		}
		f := homeseed.File{Path: p}
		if i < len(modes) {
			f.Mode = strings.TrimSpace(modes[i])
		}
		if i < len(contents) {
			f.Content = strings.ReplaceAll(contents[i], "\r\n", "\n")
		}
		if i < len(refs) {
			f.Secret = strings.TrimSpace(refs[i])
		}
		out = append(out, f)
	}
	return out
}

func (u *UI) saveTemplateHome(w http.ResponseWriter, r *http.Request) {
	if !readTemplateForm(w, r) {
		return
	}
	t, err := u.templates.Get(r.Context(), chi.URLParam(r, "id"))
	if err != nil {
		u.failTemplates(w, r, err)
		return
	}
	files, refs := postedHomeFiles(r), postedSecretRefs(r)
	baseVersion := t.Version
	if n, err := strconv.Atoi(r.PostForm.Get("base_version")); err == nil {
		baseVersion = n
	}
	spec := t.Spec.WithHomeFiles(files).WithSecretRefs(refs)
	out, err := u.templates.Update(r.Context(), auth.FromContext(r.Context()).User.ID, t.ID,
		templates.Change{Spec: &spec, BaseVersion: &baseVersion, ApplyPolicy: r.PostForm.Get("apply_policy") == "true"})
	if err != nil {
		h := &templateHome{BaseVersion: baseVersion}
		status := http.StatusBadRequest
		ie, invalid := errors.AsType[*templates.InvalidError](err)
		switch {
		case invalid:
			h.Error = "The home files and secret refs can't be published: fix the problems below."
			for _, p := range ie.Problems {
				if strings.HasPrefix(p, "home_files") || strings.HasPrefix(p, "secret_refs") {
					h.Problems = append(h.Problems, p)
				}
			}
			if len(h.Problems) == 0 {
				h.Problems = ie.Problems
			}
		case errors.Is(err, templates.ErrVersionConflict):
			status = http.StatusConflict
			h.Error = "Someone published a new version since you opened this page, so yours wasn't published. Your files are kept below."
		default:
			u.failTemplates(w, r, err)
			return
		}
		u.renderTemplateHome(w, r, status, t, files, refs, h)
		return
	}
	target := templatesPage + "/" + url.PathEscape(t.ID) + "/home-files"
	if out.NewVersion {
		target += "?published=" + strconv.Itoa(out.Template.Version)
	} else {
		target += "?saved=1"
	}
	seeOther(w, target)
}
