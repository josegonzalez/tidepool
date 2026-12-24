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
	Notice      string
	Error       string
	Problems    []string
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
		rows = append(rows, homeFileRow{ID: strconv.Itoa(i), Path: f.Path, Mode: mode, Content: f.Content})
	}
	if !readOnly && len(files) < homeseed.MaxFiles {
		rows = append(rows, homeFileRow{ID: strconv.Itoa(len(files)), Mode: homeseed.FormatMode(homeseed.DefaultMode)})
	}
	return rows
}

func (u *UI) renderTemplateHome(w http.ResponseWriter, r *http.Request, status int, t templates.Template, files []homeseed.File,
	h *templateHome) {
	h.ID, h.Name, h.Version, h.ReadOnly, h.MaxFiles = t.ID, t.Name, t.Version, t.ReadOnly(), homeseed.MaxFiles
	if h.BaseVersion == 0 {
		h.BaseVersion = t.Version
	}
	h.Files = homeFormRows(files, h.ReadOnly)
	h.adminFrame = u.editorFrame()
	h.Back = &link{Label: "Template " + t.Name, Href: templatesPage + "/" + url.PathEscape(t.ID)}
	u.renderStatus(w, r, status, "template-home", pageData{Title: "Home files of " + t.Name, Nav: nav("Admin"), Page: h})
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
	u.renderTemplateHome(w, r, http.StatusOK, t, t.Settings.HomeFiles, h)
}

// postedHomeFiles reads the form's files: the rows not marked removed
// whose path isn't blank.
func postedHomeFiles(r *http.Request) []homeseed.File {
	paths, modes, contents := r.PostForm["path"], r.PostForm["mode"], r.PostForm["content"]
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
	files := postedHomeFiles(r)
	baseVersion := t.Version
	if n, err := strconv.Atoi(r.PostForm.Get("base_version")); err == nil {
		baseVersion = n
	}
	spec := t.Spec.WithHomeFiles(files)
	out, err := u.templates.Update(r.Context(), auth.FromContext(r.Context()).User.ID, t.ID,
		templates.Change{Spec: &spec, BaseVersion: &baseVersion, ApplyPolicy: r.PostForm.Get("apply_policy") == "true"})
	if err != nil {
		h := &templateHome{BaseVersion: baseVersion}
		status := http.StatusBadRequest
		ie, invalid := errors.AsType[*templates.InvalidError](err)
		switch {
		case invalid:
			h.Error = "The home files can't be published: fix the problems below."
			for _, p := range ie.Problems {
				if strings.HasPrefix(p, "home_files") {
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
		u.renderTemplateHome(w, r, status, t, files, h)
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
