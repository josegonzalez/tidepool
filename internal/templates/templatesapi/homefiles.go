package templatesapi

import (
	"net/http"

	"github.com/go-chi/chi/v5"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/homeseed"
	"github.com/josegonzalez/tidepool/internal/server"
	"github.com/josegonzalez/tidepool/internal/templates"
)

// HomeFilesJSON is a template's home files as the API shows them.
func HomeFilesJSON(files []homeseed.File) []gen.HomeFileSpec {
	out := make([]gen.HomeFileSpec, len(files))
	for i, f := range files {
		out[i] = gen.HomeFileSpec{Path: f.Path, Mode: optional(f.Mode), Content: optional(f.Content), Secret: optional(f.Secret)}
	}
	return out
}

// homeFiles answers GET /api/admin/templates/{id}/home-files: the
// current version's home files (§7.9.2.1).
func (a *api) homeFiles(w http.ResponseWriter, r *http.Request) {
	t, err := a.svc.Get(r.Context(), chi.URLParam(r, "id"))
	if err != nil {
		a.writeErr(w, r, err)
		return
	}
	server.WriteJSON(w, http.StatusOK, gen.TemplateHomeFiles{TemplateId: t.ID, Version: t.Version, ReadOnly: t.ReadOnly(),
		Files: HomeFilesJSON(t.Settings.HomeFiles)})
}

// putHomeFiles answers PUT /api/admin/templates/{id}/home-files: it
// publishes a version with the files, as publishing a spec does.
func (a *api) putHomeFiles(w http.ResponseWriter, r *http.Request) {
	var body gen.TemplateHomeFilesUpdate
	if !server.DecodeJSON(w, r, MaxBody, &body) {
		return
	}
	id := chi.URLParam(r, "id")
	t, err := a.svc.Get(r.Context(), id)
	if err != nil {
		a.writeErr(w, r, err)
		return
	}
	files := make([]homeseed.File, len(body.Files))
	for i, f := range body.Files {
		files[i] = homeseed.File{Path: f.Path, Mode: deref(f.Mode), Content: deref(f.Content), Secret: deref(f.Secret)}
	}
	spec := t.Spec.WithHomeFiles(files)
	apply := body.ApplyPolicyToRunning != nil && *body.ApplyPolicyToRunning
	out, err := a.svc.Update(r.Context(), auth.FromContext(r.Context()).User.ID, id,
		templates.Change{Spec: &spec, ApplyPolicy: apply, BaseVersion: body.BaseVersion})
	if err != nil {
		a.writeErr(w, r, err)
		return
	}
	status := http.StatusOK
	if out.NewVersion {
		status = http.StatusCreated
	}
	server.WriteJSON(w, status, gen.TemplatePublished{Template: TemplateJSON(out.Template),
		Changed: list(out.Changed), PolicyChanged: list(out.PolicyChanged)})
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}
