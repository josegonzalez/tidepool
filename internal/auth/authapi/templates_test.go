package authapi

import (
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/permissions"
)

// TestPermissionSetTemplates pins that database sets hold template ids
// and declared sets names, each shown with the other (PRD §7.26.4).
func TestPermissionSetTemplates(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	a := h.admin()
	d, devID := h.developer(a, "vera")

	var ps gen.PermissionSet
	a.expect(http.MethodPost, "/api/admin/permission-sets", `{"name":"builders","permissions":{"templates":["GO","config:rust"]}}`,
		http.StatusCreated).JSON(t, &ps)
	if fmt.Sprint(*ps.Permissions.Templates) != "[TPLGO config:rust]" || ps.Templates == nil || len(*ps.Templates) != 2 ||
		*(*ps.Templates)[0].Name != "go" || *(*ps.Templates)[1].Name != "rust" {
		t.Errorf("created = %+v", ps)
	}
	resp := a.expect(http.MethodPost, "/api/admin/permission-sets", `{"name":"x","permissions":{"templates":["python"]}}`, http.StatusBadRequest)
	if !strings.Contains(string(resp.Body), `permissions.templates[0]`) {
		t.Errorf("body = %s", resp.Body)
	}
	a.expect(http.MethodPatch, "/api/admin/permission-sets/"+ps.Id, `{"permissions":{"templates":["python"]}}`, http.StatusBadRequest)
	var up gen.PermissionSet
	a.expect(http.MethodPatch, "/api/admin/permission-sets/"+ps.Id, `{"permissions":{"templates":["rust"]}}`, http.StatusOK).JSON(t, &up)
	if fmt.Sprint(*up.Permissions.Templates) != "[config:rust]" {
		t.Errorf("updated = %+v", up)
	}
	a.expect(http.MethodPut, "/api/users/"+devID+"/permission-sets/"+ps.Id, "", http.StatusNoContent)

	// A declared set names templates by name; a missing name matches nothing.
	h.cfg.PermissionSets = config.PermissionSets{{Name: "golang", Permissions: permissions.Permissions{Templates: []string{"Go", "python"}}}}
	var declared gen.PermissionSet
	a.expect(http.MethodGet, "/api/admin/permission-sets/config:golang", "", http.StatusOK).JSON(t, &declared)
	refs := *declared.Templates
	if len(refs) != 2 || *refs[0].Id != "TPLGO" || *refs[0].Name != "Go" || refs[1].Id != nil || *refs[1].Name != "python" {
		t.Errorf("declared refs = %+v", refs)
	}
	warnings, err := h.svc.CheckTemplateRefs(t.Context())
	if err != nil || len(warnings) != 1 || !strings.Contains(warnings[0], `"python"`) {
		t.Errorf("warnings = %q, %v", warnings, err)
	}
	if got := h.svc.LogTemplateWarnings(t.Context()); len(got) != 1 {
		t.Errorf("logged = %q", got)
	}
	h.cfg.PermissionSets = config.PermissionSets{{Name: "any", Permissions: permissions.Permissions{Templates: []string{"*"}}}}
	if w, _ := h.svc.CheckTemplateRefs(t.Context()); len(w) != 0 {
		t.Errorf("any: %q", w)
	}
	h.cfg.PermissionSets = config.PermissionSets{{Name: "golang", Permissions: permissions.Permissions{Templates: []string{"Go", "python"}}}}
	a.expect(http.MethodPut, "/api/users/"+devID+"/permission-sets/config:golang", "", http.StatusNoContent)
	var acc gen.Access
	d.expect(http.MethodGet, "/api/me/access", "", http.StatusOK).JSON(t, &acc)
	if fmt.Sprint(*acc.Permissions.Templates) != "[TPLGO config:rust]" || len(*acc.Templates) != 2 {
		t.Errorf("access = %+v, %+v", acc.Permissions.Templates, acc.Templates)
	}
	var list gen.PermissionSetList
	a.expect(http.MethodGet, "/api/admin/permission-sets", "", http.StatusOK).JSON(t, &list)
	if list.Items[0].Templates == nil {
		t.Errorf("list = %+v", list.Items[0])
	}
}
