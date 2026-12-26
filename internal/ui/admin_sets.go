package ui

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/go-chi/chi/v5"
	"go.yaml.in/yaml/v3"

	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/permissions"
	"github.com/josegonzalez/tidepool/internal/templates"
)

// setsView is the permission sets page: the create form and every set,
// the configuration file's first.
type setsView struct {
	adminFrame
	Sets []setRow
	// The create form's values after an error.
	Name, Description string
}

// setRow is a permission set in the list.
type setRow struct {
	ID, Name, Description string
	Config, Hidden        bool
	Summary               []summaryRow
}

// setView is a permission set's page: its editor, or the document read
// only for a set the configuration file declares or hides, and its
// assignments.
type setView struct {
	adminFrame
	ID, Name, Description string
	// Config is a set the configuration file declares, Hidden a database
	// set one hides; both are read-only.
	Config, Hidden bool
	ReadOnly       bool
	Updated        dateText

	Templates             []checkOption
	Grantable             string
	Server                []checkOption
	Watch, Search, Export string
	BreakGlass            bool
	PortForwarding        bool
	AgentForwarding       bool
	HostShell             bool
	// Rules is the list-shaped part of the document as YAML: host logins,
	// access approvals and host enrollment.
	Rules string

	Assignments []auth.Assignment
	Groups      []auth.Group
	// AssignUser is the assign form's username after an error.
	AssignUser string
}

// checkOption is a checkbox.
type checkOption struct {
	Value, Label      string
	Checked, Disabled bool
}

// serverActionLabels name the server actions in the editor.
var serverActionLabels = map[string]string{
	permissions.ServerConnect:      "Connect",
	permissions.ServerViewSessions: "View sessions",
	permissions.ServerJoinRead:     "Join sessions read-only",
	permissions.ServerJoinWrite:    "Join sessions read-write",
	permissions.ServerPause:        "Pause",
	permissions.ServerStop:         "Stop",
	permissions.ServerTerminate:    "Terminate",
	permissions.ServerShare:        "Share",
	permissions.ServerPreviews:     "Manage previews",
}

// hostRules is the part of a document the editor takes as YAML.
type hostRules struct {
	HostLogins    []permissions.HostLogin     `yaml:"host_logins,omitempty"`
	RequestAccess []permissions.HostLogin     `yaml:"request_access,omitempty"`
	ApproveAccess []permissions.ApproveAccess `yaml:"approve_access,omitempty"`
	EnrollHosts   []permissions.EnrollHosts   `yaml:"enroll_hosts,omitempty"`
}

// rulesText writes a document's host rules as YAML, or "" without any.
func rulesText(p permissions.Permissions) string {
	hr := hostRules{HostLogins: p.HostLogins, RequestAccess: p.RequestAccess, ApproveAccess: p.ApproveAccess, EnrollHosts: p.EnrollHosts}
	if len(hr.HostLogins)+len(hr.RequestAccess)+len(hr.ApproveAccess)+len(hr.EnrollHosts) == 0 {
		return ""
	}
	b, _ := yaml.Marshal(hr)
	return string(b)
}

// parseRules reads the host rules field, YAML or JSON.
func parseRules(text string) (hostRules, error) {
	var hr hostRules
	dec := yaml.NewDecoder(strings.NewReader(text))
	dec.KnownFields(true)
	bad := func(why string) (hostRules, error) {
		return hostRules{}, &auth.InputError{Field: "host rules",
			Msg: "must be YAML or JSON with host_logins, request_access, approve_access and enroll_hosts (" + why + ")"}
	}
	if err := dec.Decode(&hr); err != nil && !errors.Is(err, io.EOF) {
		return bad(err.Error())
	}
	// A second document would be dropped without a word: refuse it.
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return bad("one document only")
	}
	return hr, nil
}

func (u *UI) loadSets(r *http.Request) (*setsView, error) {
	sets, err := u.auth.ListPermissionSets(r.Context())
	if err != nil {
		return nil, err
	}
	v := &setsView{adminFrame: u.newFrame(adminSetsPage, "Permission sets")}
	for _, s := range sets {
		v.Sets = append(v.Sets, setRow{ID: s.ID, Name: s.Name, Description: s.Description, Config: s.Source == auth.SourceConfig,
			Hidden: s.HiddenByConfig, Summary: permissionSummary(s.Permissions, s.Templates)})
	}
	return v, nil
}

func (u *UI) showSets(w http.ResponseWriter, r *http.Request, notice string, err error, form func(*setsView)) {
	v, lerr := u.loadSets(r)
	if lerr != nil {
		u.failed(w, r, "admin-sets", "Permission sets", adminSetsPage, lerr)
		return
	}
	v.Notice = notice
	if form != nil {
		form(v)
	}
	u.renderAdmin(w, r, http.StatusOK, "admin-sets", "Permission sets", v, err)
}

func (u *UI) setsPage(w http.ResponseWriter, r *http.Request) {
	notice := ""
	if r.URL.Query().Get("deleted") != "" {
		notice = "The permission set is deleted, with its assignments."
	}
	u.showSets(w, r, notice, nil, nil)
}

func (u *UI) createSet(w http.ResponseWriter, r *http.Request) {
	if fp := parseForm(w, r, maxFormBody); fp != nil {
		u.showSets(w, r, "", fp, nil)
		return
	}
	name, desc := strings.TrimSpace(r.PostForm.Get("name")), strings.TrimSpace(r.PostForm.Get("description"))
	ps, err := u.auth.CreatePermissionSet(r.Context(), auth.PermissionSetInput{Name: &name, Description: &desc})
	if err != nil {
		u.showSets(w, r, "", err, func(v *setsView) { v.Name, v.Description = name, desc })
		return
	}
	seeOther(w, adminSetsPage+"/"+url.PathEscape(ps.ID)+"?saved=created")
}

// setNotices are the notices of the changes that redirect to a set's
// page.
var setNotices = map[string]string{
	"created":    "The permission set is made, granting nothing yet. Choose what it allows below.",
	"saved":      "The permission set is saved.",
	"assigned":   "The permission set is assigned.",
	"unassigned": "The permission set is no longer assigned.",
}

// profileNames is a set's document with the host profile ids its
// enroll_hosts entries hold shown as the profiles' names, which the
// editor saves back as ids.
func profileNames(ps auth.PermissionSet) permissions.Permissions {
	names := map[string]string{}
	for _, r := range ps.HostProfiles {
		if r.ID != "" && r.Name != "" {
			names[r.ID] = r.Name
		}
	}
	p := ps.Permissions
	p.EnrollHosts = make([]permissions.EnrollHosts, len(ps.Permissions.EnrollHosts))
	for i, e := range ps.Permissions.EnrollHosts {
		p.EnrollHosts[i] = permissions.EnrollHosts{Labels: e.Labels, Profiles: make([]string, len(e.Profiles))}
		for j, ref := range e.Profiles {
			p.EnrollHosts[i].Profiles[j] = ref
			if n, ok := names[ref]; ok {
				p.EnrollHosts[i].Profiles[j] = n
			}
		}
	}
	return p
}

// fill puts a document into the editor's fields.
func (v *setView) fill(p permissions.Permissions) {
	v.Grantable = strings.Join(p.Grantable, ", ")
	v.Server = make([]checkOption, len(permissions.ServerActions))
	for i, a := range permissions.ServerActions {
		v.Server[i] = checkOption{Value: a, Label: serverActionLabels[a], Checked: slices.Contains(p.Server, a)}
	}
	v.Watch, v.Search, v.Export = p.Recordings.Watch, p.Recordings.Search, p.Recordings.Export
	v.BreakGlass, v.PortForwarding, v.AgentForwarding, v.HostShell = p.BreakGlass, p.PortForwarding, p.AgentForwarding, p.HostShell
	v.Rules = rulesText(p)
}

// templateRefs returns every template's id and name, or none without
// the templates.
func (u *UI) templateRefs(ctx context.Context) ([]templates.Ref, error) {
	if u.templates == nil {
		return nil, nil
	}
	return u.templates.Refs(ctx)
}

// templateOptions are the editor's template checkboxes: any template,
// then each template by name, sending its id. A database template a
// declared one hides is offered only when the set gives it, checked and
// marked, so a save keeps it. A deleted template the set still gives is
// listed unchecked and disabled: it grants nothing, and a save drops
// it. A name a declared set gives that no template has (the page is
// read-only then) is listed checked.
func templateOptions(all []templates.Ref, chosen []auth.TemplateRef) []checkOption {
	has := func(id string) bool {
		return slices.ContainsFunc(chosen, func(r auth.TemplateRef) bool { return r.ID == id })
	}
	out := []checkOption{{Value: permissions.Any, Label: "Any template", Checked: has(permissions.Any)}}
	known := map[string]bool{permissions.Any: true}
	for _, t := range all {
		known[t.ID] = true
		switch {
		case !t.Hidden:
			out = append(out, checkOption{Value: t.ID, Label: t.Name, Checked: has(t.ID)})
		case has(t.ID):
			out = append(out, checkOption{Value: t.ID, Label: t.Name + " (hidden by the configuration file)", Checked: true})
		}
	}
	for _, r := range chosen {
		switch {
		case r.ID == "":
			out = append(out, checkOption{Value: r.Name, Label: templateLabel(r), Checked: true})
		case !known[r.ID]:
			out = append(out, checkOption{Value: r.ID, Label: r.ID + " (deleted; grants nothing, and saving drops it)", Disabled: true})
		}
	}
	return out
}

func (u *UI) loadSet(r *http.Request, id string) (*setView, error) {
	ctx := r.Context()
	ps, err := u.auth.GetPermissionSet(ctx, id)
	if err != nil {
		return nil, err
	}
	v := &setView{adminFrame: u.newFrame(adminSetsPage, ps.Name), ID: ps.ID, Name: ps.Name, Description: ps.Description,
		Config: ps.Source == auth.SourceConfig, Hidden: ps.HiddenByConfig, ReadOnly: ps.ReadOnly()}
	v.Back = &link{Label: "Permission sets", Href: adminSetsPage}
	if !ps.UpdatedAt.IsZero() {
		v.Updated = dateOf(ps.UpdatedAt)
	}
	v.fill(profileNames(ps))
	all, err := u.templateRefs(ctx)
	if err != nil {
		return nil, err
	}
	v.Templates = templateOptions(all, ps.Templates)
	if v.Assignments, err = u.auth.ListAssignments(ctx, ps.ID); err != nil {
		return nil, err
	}
	if v.Groups, err = u.auth.ListGroups(ctx); err != nil {
		return nil, err
	}
	return v, nil
}

// showSet renders a set's page after a change; form, when set, puts the
// forms' values back.
func (u *UI) showSet(w http.ResponseWriter, r *http.Request, notice string, err error, form func(*setView)) {
	v, lerr := u.loadSet(r, chi.URLParam(r, "id"))
	if lerr != nil {
		u.failed(w, r, "admin-set", "Permission set", adminSetsPage, lerr)
		return
	}
	v.Notice = notice
	if err != nil && form != nil {
		form(v)
	}
	u.renderAdmin(w, r, http.StatusOK, "admin-set", v.Name, v, err)
}

func (u *UI) setPage(w http.ResponseWriter, r *http.Request) {
	u.showSet(w, r, setNotices[r.URL.Query().Get("saved")], nil, nil)
}

func setSaved(w http.ResponseWriter, r *http.Request, saved string) {
	seeOther(w, adminSetsPage+"/"+url.PathEscape(chi.URLParam(r, "id"))+"?saved="+saved)
}

// setForm reads the editor into a document; the rules field must parse.
func setForm(f url.Values) (permissions.Permissions, error) {
	p := permissions.Permissions{
		Templates: f["templates"], Grantable: splitNames(f.Get("grantable")),
		Server:          f["server"],
		Recordings:      permissions.Recordings{Watch: f.Get("watch"), Search: f.Get("search"), Export: f.Get("export")},
		BreakGlass:      f.Get("break_glass") != "",
		PortForwarding:  f.Get("port_forwarding") != "",
		AgentForwarding: f.Get("agent_forwarding") != "",
		HostShell:       f.Get("host_shell") != "",
	}
	hr, err := parseRules(f.Get("rules"))
	p.HostLogins, p.RequestAccess, p.ApproveAccess, p.EnrollHosts = hr.HostLogins, hr.RequestAccess, hr.ApproveAccess, hr.EnrollHosts
	return p, err
}

func (u *UI) saveSet(w http.ResponseWriter, r *http.Request) {
	if fp := parseForm(w, r, adminFormBody); fp != nil {
		u.showSet(w, r, "", fp, nil)
		return
	}
	f := r.PostForm
	name, desc := strings.TrimSpace(f.Get("name")), strings.TrimSpace(f.Get("description"))
	keep := func(v *setView) {
		if v.ReadOnly {
			return
		}
		p, _ := setForm(f)
		v.Name, v.Description = name, desc
		v.fill(p)
		for i := range v.Templates {
			v.Templates[i].Checked = !v.Templates[i].Disabled && slices.Contains(f["templates"], v.Templates[i].Value)
		}
		// What was typed stays, even when it doesn't parse.
		v.Grantable, v.Rules = f.Get("grantable"), f.Get("rules")
	}
	p, err := setForm(f)
	if err == nil {
		_, err = u.auth.UpdatePermissionSet(r.Context(), chi.URLParam(r, "id"), auth.PermissionSetInput{Name: &name, Description: &desc, Permissions: &p})
	}
	if err != nil {
		u.showSet(w, r, "", err, keep)
		return
	}
	setSaved(w, r, "saved")
}

func (u *UI) deleteSet(w http.ResponseWriter, r *http.Request) {
	if err := u.auth.DeletePermissionSet(r.Context(), chi.URLParam(r, "id")); err != nil {
		u.showSet(w, r, "", err, nil)
		return
	}
	seeOther(w, adminSetsPage+"?deleted=1")
}

// assignSet assigns the set to a user by username, or a group by id.
func (u *UI) assignSet(w http.ResponseWriter, r *http.Request) {
	if fp := parseForm(w, r, maxFormBody); fp != nil {
		u.showSet(w, r, "", fp, nil)
		return
	}
	f := r.PostForm
	name := strings.TrimSpace(f.Get("username"))
	keep := func(v *setView) { v.AssignUser = name }
	kind, subject := f.Get("kind"), f.Get("group_id")
	var err error
	switch kind {
	case auth.SubjectUser:
		var us auth.User
		if us, err = u.auth.UserByName(r.Context(), name); errors.Is(err, auth.ErrNotFound) {
			err = errNoSuchUser
		}
		subject = us.ID
	case auth.SubjectGroup:
		if subject == "" {
			err = errNoChoice
		}
	default:
		err = errNoChoice
	}
	if err == nil {
		err = u.auth.SetAssigned(r.Context(), kind, subject, chi.URLParam(r, "id"), true)
	}
	if err != nil {
		u.showSet(w, r, "", err, keep)
		return
	}
	setSaved(w, r, "assigned")
}

func (u *UI) unassignSet(w http.ResponseWriter, r *http.Request) {
	err := u.auth.SetAssigned(r.Context(), chi.URLParam(r, "kind"), chi.URLParam(r, "subject_id"), chi.URLParam(r, "id"), false)
	if err != nil {
		u.showSet(w, r, "", err, nil)
		return
	}
	setSaved(w, r, "unassigned")
}
