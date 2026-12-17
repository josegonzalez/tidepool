package ui

import (
	"errors"
	"net/http"
	"net/url"
	"strings"

	"github.com/go-chi/chi/v5"

	"github.com/josegonzalez/tidepool/internal/auth"
)

// groupsView is the groups page: the create form and every group.
type groupsView struct {
	adminFrame
	Groups []auth.Group
	// The create form's values after an error.
	Name, Description, ProxyGroup string
	// ProxyHeader is whether auth.proxy.groups_header is set, without
	// which proxy links keep nothing in step.
	ProxyHeader bool
}

// groupView is a group's page.
type groupView struct {
	adminFrame
	ID                            string
	Name, Description, ProxyGroup string
	Members                       []auth.GroupMember
	Sets                          []setRef
	Assignable                    []setRef
	ProxyHeader                   bool
	// Member is the add-member form's username after an error.
	Member string
}

func (u *UI) proxyHeader() bool { return u.cfg().Auth.Proxy.GroupsHeader != "" }

func (u *UI) loadGroups(r *http.Request) (*groupsView, error) {
	groups, err := u.auth.ListGroups(r.Context())
	if err != nil {
		return nil, err
	}
	return &groupsView{adminFrame: u.newFrame(adminGroupsPage, "Groups"), Groups: groups, ProxyHeader: u.proxyHeader()}, nil
}

func (u *UI) showGroups(w http.ResponseWriter, r *http.Request, notice string, err error, form func(*groupsView)) {
	v, lerr := u.loadGroups(r)
	if lerr != nil {
		u.failed(w, r, "admin-groups", "Groups", adminGroupsPage, lerr)
		return
	}
	v.Notice = notice
	if form != nil {
		form(v)
	}
	u.renderAdmin(w, r, http.StatusOK, "admin-groups", "Groups", v, err)
}

func (u *UI) groupsPage(w http.ResponseWriter, r *http.Request) {
	notice := ""
	if r.URL.Query().Get("deleted") != "" {
		notice = "The group is deleted, with its memberships and permission set assignments."
	}
	u.showGroups(w, r, notice, nil, nil)
}

// groupInput reads a group form: empty fields clear the description and
// the proxy link.
func groupInput(r *http.Request) (string, string, string, auth.GroupInput) {
	f := r.PostForm
	name, desc, proxy := strings.TrimSpace(f.Get("name")), strings.TrimSpace(f.Get("description")), strings.TrimSpace(f.Get("proxy_group"))
	return name, desc, proxy, auth.GroupInput{Name: &name, Description: &desc, ProxyGroup: &proxy}
}

func (u *UI) createGroup(w http.ResponseWriter, r *http.Request) {
	if fp := parseForm(w, r, maxFormBody); fp != nil {
		u.showGroups(w, r, "", fp, nil)
		return
	}
	name, desc, proxy, in := groupInput(r)
	g, err := u.auth.CreateGroup(r.Context(), in)
	if err != nil {
		u.showGroups(w, r, "", err, func(v *groupsView) { v.Name, v.Description, v.ProxyGroup = name, desc, proxy })
		return
	}
	seeOther(w, adminGroupsPage+"/"+url.PathEscape(g.ID)+"?saved=created")
}

// groupNotices are the notices of the changes that redirect to a group's
// page.
var groupNotices = map[string]string{
	"created":    "The group is made. Add its members and permission sets below.",
	"saved":      "The group is saved.",
	"added":      "The member is added.",
	"removed":    "The member is removed.",
	"assigned":   "The permission set is assigned.",
	"unassigned": "The permission set is no longer assigned.",
}

func (u *UI) loadGroup(r *http.Request, id string) (*groupView, error) {
	ctx := r.Context()
	d, err := u.auth.GetGroup(ctx, id)
	if errors.Is(err, auth.ErrNotFound) {
		return nil, errNoSuchGroup
	}
	if err != nil {
		return nil, err
	}
	v := &groupView{adminFrame: u.newFrame(adminGroupsPage, d.Name), ID: d.ID, Name: d.Name, Description: d.Description,
		ProxyGroup: d.ProxyGroup, Members: d.Members, ProxyHeader: u.proxyHeader()}
	v.Back = &link{Label: "Groups", Href: adminGroupsPage}
	assigned := map[string]bool{}
	for _, s := range d.Sets {
		assigned[s.ID] = true
		v.Sets = append(v.Sets, setRef{ID: s.ID, Name: s.Name, Config: s.Source == auth.SourceConfig})
	}
	sets, err := u.auth.ListPermissionSets(ctx)
	if err != nil {
		return nil, err
	}
	for _, s := range sets {
		if !assigned[s.ID] && !s.HiddenByConfig {
			v.Assignable = append(v.Assignable, setRef{ID: s.ID, Name: s.Name, Config: s.Source == auth.SourceConfig})
		}
	}
	return v, nil
}

// showGroup renders a group's page after a change; form, when set, puts
// the forms' values back.
func (u *UI) showGroup(w http.ResponseWriter, r *http.Request, notice string, err error, form func(*groupView)) {
	v, lerr := u.loadGroup(r, chi.URLParam(r, "id"))
	if lerr != nil {
		u.failed(w, r, "admin-group", "Group", adminGroupsPage, lerr)
		return
	}
	v.Notice = notice
	if err != nil && form != nil {
		form(v)
	}
	u.renderAdmin(w, r, http.StatusOK, "admin-group", v.Name, v, err)
}

func (u *UI) groupPage(w http.ResponseWriter, r *http.Request) {
	u.showGroup(w, r, groupNotices[r.URL.Query().Get("saved")], nil, nil)
}

func groupSaved(w http.ResponseWriter, r *http.Request, saved string) {
	seeOther(w, adminGroupsPage+"/"+url.PathEscape(chi.URLParam(r, "id"))+"?saved="+saved)
}

func (u *UI) saveGroup(w http.ResponseWriter, r *http.Request) {
	if fp := parseForm(w, r, maxFormBody); fp != nil {
		u.showGroup(w, r, "", fp, nil)
		return
	}
	name, desc, proxy, in := groupInput(r)
	if _, err := u.auth.UpdateGroup(r.Context(), chi.URLParam(r, "id"), in); err != nil {
		u.showGroup(w, r, "", err, func(v *groupView) { v.Name, v.Description, v.ProxyGroup = name, desc, proxy })
		return
	}
	groupSaved(w, r, "saved")
}

func (u *UI) deleteGroup(w http.ResponseWriter, r *http.Request) {
	if err := u.auth.DeleteGroup(r.Context(), chi.URLParam(r, "id")); err != nil {
		u.showGroup(w, r, "", err, nil)
		return
	}
	seeOther(w, adminGroupsPage+"?deleted=1")
}

func (u *UI) addMember(w http.ResponseWriter, r *http.Request) {
	if fp := parseForm(w, r, maxFormBody); fp != nil {
		u.showGroup(w, r, "", fp, nil)
		return
	}
	name := strings.TrimSpace(r.PostForm.Get("username"))
	keep := func(v *groupView) { v.Member = name }
	us, err := u.auth.UserByName(r.Context(), name)
	if errors.Is(err, auth.ErrNotFound) {
		err = errNoSuchUser
	}
	if err == nil {
		err = u.auth.SetMember(r.Context(), chi.URLParam(r, "id"), us.ID, true)
	}
	if err != nil {
		u.showGroup(w, r, "", err, keep)
		return
	}
	groupSaved(w, r, "added")
}

func (u *UI) removeMember(w http.ResponseWriter, r *http.Request) {
	if err := u.auth.SetMember(r.Context(), chi.URLParam(r, "id"), chi.URLParam(r, "user_id"), false); err != nil {
		u.showGroup(w, r, "", err, nil)
		return
	}
	groupSaved(w, r, "removed")
}

func (u *UI) assignGroupSet(w http.ResponseWriter, r *http.Request) {
	if fp := parseForm(w, r, maxFormBody); fp != nil {
		u.showGroup(w, r, "", fp, nil)
		return
	}
	set := r.PostForm.Get("set_id")
	if set == "" {
		u.showGroup(w, r, "", errNoChoice, nil)
		return
	}
	if err := u.auth.SetAssigned(r.Context(), auth.SubjectGroup, chi.URLParam(r, "id"), set, true); err != nil {
		u.showGroup(w, r, "", err, nil)
		return
	}
	groupSaved(w, r, "assigned")
}

func (u *UI) unassignGroupSet(w http.ResponseWriter, r *http.Request) {
	if err := u.auth.SetAssigned(r.Context(), auth.SubjectGroup, chi.URLParam(r, "id"), chi.URLParam(r, "set_id"), false); err != nil {
		u.showGroup(w, r, "", err, nil)
		return
	}
	groupSaved(w, r, "unassigned")
}
