package ui

import (
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"strings"

	"github.com/go-chi/chi/v5"

	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/homecreds"
	"github.com/josegonzalez/tidepool/internal/query"
	"github.com/josegonzalez/tidepool/internal/server"
)

// The admin pages (PRD §7.24, §7.26, §7.27, §14.11; ui-layout.md): a
// sidebar with a link per page, and the page's cards beside it. Like the
// account pages, each form posts to a URL that renders a page again
// with a notice or an error, or redirects to one with a notice, so they
// work without JavaScript; with it, htmx swaps only the page's panel
// (#admin-panel). Reading them is admins only, and changing anything
// also takes a browser session (auth.DefaultRules).
const (
	adminPage        = "/admin"
	adminUsersPage   = "/admin/users"
	adminInvitesPage = "/admin/invites"
	adminGroupsPage  = "/admin/groups"
	adminSetsPage    = "/admin/permission-sets"
	adminAuditPage   = "/admin/audit"
)

// adminFormBody caps an admin form; a permission set's document can
// hold long lists.
const adminFormBody = 256 << 10

// adminFrame is what every admin page shows around its cards.
type adminFrame struct {
	// Sidebar is the admin pages' links, with the current one active,
	// and Section the current one's label, which the phone layout's menu
	// button shows.
	Sidebar []link
	Section string
	// Heading is the page's h1; Back, when set, links the list a detail
	// page belongs to.
	Heading string
	Back    *link
	Notice  string
	Error   string
}

func (f *adminFrame) frame() *adminFrame { return f }

// framed is an admin page's data.
type framed interface{ frame() *adminFrame }

// adminSections are the sidebar's links. Templates, the fleet and the
// other admin pages of §7.24 join it with their features.
var adminSections = []link{
	{Label: "Users", Href: adminUsersPage},
	{Label: "Invites", Href: adminInvitesPage},
	{Label: "Groups", Href: adminGroupsPage},
	{Label: "Permission sets", Href: adminSetsPage},
	{Label: "Templates", Href: templatesPage},
	{Label: "Host profiles", Href: profilesPage},
	{Label: "Providers", Href: adminProvidersPage},
	{Label: "Secret stores", Href: adminStoresPage},
	{Label: "Warm pools", Href: adminPoolsPage},
	{Label: "Fleet", Href: adminFleetPage},
	{Label: "Needs attention", Href: adminNeedsPage},
	{Label: "Keys", Href: adminKeysPage},
	{Label: "Audit log", Href: adminAuditPage},
}

// newFrame returns the frame of a page in the section whose link is
// section, with the heading.
func (u *UI) newFrame(section, heading string) adminFrame {
	f := adminFrame{Heading: heading}
	for _, l := range adminSections {
		if (l.Href == adminAuditPage && u.audit == nil) || (l.Href == templatesPage && u.templates == nil) ||
			(l.Href == profilesPage && u.hosts == nil) ||
			(l.Href == adminProvidersPage && u.providers == nil) || (l.Href == adminNeedsPage && u.reconcile == nil) ||
			(l.Href == adminKeysPage && u.keys == nil) || (l.Href == adminStoresPage && u.secrets == nil) ||
			(l.Href == adminFleetPage && (u.quotas == nil || u.vms == nil)) || (l.Href == adminPoolsPage && u.vms == nil) {
			continue
		}
		l.Active = l.Href == section
		if l.Active {
			f.Section = l.Label
		}
		f.Sidebar = append(f.Sidebar, l)
	}
	return f
}

// mountAdmin adds the admin pages' routes.
func (u *UI) mountAdmin(r chi.Router) {
	r.Get(adminPage, func(w http.ResponseWriter, _ *http.Request) { seeOther(w, adminUsersPage) })
	r.Get(adminUsersPage, u.usersPage)
	r.Get(adminUsersPage+"/{id}", u.userPage)
	r.Post(adminUsersPage+"/{id}/role", u.setRole)
	r.Post(adminUsersPage+"/{id}/disable", u.disableUser)
	r.Post(adminUsersPage+"/{id}/enable", u.enableUser)
	r.Post(adminUsersPage+"/{id}/offboarding", u.setOffboardDate)
	r.Post(adminUsersPage+"/{id}/hold", u.holdOffboarding)
	r.Post(adminUsersPage+"/{id}/release", u.releaseOffboarding)
	r.Post(adminUsersPage+"/{id}/transfer", u.transferVolumes)
	r.Post(adminUsersPage+"/{id}/permission-sets", u.assignUserSet)
	r.Post(adminUsersPage+"/{id}/permission-sets/{set_id}/remove", u.unassignUserSet)
	r.Post(adminUsersPage+"/{id}/tokens", u.createUserToken)
	r.Post(adminUsersPage+"/{id}/tokens/{token_id}/revoke", u.revokeUserToken)
	r.Post(adminUsersPage+"/{id}/link-invite", u.createUserLinkInvite)
	r.Post(adminUsersPage+"/{id}/proxy-link/remove", u.unlinkUserProxy)
	r.Post(adminUsersPage+"/{id}/keys/{key_id}/remove", u.removeUserKey)
	if u.homeCreds != nil {
		r.Post(adminUsersPage+"/{id}/home-credentials", u.setHomeCredential)
		r.Post(adminUsersPage+"/{id}/home-credentials/{name}/unset", u.unsetHomeCredential)
	}

	r.Get(adminInvitesPage, u.invitesPage)
	r.Post(adminInvitesPage, u.createInvite)
	r.Post(adminInvitesPage+"/{id}/revoke", u.revokeInvite)

	r.Get(adminGroupsPage, u.groupsPage)
	r.Post(adminGroupsPage, u.createGroup)
	r.Get(adminGroupsPage+"/{id}", u.groupPage)
	r.Post(adminGroupsPage+"/{id}", u.saveGroup)
	r.Post(adminGroupsPage+"/{id}/delete", u.deleteGroup)
	r.Post(adminGroupsPage+"/{id}/members", u.addMember)
	r.Post(adminGroupsPage+"/{id}/members/{user_id}/remove", u.removeMember)
	r.Post(adminGroupsPage+"/{id}/permission-sets", u.assignGroupSet)
	r.Post(adminGroupsPage+"/{id}/permission-sets/{set_id}/remove", u.unassignGroupSet)

	r.Get(adminSetsPage, u.setsPage)
	r.Post(adminSetsPage, u.createSet)
	r.Get(adminSetsPage+"/{id}", u.setPage)
	r.Post(adminSetsPage+"/{id}", u.saveSet)
	r.Post(adminSetsPage+"/{id}/delete", u.deleteSet)
	r.Post(adminSetsPage+"/{id}/assignments", u.assignSet)
	r.Post(adminSetsPage+"/{id}/assignments/{kind}/{subject_id}/remove", u.unassignSet)

	if u.providers != nil {
		r.Get(adminProvidersPage, u.providersPage)
		r.Post(adminProvidersPage, u.createProvider)
		r.Get(adminProvidersPage+"/{id}", u.providerPage)
		r.Post(adminProvidersPage+"/{id}", u.saveProvider)
		r.Post(adminProvidersPage+"/{id}/delete", u.deleteProvider)
	}

	if u.secrets != nil {
		u.mountStores(r)
	}
	if u.reconcile != nil {
		u.mountNeeds(r)
	}
	if u.quotas != nil && u.vms != nil {
		u.mountFleet(r)
	}
	if u.vms != nil {
		u.mountPools(r)
	}
	if u.keys != nil {
		u.mountKeys(r)
	}

	if u.audit != nil {
		r.Get(adminAuditPage, u.auditPage)
	}
}

// mountAdminStreams adds the admin routes that may outlast the request
// timeout: the audit log's purge, which deletes in batches.
func (u *UI) mountAdminStreams(r chi.Router) {
	if u.audit != nil && u.auth != nil {
		r.Post(adminAuditPage+"/purge", u.purgeAudit)
	}
}

// Errors of the admin forms that aren't the service's.
var (
	errNoSuchUser     = errors.New("ui: no user has that username")
	errNoSuchGroup    = errors.New("ui: no such group")
	errNoChoice       = errors.New("ui: nothing was chosen")
	errInviteDays     = &auth.InputError{Field: "expiry", Msg: "must be a whole number of days from 1 to 30"}
	errInviteSent     = errors.New("ui: the invite form was already sent")
	errInviteAdmin    = errors.New("ui: only a stored admin can invite admins")
	errLinkAdmin      = errors.New("ui: only a stored admin can make link invites")
	errLinkMustChange = errors.New("ui: the account has a temporary password")
	errPurgeConfirm   = errors.New("ui: the purge wasn't confirmed")
	errPurgeExpected  = errors.New("ui: the purge has no count")
)

// adminError turns an error of an admin form into its status and
// message, or 0 for one the page can't explain.
func adminError(err error) (int, string) {
	if status, msg := providerError(err); status != 0 {
		return status, msg
	}
	if status, msg := secretError(err); status != 0 {
		return status, msg
	}
	if status, msg := needsError(err); status != 0 {
		return status, msg
	}
	if status, msg := pkiError(err); status != 0 {
		return status, msg
	}
	if status, msg := quotaError(err); status != 0 {
		return status, msg
	}
	if status, msg := offboardError(err); status != 0 {
		return status, msg
	}
	if ie, ok := errors.AsType[*homecreds.InputError](err); ok {
		return http.StatusBadRequest, "The credential's " + ie.Field + " " + ie.Msg + "."
	}
	switch {
	case errors.Is(err, errBadBase64):
		return http.StatusBadRequest, "The value is marked base64 but isn't valid base64."
	case errors.Is(err, homecreds.ErrNotSet):
		return http.StatusNotFound, "The user has no home credential of that name."
	case errors.Is(err, auth.ErrSelf):
		return http.StatusConflict, "You can't change your own role or disable yourself. Ask another admin."
	case errors.Is(err, auth.ErrLastAdmin):
		return http.StatusConflict, "This is the last enabled admin. Make someone else an admin first."
	case errors.Is(err, auth.ErrNameTaken):
		return http.StatusConflict, "That name is taken. Names are unique without regard to case, and include the permission sets in the configuration file."
	case errors.Is(err, auth.ErrProxyGroupTaken):
		return http.StatusConflict, "Another group is linked to that proxy group. A proxy group links to one group only."
	case errors.Is(err, auth.ErrConfigManaged):
		return http.StatusConflict, "This permission set is managed in the configuration file; change it there. A set the file hides can only be deleted, and its declared set assigned instead."
	case errors.Is(err, auth.ErrMustChangePassword):
		return http.StatusConflict, "This user must change their temporary password before they can have a token."
	case errors.Is(err, auth.ErrAdminScopeForOthers):
		return http.StatusBadRequest, "Tokens for other users can have the read or vm_control scope, not admin."
	case errors.Is(err, auth.ErrForbidden):
		return http.StatusForbidden, "Only an admin by stored role can make tokens for other users, not one through the proxy's admin group."
	case errors.Is(err, auth.ErrTooManyTokens):
		return http.StatusConflict, "This user has " + strconv.Itoa(auth.MaxTokensPerUser) + " tokens, the most allowed. Revoke one first."
	case errors.Is(err, auth.ErrNotFound):
		return http.StatusNotFound, "That no longer exists: it was deleted, revoked or used already. Reload the page."
	case errors.Is(err, errNoSuchUser):
		return http.StatusNotFound, "No user has that username."
	case errors.Is(err, errNoSuchGroup):
		return http.StatusNotFound, "That group no longer exists. Reload the page."
	case errors.Is(err, errNoChoice):
		return http.StatusBadRequest, "Choose one first."
	case errors.Is(err, errInviteAdmin):
		return http.StatusForbidden, "Only an admin by stored role can invite admins: an admin invite from one through the proxy's admin group would never work."
	case errors.Is(err, errLinkAdmin):
		return http.StatusForbidden, "Only an admin by stored role can make link invites: a link invite from one through the proxy's admin group would never work."
	case errors.Is(err, auth.ErrAlreadyLinked):
		return http.StatusConflict, "This account is already linked to a proxy identity. Unlink it first to link another."
	case errors.Is(err, errLinkMustChange):
		return http.StatusConflict, "This account has a temporary password. Its owner must change it before it can be linked."
	case errors.Is(err, auth.ErrProxyNameTaken):
		return http.StatusConflict, "That proxy name already signs into another account: it is linked to one, or another account's username."
	case errors.Is(err, auth.ErrNotLinked):
		return http.StatusConflict, "This account isn't linked to a proxy identity. Reload the page."
	case errors.Is(err, errInviteSent):
		return http.StatusConflict, "This form was already sent, and its invite was made then. A link is shown only once: if you didn't copy it, revoke the invite and make another."
	case errors.Is(err, errPurgeConfirm):
		return http.StatusBadRequest, `Type "purge" to confirm.`
	case errors.Is(err, errPurgeExpected):
		return http.StatusBadRequest, "Count the matching entries first."
	}
	if pe, ok := errors.AsType[*query.ParseError](err); ok {
		return http.StatusBadRequest, fmt.Sprintf("The query is invalid at column %d: %s.", pe.Col, pe.Msg)
	}
	if fe, ok := errors.AsType[*audit.FilterError](err); ok {
		return http.StatusBadRequest, strings.ToUpper(fe.Msg[:1]) + fe.Msg[1:] + "."
	}
	if cc, ok := errors.AsType[*audit.CountChangedError](err); ok {
		return http.StatusConflict, fmt.Sprintf("%d entries match now, not %d. Count them again before purging.", cc.Matched, cc.Expected)
	}
	if pe, ok := errors.AsType[*audit.PurgeError](err); ok {
		return http.StatusInternalServerError, fmt.Sprintf("The purge stopped after deleting %d entries; the request ID names the failure in the server log.", pe.Deleted)
	}
	return accountError(err)
}

// renderAdmin writes an admin page with status, after a form's err when
// it isn't nil.
func (u *UI) renderAdmin(w http.ResponseWriter, r *http.Request, status int, page, title string, v framed, err error) {
	u.renderAdminPage(w, r, status, page, page, title, v, err)
}

// renderAdminPage is renderAdmin with the template apart from the page
// the log names.
func (u *UI) renderAdminPage(w http.ResponseWriter, r *http.Request, status int, tmpl, page, title string, v framed, err error) {
	f := v.frame()
	if err != nil {
		var msg string
		if status, msg = adminError(err); status == 0 || status == http.StatusInternalServerError {
			u.logger.Error("ui: an admin form failed", slog.String("page", page), slog.String("error", err.Error()),
				slog.String("request_id", server.RequestID(r.Context())))
		}
		if status == 0 {
			status, msg = http.StatusInternalServerError, "Something went wrong. Try again; the request ID names the problem in the server log."
		}
		f.Error, f.Notice = msg, ""
	}
	u.renderStatus(w, r, status, tmpl, pageData{Title: title, Nav: nav("Admin"), Page: v})
}

// failed renders a page of section with only its frame and an error, for
// a page whose data couldn't be read; page names it in the log.
func (u *UI) failed(w http.ResponseWriter, r *http.Request, page, title, section string, err error) {
	f := u.newFrame(section, title)
	if f.Section != title {
		// A detail page links back to its list.
		f.Back = &link{Label: f.Section, Href: section}
	}
	u.renderAdminPage(w, r, 0, "admin-error", page, title, &f, err)
}

// splitNames reads a field of names separated by commas or newlines,
// trimming the spaces around each: a name can hold a space.
func splitNames(s string) []string {
	var out []string
	for part := range strings.FieldsFuncSeq(s, func(r rune) bool { return r == ',' || r == '\n' || r == '\r' }) {
		if part = strings.TrimSpace(part); part != "" {
			out = append(out, part)
		}
	}
	return out
}
