package ui

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/homecreds"
	"github.com/josegonzalez/tidepool/internal/permissions"
	"github.com/josegonzalez/tidepool/internal/visible"
)

// usersPerPage is how many users the users page lists at a time.
const usersPerPage = 50

// usersView is the users page: one page of users by name.
type usersView struct {
	adminFrame
	Users []userRow
	// Next links the next page, First the first, when there are more.
	Next  string
	First bool
}

// userRow is a user in the list.
type userRow struct {
	ID, Username, DisplayName, Role string
	// Proxy is a proxy-created account, Linked a built-in one linked to
	// a proxy identity.
	Proxy, Linked        bool
	Disabled, MustChange bool
	LastSeen             string
	Created              dateText
}

// userView is a user's page.
type userView struct {
	adminFrame
	ID, Username, DisplayName, Email, Role string
	Proxy, Disabled, MustChange            bool
	UID, GID                               int
	Created                                dateText
	LastSeen                               string
	// VolumesDelete is when a disabled user's data is deleted, and
	// Offboard the offboarding card of their page.
	VolumesDelete dateText
	Offboard      *offboardView
	// HomeDeleting is set while offboarding finishes deleting the
	// user's sync home, which a hold or an enable doesn't stop.
	HomeDeleting bool
	// Self is the admin's own account, whose role and state they can't
	// change.
	Self bool

	// ProxyName is the proxy identity a built-in account is linked to,
	// since ProxyLinked.
	ProxyName   string
	ProxyLinked dateText
	// ProxyLinkedBy is the username of the admin whose invite made the
	// link.
	ProxyLinkedBy string
	// The last link removed: its proxy name, when it was made and when
	// it was removed, and how many SSH keys were added since it was
	// made.
	UnlinkedProxyName string
	UnlinkedLinked    dateText
	ProxyUnlinked     dateText
	KeysSinceLink     int
	// LinkBlock says why no link invite can be made for the account
	// here, or is empty when one can; NewLink is the link of one just
	// made, shown once.
	LinkBlock     string
	NewLink       string
	LinkDays      string
	LinkProxyName string

	Groups []auth.Membership
	// Direct are the sets assigned to the user, Inherited those that
	// reach them through a group, and Assignable the sets that can be
	// assigned to them.
	Direct      []setRef
	Inherited   []auth.AssignedSet
	Assignable  []setRef
	Permissions []summaryRow

	Keys []keyRow

	// HomeCredsOn shows the home credentials (§7.9.6.1), HomeCreds.
	HomeCredsOn bool
	HomeCreds   []homeCredRow

	Tokens       []tokenRow
	ActiveTokens int
	MaxTokens    int
	// TokenBlock says why no token can be made for the user here, or is
	// empty when one can.
	TokenBlock  string
	NewToken    string
	FormID      string
	TokenName   string
	Scope       string
	ExpiresDays string
	Servers     string
}

// homeCredRow is a user's home credential, without its value.
type homeCredRow struct {
	Name      string
	Set       bool
	SetAt     dateText
	SetBy     string
	Templates string
}

// setRef names a permission set.
type setRef struct {
	ID, Name string
	// Config is a set declared in the configuration file.
	Config bool
}

// summaryRow is one line of a permissions summary.
type summaryRow struct{ Label, Value string }

// templateLabel names a template a permission set gives: by name, or
// marked when its template is gone or the name matches none.
func templateLabel(r auth.TemplateRef) string {
	switch {
	case r.ID == permissions.Any:
		return "any template"
	case r.ID == "":
		return r.Name + " (no such template)"
	case r.Name == "":
		return r.ID + " (deleted)"
	}
	return r.Name
}

// permissionSummary describes a document in a line per part, leaving
// out what it doesn't grant; refs name its templates.
func permissionSummary(p permissions.Permissions, refs []auth.TemplateRef) []summaryRow {
	var out []summaryRow
	add := func(label string, values []string) {
		if len(values) > 0 {
			out = append(out, summaryRow{label, strings.Join(values, ", ")})
		}
	}
	tpls := make([]string, len(refs))
	for i, r := range refs {
		tpls[i] = templateLabel(r)
	}
	slices.Sort(tpls)
	add("Templates", tpls)
	add("Grantable sets", p.Grantable)
	add("Server actions", p.Server)
	var rec []string
	for _, r := range []struct{ name, v string }{{"watch", p.Recordings.Watch}, {"search", p.Recordings.Search}, {"export", p.Recordings.Export}} {
		if r.v != "" {
			rec = append(rec, r.name+" "+r.v)
		}
	}
	add("Recordings", rec)
	count := func(label string, n int, one, many string) {
		if n == 1 {
			out = append(out, summaryRow{label, "1 " + one})
		} else if n > 1 {
			out = append(out, summaryRow{label, strconv.Itoa(n) + " " + many})
		}
	}
	count("Host logins", len(p.HostLogins), "rule", "rules")
	count("Request access", len(p.RequestAccess), "rule", "rules")
	count("Approve access", len(p.ApproveAccess), "rule", "rules")
	count("Enroll hosts", len(p.EnrollHosts), "rule", "rules")
	var flags []string
	for _, f := range []struct {
		name string
		on   bool
	}{{"break-glass", p.BreakGlass}, {"port forwarding", p.PortForwarding}, {"agent forwarding", p.AgentForwarding}, {"host shell", p.HostShell}} {
		if f.on {
			flags = append(flags, f.name)
		}
	}
	add("Also", flags)
	return out
}

func (u *UI) usersPage(w http.ResponseWriter, r *http.Request) {
	after := r.URL.Query().Get("after")
	users, err := u.auth.ListUsers(r.Context(), after, usersPerPage+1)
	if err != nil {
		u.failed(w, r, "admin-users", "Users", adminUsersPage, err)
		return
	}
	v := &usersView{adminFrame: u.newFrame(adminUsersPage, "Users"), First: after != ""}
	now := u.auth.Now()
	for i, us := range users {
		if i == usersPerPage {
			v.Next = adminUsersPage + "?after=" + url.QueryEscape(users[i-1].Username)
			break
		}
		v.Users = append(v.Users, userRow{ID: us.ID, Username: us.Username, DisplayName: us.DisplayName, Role: us.Role,
			Proxy: us.Source == auth.SourceProxy, Linked: us.Linked(), Disabled: us.Disabled(), MustChange: us.MustChangePassword,
			LastSeen: ago(us.LastSeenAt, now), Created: dateOf(us.CreatedAt)})
	}
	u.renderAdmin(w, r, http.StatusOK, "admin-users", "Users", v, nil)
}

// userNotices are the notices of the changes that redirect to a user's
// page, by the value of its saved parameter.
var userNotices = map[string]string{
	"role": "The role is saved.",
	"disabled": "The user is disabled: their sessions ended, their API tokens are revoked and their running servers are stopping. " +
		"Their data is deleted at the date below.",
	"enabled":       "The user is enabled again.",
	"offboard_date": "The deletion date is moved. Admins are warned 7 days and 1 day before it.",
	"held":          "The user's data is held: nothing is deleted until the hold is released.",
	"released":      "The hold is released. Nothing is deleted before a day after a fresh warning.",
	"transferred":   "The volumes are transferred. A sync home moves in the background.",
	"assigned":      "The permission set is assigned.",
	"unassigned":    "The permission set is no longer assigned.",
	"revoked":       "The token is revoked. Anything using it is refused from now on.",
	"unlinked": "The account is unlinked: its proxy identity no longer signs into it. The API tokens made through the proxy " +
		"are revoked, it left the groups the proxy put it in, and its proxy event streams ended. Review the SSH keys added while it was linked.",
	"key_removed":      "The SSH key is removed.",
	"home_value_set":   "The home credential is set. Servers get it when they next read their plan.",
	"home_value_unset": "The home credential is unset.",
}

// loadUser reads a user's page, or returns an error.
func (u *UI) loadUser(r *http.Request, id string) (*userView, error) {
	ctx := r.Context()
	us, err := u.auth.GetUser(ctx, id)
	if err != nil {
		return nil, err
	}
	p := principal(r)
	now := u.auth.Now()
	v := &userView{
		adminFrame: u.newFrame(adminUsersPage, us.Username), ID: us.ID, Username: us.Username, DisplayName: us.DisplayName,
		Email: us.Email, Role: us.Role, Proxy: us.Source == auth.SourceProxy, Disabled: us.Disabled(),
		MustChange: us.MustChangePassword, UID: us.UID, GID: us.GID, Created: dateOf(us.CreatedAt),
		LastSeen: ago(us.LastSeenAt, now), Self: us.ID == p.User.ID, MaxTokens: auth.MaxTokensPerUser,
		Scope: auth.ScopeRead, FormID: rand.Text(),
	}
	v.Back = &link{Label: "Users", Href: adminUsersPage}
	v.ProxyName, v.LinkDays = us.ProxyName, strconv.Itoa(int(auth.DefaultInviteTTL/(24*time.Hour)))
	if us.Linked() {
		v.ProxyLinked = dateOf(us.ProxyLinkedAt)
		if by, err := u.auth.GetUser(ctx, us.ProxyLinkedBy); err == nil {
			v.ProxyLinkedBy = by.Username
		}
	}
	if !us.ProxyUnlinkedAt.IsZero() {
		v.UnlinkedProxyName, v.UnlinkedLinked, v.ProxyUnlinked = us.UnlinkedProxyName, dateOf(us.UnlinkedProxyLinkedAt), dateOf(us.ProxyUnlinkedAt)
	}
	switch {
	case p.User.Role != auth.RoleAdmin:
		v.LinkBlock = "Only an admin by stored role can make link invites, not one through the proxy's admin group."
	case us.Disabled():
		v.LinkBlock = "A disabled account can't be linked."
	case us.MustChangePassword:
		v.LinkBlock = "This account has a temporary password. Its owner must change it before it can be linked."
	}
	if us.Disabled() {
		v.VolumesDelete = dateOf(us.VolumesDeleteAfter)
		if err := u.loadOffboard(ctx, v, us); err != nil {
			return nil, err
		}
	}
	if u.vms != nil {
		if v.HomeDeleting, err = u.vms.SyncHomeDeleting(ctx, id); err != nil {
			return nil, err
		}
	}
	access, err := u.auth.UserAccess(ctx, id)
	if err != nil {
		return nil, err
	}
	v.Groups = access.Groups
	direct := map[string]bool{}
	for _, s := range access.Sets {
		if s.Via == auth.SubjectUser {
			direct[s.Set.ID] = true
			v.Direct = append(v.Direct, setRef{ID: s.Set.ID, Name: s.Set.Name, Config: s.Set.Source == auth.SourceConfig})
		} else {
			v.Inherited = append(v.Inherited, s)
		}
	}
	if v.Permissions = permissionSummary(access.Permissions, access.Templates); us.Role == auth.RoleAdmin {
		v.Permissions = []summaryRow{{"Admin", "Admins can do everything, whatever their sets hold."}}
	}
	sets, err := u.auth.ListPermissionSets(ctx)
	if err != nil {
		return nil, err
	}
	for _, s := range sets {
		if !direct[s.ID] && !s.HiddenByConfig {
			v.Assignable = append(v.Assignable, setRef{ID: s.ID, Name: s.Name, Config: s.Source == auth.SourceConfig})
		}
	}
	keys, err := u.auth.ListKeys(ctx, id)
	if err != nil {
		return nil, err
	}
	since, err := u.auth.KeysAddedWhileLinked(ctx, id)
	if err != nil {
		return nil, err
	}
	flagged := map[string]bool{}
	for _, k := range since {
		flagged[k.ID] = true
	}
	v.KeysSinceLink = len(since)
	for _, k := range keys {
		v.Keys = append(v.Keys, keyRow{ID: k.ID, Name: k.Name, Type: keyTypeName(k.Type), Fingerprint: k.Fingerprint,
			Added: dateOf(k.CreatedAt), SinceLink: flagged[k.ID]})
	}
	tokens, err := u.auth.ListTokens(ctx, id)
	if err != nil {
		return nil, err
	}
	for _, t := range tokens {
		row := tokenRow{
			ID: t.ID, Name: t.Name, Prefix: t.Prefix, Scope: t.Scope, Servers: strings.Join(t.Servers, ", "),
			Created: dateOf(t.CreatedAt), Expires: dateOf(t.ExpiresAt), Expired: !t.ExpiresAt.After(now),
			LastUsed: ago(t.LastUsedAt, now), ByAdmin: t.CreatedBy != us.ID,
		}
		row.Soon = !row.Expired && t.ExpiresAt.Sub(now) <= 7*24*time.Hour
		if !row.Expired {
			v.ActiveTokens++
		}
		v.Tokens = append(v.Tokens, row)
	}
	if u.homeCreds != nil {
		tpls, err := u.templates.List(ctx)
		if err != nil {
			return nil, err
		}
		es, err := u.homeCreds.Overview(ctx, id, tpls)
		if err != nil {
			return nil, err
		}
		v.HomeCredsOn = true
		for _, e := range es {
			v.HomeCreds = append(v.HomeCreds, homeCredRow{Name: e.Name, Set: e.Set, SetAt: dateOf(e.SetAt), SetBy: e.SetBy,
				Templates: strings.Join(e.Templates, ", ")})
		}
	}
	switch {
	case v.Self:
		v.TokenBlock = "Make your own tokens on your Account page."
	case p.User.Role != auth.RoleAdmin:
		v.TokenBlock = "Only an admin by stored role can make tokens for other users, not one through the proxy's admin group."
	case us.Disabled():
		v.TokenBlock = "A disabled user can't have tokens."
	case us.MustChangePassword:
		v.TokenBlock = "This user must change their temporary password before they can have a token."
	}
	return v, nil
}

// showUser renders a user's page: with notice when err is nil, and with
// the error otherwise; form, when set, puts the token form's values back.
func (u *UI) showUser(w http.ResponseWriter, r *http.Request, notice, value string, err error, form func(*userView)) {
	id := chi.URLParam(r, "id")
	v, lerr := u.loadUser(r, id)
	if lerr != nil {
		u.failed(w, r, "admin-user", "User", adminUsersPage, lerr)
		return
	}
	v.Notice, v.NewToken = notice, value
	if err != nil && form != nil {
		form(v)
	}
	u.renderAdmin(w, r, http.StatusOK, "admin-user", v.Username, v, err)
}

func (u *UI) userPage(w http.ResponseWriter, r *http.Request) {
	u.showUser(w, r, userNotices[r.URL.Query().Get("saved")], "", nil, nil)
}

// userSaved redirects to the user's page with the notice named saved.
func userSaved(w http.ResponseWriter, r *http.Request, saved string) {
	seeOther(w, adminUsersPage+"/"+url.PathEscape(chi.URLParam(r, "id"))+"?saved="+saved)
}

func (u *UI) setRole(w http.ResponseWriter, r *http.Request) {
	if fp := parseForm(w, r, maxFormBody); fp != nil {
		u.showUser(w, r, "", "", fp, nil)
		return
	}
	role := r.PostForm.Get("role")
	if _, err := u.auth.UpdateUser(r.Context(), principal(r), chi.URLParam(r, "id"), auth.UserChange{Role: &role}); err != nil {
		u.showUser(w, r, "", "", err, nil)
		return
	}
	userSaved(w, r, "role")
}

func (u *UI) setDisabled(w http.ResponseWriter, r *http.Request, disabled bool) {
	if _, err := u.auth.SetDisabled(r.Context(), principal(r), chi.URLParam(r, "id"), disabled); err != nil {
		u.showUser(w, r, "", "", err, nil)
		return
	}
	if disabled {
		userSaved(w, r, "disabled")
	} else {
		userSaved(w, r, "enabled")
	}
}

func (u *UI) disableUser(w http.ResponseWriter, r *http.Request) { u.setDisabled(w, r, true) }

func (u *UI) enableUser(w http.ResponseWriter, r *http.Request) { u.setDisabled(w, r, false) }

func (u *UI) assignUserSet(w http.ResponseWriter, r *http.Request) {
	if fp := parseForm(w, r, maxFormBody); fp != nil {
		u.showUser(w, r, "", "", fp, nil)
		return
	}
	set := r.PostForm.Get("set_id")
	if set == "" {
		u.showUser(w, r, "", "", errNoChoice, nil)
		return
	}
	if err := u.auth.SetAssigned(r.Context(), auth.SubjectUser, chi.URLParam(r, "id"), set, true); err != nil {
		u.showUser(w, r, "", "", err, nil)
		return
	}
	userSaved(w, r, "assigned")
}

func (u *UI) unassignUserSet(w http.ResponseWriter, r *http.Request) {
	if err := u.auth.SetAssigned(r.Context(), auth.SubjectUser, chi.URLParam(r, "id"), chi.URLParam(r, "set_id"), false); err != nil {
		u.showUser(w, r, "", "", err, nil)
		return
	}
	userSaved(w, r, "unassigned")
}

// createUserToken makes a read or vm_control token for another user and
// shows its value once, with a one-time form id as on the account page.
func (u *UI) createUserToken(w http.ResponseWriter, r *http.Request) {
	if fp := parseForm(w, r, accountFormBody); fp != nil {
		u.showUser(w, r, "", "", fp, nil)
		return
	}
	f := r.PostForm
	in := auth.NewToken{Name: f.Get("name"), Scope: f.Get("scope"), Servers: splitServers(f.Get("servers"))}
	keep := func(v *userView) {
		v.TokenName, v.ExpiresDays, v.Servers = in.Name, f.Get("expires_in_days"), f.Get("servers")
		if in.Scope == auth.ScopeVMControl {
			v.Scope = in.Scope
		}
	}
	days, err := strconv.Atoi(strings.TrimSpace(f.Get("expires_in_days")))
	if err != nil || days < 1 || days > 365 {
		u.showUser(w, r, "", "", errExpiryDays, keep)
		return
	}
	formID := f.Get("form_id")
	if formID == "" {
		u.showUser(w, r, "", "", errFormStale, keep)
		return
	}
	p := principal(r)
	key := p.User.ID + "\x00" + formID
	if !u.sent.claim(key, u.clock.Now()) {
		u.showUser(w, r, "", "", errFormSent, nil)
		return
	}
	in.ExpiresAt = u.auth.Now().Add(time.Duration(days) * 24 * time.Hour)
	value, t, err := u.auth.CreateToken(r.Context(), p, chi.URLParam(r, "id"), in)
	if err != nil {
		u.sent.release(key)
		u.showUser(w, r, "", "", err, keep)
		return
	}
	u.showUser(w, r, "Made the token "+visible.Name(t.Name)+".", value, nil, nil)
}

func (u *UI) revokeUserToken(w http.ResponseWriter, r *http.Request) {
	if err := u.auth.RevokeToken(r.Context(), chi.URLParam(r, "id"), chi.URLParam(r, "token_id")); err != nil {
		u.showUser(w, r, "", "", err, nil)
		return
	}
	userSaved(w, r, "revoked")
}

// errBadBase64 is a home credential's value marked base64 that isn't.
var errBadBase64 = errors.New("ui: the value isn't valid base64")

// setHomeCredential sets one of the user's home credentials, from the
// form's text, or its base64 for a binary value.
func (u *UI) setHomeCredential(w http.ResponseWriter, r *http.Request) {
	if fp := parseForm(w, r, homeCredFormBody); fp != nil {
		u.showUser(w, r, "", "", fp, nil)
		return
	}
	f := r.PostForm
	value := []byte(f.Get("value"))
	if f.Get("base64") != "" {
		b, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(f.Get("value")), ""))
		if err != nil {
			u.showUser(w, r, "", "", errBadBase64, nil)
			return
		}
		value = b
	}
	if err := u.homeCreds.Set(r.Context(), chi.URLParam(r, "id"), strings.TrimSpace(f.Get("name")), value); err != nil {
		u.showUser(w, r, "", "", err, nil)
		return
	}
	userSaved(w, r, "home_value_set")
}

// homeCredFormBody caps the home credential form: a value of
// homecreds.MaxValue bytes in base64, with room for the rest.
const homeCredFormBody = homecreds.MaxValue*2 + 4<<10

func (u *UI) unsetHomeCredential(w http.ResponseWriter, r *http.Request) {
	if err := u.homeCreds.Unset(r.Context(), chi.URLParam(r, "id"), chi.URLParam(r, "name")); err != nil {
		u.showUser(w, r, "", "", err, nil)
		return
	}
	userSaved(w, r, "home_value_unset")
}
