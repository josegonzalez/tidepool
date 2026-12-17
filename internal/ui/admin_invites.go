package ui

import (
	"crypto/rand"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/josegonzalez/tidepool/internal/auth"
)

// invitesView is the invites page: the invite form, the link of an
// invite just made, and the pending invites.
type invitesView struct {
	adminFrame
	Invites []inviteRow
	// NewLink is the link of the invite just made, shown once.
	NewLink string
	NewRole string
	FormID  string
	Role    string
	Days    string
	// NoAdmin is set for an admin through the proxy's admin group,
	// whose admin invites would never work.
	NoAdmin bool
}

// inviteRow is a pending invite.
type inviteRow struct {
	ID, Role, By     string
	Created, Expires dateText
	// Usable is false when the inviter is disabled or no longer an
	// admin.
	Usable bool
}

func (u *UI) loadInvites(r *http.Request) (*invitesView, error) {
	invites, err := u.auth.ListInvites(r.Context())
	if err != nil {
		return nil, err
	}
	v := &invitesView{adminFrame: u.newFrame(adminInvitesPage, "Invites"), FormID: rand.Text(), Role: auth.RoleDeveloper,
		Days: strconv.Itoa(int(auth.DefaultInviteTTL / (24 * time.Hour))), NoAdmin: principal(r).User.Role != auth.RoleAdmin}
	for _, inv := range invites {
		v.Invites = append(v.Invites, inviteRow{ID: inv.ID, Role: inv.Role, By: inv.CreatedByName, Created: dateOf(inv.CreatedAt),
			Expires: dateOf(inv.ExpiresAt), Usable: inv.Usable})
	}
	return v, nil
}

// showInvites renders the invites page after a change.
func (u *UI) showInvites(w http.ResponseWriter, r *http.Request, notice string, err error, form func(*invitesView)) {
	v, lerr := u.loadInvites(r)
	if lerr != nil {
		u.failed(w, r, "admin-invites", "Invites", adminInvitesPage, lerr)
		return
	}
	v.Notice = notice
	if form != nil {
		form(v)
	}
	u.renderAdmin(w, r, http.StatusOK, "admin-invites", "Invites", v, err)
}

func (u *UI) invitesPage(w http.ResponseWriter, r *http.Request) {
	notice := ""
	if r.URL.Query().Get("revoked") != "" {
		notice = "The invite is revoked; its link no longer works."
	}
	u.showInvites(w, r, notice, nil, nil)
}

// createInvite makes an invite and shows its link once. Like the token
// forms, each form carries a one-time id, so sending it again can't make
// a second invite unnoticed.
func (u *UI) createInvite(w http.ResponseWriter, r *http.Request) {
	if fp := parseForm(w, r, maxFormBody); fp != nil {
		u.showInvites(w, r, "", fp, nil)
		return
	}
	f := r.PostForm
	role := f.Get("role")
	keep := func(v *invitesView) {
		v.Days = f.Get("expires_in_days")
		if role == auth.RoleAdmin {
			v.Role = role
		}
	}
	if role == auth.RoleAdmin && principal(r).User.Role != auth.RoleAdmin {
		u.showInvites(w, r, "", errInviteAdmin, nil)
		return
	}
	days, err := strconv.Atoi(strings.TrimSpace(f.Get("expires_in_days")))
	if err != nil || days < 1 || days > 30 {
		u.showInvites(w, r, "", errInviteDays, keep)
		return
	}
	formID := f.Get("form_id")
	if formID == "" {
		u.showInvites(w, r, "", errFormStale, keep)
		return
	}
	key := principal(r).User.ID + "\x00invite\x00" + formID
	if !u.sent.claim(key, u.clock.Now()) {
		u.showInvites(w, r, "", errInviteSent, nil)
		return
	}
	token, inv, err := u.auth.CreateInvite(r, role, time.Duration(days)*24*time.Hour)
	if err != nil {
		u.sent.release(key)
		u.showInvites(w, r, "", err, keep)
		return
	}
	link := auth.InviteURL(u.cfg(), r, token)
	u.showInvites(w, r, "Made an invite for the "+inv.Role+" role. Send the link to the person you're inviting.", nil, func(v *invitesView) {
		v.NewLink, v.NewRole = link, inv.Role
	})
}

func (u *UI) revokeInvite(w http.ResponseWriter, r *http.Request) {
	if err := u.auth.RevokeInvite(r.Context(), chi.URLParam(r, "id")); err != nil {
		u.showInvites(w, r, "", err, nil)
		return
	}
	seeOther(w, adminInvitesPage+"?revoked=1")
}
