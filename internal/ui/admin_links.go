package ui

import (
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/josegonzalez/tidepool/internal/auth"
)

// Linking built-in accounts to auth proxy identities (PRD §7.26.2): a
// link invite is made on the user's page or the invites page for a proxy
// user name, and its link, accepted through the proxy as that name with
// the account's password, links the account to it. The user's page also
// unlinks, and lists and removes the SSH keys added while linked.

// inviteDays reads an invite form's lifetime, from 1 to 30 days.
func inviteDays(f string) (time.Duration, error) {
	days, err := strconv.Atoi(strings.TrimSpace(f))
	if err != nil || days < 1 || days > 30 {
		return 0, errInviteDays
	}
	return time.Duration(days) * 24 * time.Hour, nil
}

// makeLinkInvite makes a link invite for the account with the id and the
// proxy user name, once per form id, returning its link.
func (u *UI) makeLinkInvite(r *http.Request, userID, proxyName string, ttl time.Duration) (string, error) {
	p := principal(r)
	if p.User.Role != auth.RoleAdmin {
		return "", errLinkAdmin
	}
	formID := r.PostForm.Get("form_id")
	if formID == "" {
		return "", errFormStale
	}
	key := p.User.ID + "\x00link\x00" + formID
	if !u.sent.claim(key, u.clock.Now()) {
		return "", errInviteSent
	}
	token, _, err := u.auth.CreateLinkInvite(r, userID, proxyName, ttl)
	if err != nil {
		u.sent.release(key)
		if errors.Is(err, auth.ErrMustChangePassword) {
			err = errLinkMustChange
		}
		return "", err
	}
	return auth.InviteURL(u.cfg(), r, token), nil
}

// createUserLinkInvite makes a link invite on the user's page and shows
// its link once.
func (u *UI) createUserLinkInvite(w http.ResponseWriter, r *http.Request) {
	if fp := parseForm(w, r, maxFormBody); fp != nil {
		u.showUser(w, r, "", "", fp, nil)
		return
	}
	keep := func(v *userView) {
		v.LinkDays, v.LinkProxyName = r.PostForm.Get("expires_in_days"), r.PostForm.Get("proxy_name")
	}
	ttl, err := inviteDays(r.PostForm.Get("expires_in_days"))
	if err != nil {
		u.showUser(w, r, "", "", err, keep)
		return
	}
	link, err := u.makeLinkInvite(r, chi.URLParam(r, "id"), r.PostForm.Get("proxy_name"), ttl)
	if err != nil {
		u.showUser(w, r, "", "", err, keep)
		return
	}
	v, err := u.loadUser(r, chi.URLParam(r, "id"))
	if err != nil {
		u.failed(w, r, "admin-user", "User", adminUsersPage, err)
		return
	}
	v.Notice = "Made a link invite. Send the link to " + v.Username + ": opened through the auth proxy as " +
		strings.TrimSpace(r.PostForm.Get("proxy_name")) + ", with the account's password, it links this account to that proxy identity."
	v.NewLink = link
	u.renderAdmin(w, r, http.StatusOK, "admin-user", v.Username, v, nil)
}

// removeUserKey removes one of the user's SSH keys, as after unlinking
// when whoever held the proxy identity may have added keys.
func (u *UI) removeUserKey(w http.ResponseWriter, r *http.Request) {
	if err := u.auth.DeleteKey(r.Context(), chi.URLParam(r, "id"), chi.URLParam(r, "key_id")); err != nil {
		u.showUser(w, r, "", "", err, nil)
		return
	}
	userSaved(w, r, "key_removed")
}

func (u *UI) unlinkUserProxy(w http.ResponseWriter, r *http.Request) {
	if _, err := u.auth.UnlinkProxy(r.Context(), chi.URLParam(r, "id")); err != nil {
		u.showUser(w, r, "", "", err, nil)
		return
	}
	userSaved(w, r, "unlinked")
}
