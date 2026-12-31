package ui

import (
	"crypto/rand"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/loginshell"
	"github.com/josegonzalez/tidepool/internal/server"
	"github.com/josegonzalez/tidepool/internal/visible"
)

// The account pages (PRD §7.24, §7.26.2, §7.26.3; ui-layout.md): an
// Account heading with a tab per page. Each form posts to its page, which
// renders the page again with a notice or an error, so they work without
// JavaScript; with it, htmx swaps only the page's panel (#account-panel).
const (
	accountPage = "/account"
	keysPage    = "/account/keys"
	tokensPage  = "/account/tokens"
)

// accountView is what the account pages show.
type accountView struct {
	Tabs   []link
	Notice string
	Error  string

	// Profile.
	Username    string
	DisplayName string
	Email       string
	Role        string
	// HomeExcludes are the user's own exclude patterns for their sync
	// home and home snapshots (§7.9.5), one a line.
	HomeExcludes string
	// LoginShell is the user's chosen login shell (§7.9.2), "" for the
	// default, LoginShells the shells the configuration offers, and
	// RetiredShell the one they chose that it no longer offers, whose
	// servers use the default.
	LoginShell   string
	LoginShells  []string
	RetiredShell string
	// SyncHome says the user has a sync home to snapshot (§7.29).
	SyncHome bool
	// Proxy is a user signed in through the auth proxy, and GroupAdmin
	// one the proxy's admin group makes an admin.
	Proxy      bool
	GroupAdmin bool
	// LinkedProxyName is the proxy identity the built-in account is
	// linked to, since LinkedAt, by an invite from LinkedBy.
	LinkedProxyName string
	LinkedAt        dateText
	LinkedBy        string

	// SSH keys, and the add form's values after an error.
	Keys    []keyRow
	KeyText string
	KeyName string
	MaxKeys int

	// API tokens, the value of a token just made, and the create form's
	// values after an error.
	Tokens       []tokenRow
	ActiveTokens int
	MaxTokens    int
	NewToken     string
	// AdminScope offers the admin scope: only to a user whose stored
	// role is admin.
	AdminScope bool
	// FormID is the token form's one-time id.
	FormID      string
	TokenName   string
	Scope       string
	ExpiresDays string
	Servers     string
}

// keyRow is one SSH key in the list.
type keyRow struct {
	ID, Name, Type, Fingerprint string
	Added                       dateText
	// SinceLink is a key added since the account's last removed link
	// to a proxy identity was made (admin user page).
	SinceLink bool
}

// tokenRow is one API token in the list.
type tokenRow struct {
	ID, Name, Prefix, Scope string
	Servers                 string
	Created, Expires        dateText
	// Expired tokens stay listed until the hourly cleanup; Soon is
	// within a week of expiring.
	Expired, Soon bool
	LastUsed      string
	// ByAdmin is a token an admin made for the user.
	ByAdmin bool
}

// dateText is a time as the pages show it: the day in UTC, and the
// instant for the datetime attribute.
type dateText struct{ Text, ISO string }

func dateOf(t time.Time) dateText {
	t = t.UTC()
	return dateText{Text: t.Format("Jan 2, 2006"), ISO: t.Format(time.RFC3339)}
}

// keyTypes names the key types users may register.
var keyTypes = map[string]string{
	"ssh-ed25519":                        "Ed25519",
	"sk-ssh-ed25519@openssh.com":         "Ed25519 security key",
	"ecdsa-sha2-nistp256":                "ECDSA P-256",
	"ecdsa-sha2-nistp384":                "ECDSA P-384",
	"ecdsa-sha2-nistp521":                "ECDSA P-521",
	"sk-ecdsa-sha2-nistp256@openssh.com": "ECDSA security key",
	"ssh-rsa":                            "RSA",
}

func keyTypeName(t string) string {
	if n, ok := keyTypes[t]; ok {
		return n
	}
	return t
}

// ago says how long before now t was, for a token's last use.
func ago(t, now time.Time) string {
	if t.IsZero() {
		return "never"
	}
	d := now.Sub(t)
	switch {
	case d < time.Minute:
		return "just now"
	case d < time.Hour:
		return strconv.Itoa(int(d/time.Minute)) + "m ago"
	case d < 24*time.Hour:
		return strconv.Itoa(int(d/time.Hour)) + "h ago"
	case d < 30*24*time.Hour:
		return strconv.Itoa(int(d/(24*time.Hour))) + "d ago"
	}
	return dateOf(t).Text
}

// accountTabs are the account pages' tabs. Proxy users have no Tidepool
// password, so they get no Password tab, and Home files needs the home
// files service.
func (u *UI) accountTabs(p *auth.Principal, active string) []link {
	tabs := []link{
		{Label: "Profile", Href: accountPage},
		{Label: "SSH keys", Href: keysPage},
		{Label: "API tokens", Href: tokensPage},
	}
	if u.homes != nil {
		tabs = append(tabs, link{Label: "Home files", Href: homeFilesPath})
	}
	if u.secrets != nil {
		tabs = append(tabs, link{Label: "Secrets", Href: secretsPath})
	}
	if u.dotfiles != nil {
		tabs = append(tabs, link{Label: "Dotfiles", Href: dotfilesPath})
	}
	if p.Method != auth.MethodProxy {
		tabs = append(tabs, link{Label: "Password", Href: auth.PasswordPage})
	}
	for i := range tabs {
		tabs[i].Active = tabs[i].Href == active
	}
	return tabs
}

// accountError turns an error of an account form into its status and
// message, or 0 for one the page can't explain.
func accountError(err error) (int, string) {
	switch {
	case errors.Is(err, auth.ErrKeyExists):
		return http.StatusConflict, "That key is already registered, to you or to someone else. Each key belongs to one user."
	case errors.Is(err, auth.ErrTooManyKeys):
		return http.StatusConflict, "You have " + strconv.Itoa(auth.MaxKeysPerUser) + " keys, the most allowed. Delete one first."
	case errors.Is(err, auth.ErrTooManyTokens):
		return http.StatusConflict, "You have " + strconv.Itoa(auth.MaxTokensPerUser) + " tokens, the most allowed. Revoke one first."
	case errors.Is(err, auth.ErrAdminScope):
		return http.StatusForbidden, "Only admins can have admin tokens."
	case errors.Is(err, errFormSent):
		return http.StatusConflict, "This form was already sent, and its token was made then. A token's value is shown only once: if you didn't copy it, revoke the token and make another."
	case errors.Is(err, errFormStale):
		return http.StatusBadRequest, "This form is out of date. Fill it in again."
	case errors.Is(err, errKeyGone):
		return http.StatusNotFound, "That key was already deleted."
	case errors.Is(err, errTokenGone):
		return http.StatusNotFound, "That token was already revoked, or has expired and been removed."
	}
	if fp, ok := errors.AsType[*formProblem](err); ok {
		return fp.status, fp.msg
	}
	return formError(err)
}

// renderAccount writes an account page with status, after a form's err
// when it isn't nil.
func (u *UI) renderAccount(w http.ResponseWriter, r *http.Request, status int, page, title string, v *accountView, err error) {
	if err != nil {
		var msg string
		if status, msg = accountError(err); status == 0 {
			u.logger.Error("ui: an account form failed", slog.String("page", page), slog.String("error", err.Error()),
				slog.String("request_id", server.RequestID(r.Context())))
			status, msg = http.StatusInternalServerError, "Something went wrong. Try again; the request ID names the problem in the server log."
		}
		v.Error, v.Notice = msg, ""
	}
	u.renderStatus(w, r, status, page, pageData{Title: title, Nav: nav(""), Page: v})
}

// principal is the request's principal; the account routes need one.
func principal(r *http.Request) *auth.Principal { return auth.FromContext(r.Context()) }

func (u *UI) profileView(r *http.Request) *accountView {
	p := principal(r)
	v := &accountView{
		Tabs: u.accountTabs(p, accountPage), Username: p.User.Username, DisplayName: p.User.DisplayName,
		Email: p.User.Email, Role: p.Role, Proxy: p.Method == auth.MethodProxy, GroupAdmin: p.GroupAdmin,
		HomeExcludes: strings.Join(p.User.HomeExcludes, "\n"),
	}
	v.LoginShells = slices.Clone(u.cfg().Users.LoginShells)
	v.setLoginShell(p.User.LoginShell, p.User.LoginShell)
	if u.vms != nil {
		v.SyncHome, _ = u.vms.HasSyncHome(r.Context(), p.User.ID)
	}
	if p.User.Linked() {
		v.LinkedProxyName, v.LinkedAt = p.User.ProxyName, dateOf(p.User.ProxyLinkedAt)
		if by, err := u.auth.GetUser(r.Context(), p.User.ProxyLinkedBy); err == nil {
			v.LinkedBy = by.Username
		}
	}
	return v
}

// setLoginShell shows the login shell name, or the default for one the
// configuration doesn't offer, with a hint when it is the user's stored
// shell.
func (v *accountView) setLoginShell(name, stored string) {
	v.LoginShell, v.RetiredShell = name, ""
	if !loginshell.Offered(name, v.LoginShells) {
		v.LoginShell = ""
		if name == stored {
			v.RetiredShell = name
		}
	}
}

func (u *UI) profilePage(w http.ResponseWriter, r *http.Request) {
	u.renderAccount(w, r, http.StatusOK, "account", "Profile", u.profileView(r), nil)
}

func (u *UI) saveProfile(w http.ResponseWriter, r *http.Request) {
	if fp := parseForm(w, r, accountFormBody); fp != nil {
		u.renderAccount(w, r, 0, "account", "Profile", u.profileView(r), fp)
		return
	}
	p := principal(r)
	name := strings.TrimSpace(r.PostForm.Get("display_name"))
	email := strings.TrimSpace(r.PostForm.Get("email"))
	excludesText := r.PostForm.Get("home_excludes")
	excludes := excludeLines(excludesText)
	shell := r.PostForm.Get("login_shell")
	user, err := u.auth.UpdateProfile(r.Context(), p.User.ID, auth.Profile{DisplayName: &name, Email: &email, HomeExcludes: &excludes,
		LoginShell: &shell})
	if err != nil {
		v := u.profileView(r)
		v.DisplayName, v.Email, v.HomeExcludes = name, email, excludesText
		u.renderAccount(w, r, 0, "account", "Profile", v, err)
		return
	}
	// The account menu shows the new name at once.
	changed := *p
	changed.User = user
	r = r.WithContext(auth.WithPrincipal(r.Context(), &changed))
	v := u.profileView(r)
	v.Notice = "Your profile is saved."
	u.renderAccount(w, r, http.StatusOK, "account", "Profile", v, nil)
}

// excludeLines are the patterns of a home excludes text area, one a
// line, without blank lines.
func excludeLines(text string) []string {
	out := []string{}
	for line := range strings.Lines(text) {
		if line = strings.TrimSpace(line); line != "" {
			out = append(out, line)
		}
	}
	return out
}

// keysView lists the user's keys, or returns an error.
func (u *UI) keysView(r *http.Request) (*accountView, error) {
	p := principal(r)
	keys, err := u.auth.ListKeys(r.Context(), p.User.ID)
	if err != nil {
		return nil, err
	}
	v := &accountView{Tabs: u.accountTabs(p, keysPage), MaxKeys: auth.MaxKeysPerUser, Keys: make([]keyRow, len(keys))}
	for i, k := range keys {
		v.Keys[i] = keyRow{ID: k.ID, Name: k.Name, Type: keyTypeName(k.Type), Fingerprint: k.Fingerprint, Added: dateOf(k.CreatedAt)}
	}
	return v, nil
}

// showKeys renders the keys page after a change: with notice when err is
// nil, and with the error and the form's values otherwise.
func (u *UI) showKeys(w http.ResponseWriter, r *http.Request, notice string, err error, form func(*accountView)) {
	v, lerr := u.keysView(r)
	if lerr != nil {
		u.renderAccount(w, r, 0, "account-keys", "SSH keys", &accountView{Tabs: u.accountTabs(principal(r), keysPage)}, lerr)
		return
	}
	v.Notice = notice
	if err != nil && form != nil {
		form(v)
	}
	u.renderAccount(w, r, http.StatusOK, "account-keys", "SSH keys", v, err)
}

// fingerprintRE matches a SHA256 key fingerprint, which the keys page
// takes from its query to say which key was added.
var fingerprintRE = regexp.MustCompile(`^SHA256:[A-Za-z0-9+/]{43}$`)

// keysPage shows the keys, with the notice of the change that redirected
// here, if any.
func (u *UI) keysPage(w http.ResponseWriter, r *http.Request) {
	q, notice := r.URL.Query(), ""
	switch {
	case fingerprintRE.MatchString(q.Get("added")):
		notice = "Added the key " + q.Get("added") + "."
	case q.Get("deleted") != "":
		notice = "The key is deleted."
	}
	u.showKeys(w, r, notice, nil, nil)
}

// A change that works redirects to its page with a notice in the query,
// so reloading the page doesn't send the form again.

func (u *UI) addKey(w http.ResponseWriter, r *http.Request) {
	if fp := parseForm(w, r, accountFormBody); fp != nil {
		u.showKeys(w, r, "", fp, nil)
		return
	}
	text, name := r.PostForm.Get("public_key"), r.PostForm.Get("name")
	k, err := u.auth.AddKey(r.Context(), principal(r).User.ID, text, name)
	if err != nil {
		u.showKeys(w, r, "", err, func(v *accountView) { v.KeyText, v.KeyName = text, name })
		return
	}
	seeOther(w, keysPage+"?added="+url.QueryEscape(k.Fingerprint))
}

func (u *UI) deleteKey(w http.ResponseWriter, r *http.Request) {
	err := u.auth.DeleteKey(r.Context(), principal(r).User.ID, chi.URLParam(r, "id"))
	if errors.Is(err, auth.ErrNotFound) {
		err = errKeyGone
	}
	if err != nil {
		u.showKeys(w, r, "", err, nil)
		return
	}
	seeOther(w, keysPage+"?deleted=1")
}

// errKeyGone and errTokenGone are a delete of something that isn't
// there, such as a second click.
var (
	errKeyGone   = errors.New("ui: the key is gone")
	errTokenGone = errors.New("ui: the token is gone")
	// errFormSent is a token form sent again, such as by reloading the
	// page it answered; errFormStale is one without its form id.
	errFormSent  = errors.New("ui: the form was already sent")
	errFormStale = errors.New("ui: the form has no id")
)

// tokensView lists the user's tokens, or returns an error.
func (u *UI) tokensView(r *http.Request) (*accountView, error) {
	p := principal(r)
	tokens, err := u.auth.ListTokens(r.Context(), p.User.ID)
	if err != nil {
		return nil, err
	}
	now := u.auth.Now()
	v := &accountView{
		Tabs: u.accountTabs(p, tokensPage), MaxTokens: auth.MaxTokensPerUser, Scope: auth.ScopeRead,
		AdminScope: p.User.Role == auth.RoleAdmin, Tokens: make([]tokenRow, len(tokens)), FormID: rand.Text(),
	}
	for i, t := range tokens {
		row := tokenRow{
			ID: t.ID, Name: t.Name, Prefix: t.Prefix, Scope: t.Scope, Servers: strings.Join(t.Servers, ", "),
			Created: dateOf(t.CreatedAt), Expires: dateOf(t.ExpiresAt), Expired: !t.ExpiresAt.After(now),
			LastUsed: ago(t.LastUsedAt, now), ByAdmin: t.CreatedBy != p.User.ID,
		}
		row.Soon = !row.Expired && t.ExpiresAt.Sub(now) <= 7*24*time.Hour
		if !row.Expired {
			v.ActiveTokens++
		}
		v.Tokens[i] = row
	}
	return v, nil
}

// showTokens is showKeys for the tokens page.
func (u *UI) showTokens(w http.ResponseWriter, r *http.Request, notice, value string, err error, form func(*accountView)) {
	v, lerr := u.tokensView(r)
	if lerr != nil {
		u.renderAccount(w, r, 0, "account-tokens", "API tokens", &accountView{Tabs: u.accountTabs(principal(r), tokensPage)}, lerr)
		return
	}
	v.Notice, v.NewToken = notice, value
	if err != nil && form != nil {
		form(v)
	}
	u.renderAccount(w, r, http.StatusOK, "account-tokens", "API tokens", v, err)
}

// tokensPage shows the tokens, with the notice of a revoke that
// redirected here, if any.
func (u *UI) tokensPage(w http.ResponseWriter, r *http.Request) {
	notice := ""
	if r.URL.Query().Get("revoked") != "" {
		notice = "The token is revoked. Anything using it is refused from now on."
	}
	u.showTokens(w, r, notice, "", nil, nil)
}

// errExpiryDays is an expiry that isn't a whole number of days in range.
var errExpiryDays = &auth.InputError{Field: "expiry", Msg: "must be a whole number of days from 1 to 365"}

// splitServers reads the servers field: ids separated by commas or
// whitespace.
func splitServers(s string) []string {
	return strings.FieldsFunc(s, func(c rune) bool { return c == ',' || c == ' ' || c == '\t' || c == '\n' || c == '\r' })
}

// createToken makes a token and shows its value, which can't be
// redirected to. Each form carries a one-time id instead, so sending it
// again (reloading the answer) can't make a second token unnoticed.
func (u *UI) createToken(w http.ResponseWriter, r *http.Request) {
	if fp := parseForm(w, r, accountFormBody); fp != nil {
		u.showTokens(w, r, "", "", fp, nil)
		return
	}
	f := r.PostForm
	in := auth.NewToken{Name: f.Get("name"), Scope: f.Get("scope"), Servers: splitServers(f.Get("servers"))}
	keep := func(v *accountView) {
		v.TokenName, v.ExpiresDays, v.Servers = in.Name, f.Get("expires_in_days"), f.Get("servers")
		// A scope this page doesn't offer, such as admin from a page
		// shown before a demotion, falls back to read.
		if in.Scope == auth.ScopeVMControl || (in.Scope == auth.ScopeAdmin && v.AdminScope) {
			v.Scope = in.Scope
		}
	}
	days, err := strconv.Atoi(strings.TrimSpace(f.Get("expires_in_days")))
	if err != nil || days < 1 || days > 365 {
		u.showTokens(w, r, "", "", errExpiryDays, keep)
		return
	}
	p := principal(r)
	formID := f.Get("form_id")
	if formID == "" {
		u.showTokens(w, r, "", "", errFormStale, keep)
		return
	}
	key := p.User.ID + "\x00" + formID
	if !u.sent.claim(key, u.clock.Now()) {
		u.showTokens(w, r, "", "", errFormSent, nil)
		return
	}
	in.ExpiresAt = u.auth.Now().Add(time.Duration(days) * 24 * time.Hour)
	value, t, err := u.auth.CreateToken(r.Context(), p, p.User.ID, in)
	if err != nil {
		u.sent.release(key)
		u.showTokens(w, r, "", "", err, keep)
		return
	}
	u.showTokens(w, r, "Made the token "+visible.Name(t.Name)+".", value, nil, nil)
}

func (u *UI) revokeToken(w http.ResponseWriter, r *http.Request) {
	err := u.auth.RevokeToken(r.Context(), principal(r).User.ID, chi.URLParam(r, "id"))
	if errors.Is(err, auth.ErrNotFound) {
		err = errTokenGone
	}
	if err != nil {
		u.showTokens(w, r, "", "", err, nil)
		return
	}
	seeOther(w, tokensPage+"?revoked=1")
}

// sentForms remembers the token forms already sent, by user and form id,
// for a day.
type sentForms struct {
	mu sync.Mutex
	m  map[string]time.Time
}

// sentFormsKept is how long a sent form's id is remembered, and
// sentFormsPrune how many ids trigger dropping the old ones.
const (
	sentFormsKept  = 24 * time.Hour
	sentFormsPrune = 1000
)

// claim records the key and reports whether it was new.
func (sf *sentForms) claim(key string, now time.Time) bool {
	sf.mu.Lock()
	defer sf.mu.Unlock()
	if sf.m == nil {
		sf.m = map[string]time.Time{}
	}
	if len(sf.m) >= sentFormsPrune {
		for k, at := range sf.m {
			if now.Sub(at) > sentFormsKept {
				delete(sf.m, k)
			}
		}
	}
	if _, ok := sf.m[key]; ok {
		return false
	}
	sf.m[key] = now
	return true
}

// release forgets a key whose form failed, so it can be sent again.
func (sf *sentForms) release(key string) {
	sf.mu.Lock()
	defer sf.mu.Unlock()
	delete(sf.m, key)
}
