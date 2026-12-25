package ui

import (
	"errors"
	"log/slog"
	"mime"
	"net/http"
	"strconv"

	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/server"
)

// invitePage is where an invite link lands, with the token in the query.
const invitePage = "/invite"

// maxFormBody caps the sign-in and invite forms, and accountFormBody the
// account forms, whose SSH key may be up to auth.MaxPublicKeyBytes before
// it is URL-encoded.
const (
	maxFormBody     = 8 << 10
	accountFormBody = 32 << 10
)

// formProblem is a form post that couldn't be read.
type formProblem struct {
	status int
	msg    string
}

func (fp *formProblem) Error() string { return "ui: " + fp.msg }

// parseForm parses a form post, which must be sent as
// application/x-www-form-urlencoded and be at most limit bytes, with a
// read deadline. It returns the problem when it can't, and nil otherwise.
func parseForm(w http.ResponseWriter, r *http.Request, limit int64) *formProblem {
	if mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || mt != "application/x-www-form-urlencoded" {
		return &formProblem{http.StatusUnsupportedMediaType, "The form must be sent as application/x-www-form-urlencoded."}
	}
	server.LimitBody(w, r, limit)
	if err := r.ParseForm(); err != nil {
		if _, ok := errors.AsType[*http.MaxBytesError](err); ok {
			return &formProblem{http.StatusRequestEntityTooLarge, "The form is too large."}
		}
		return &formProblem{http.StatusBadRequest, "The form could not be read."}
	}
	return nil
}

// readForm is parseForm for the sign-in and invite forms: it answers the
// problem as plain text and returns false when there is one.
func readForm(w http.ResponseWriter, r *http.Request) bool {
	if fp := parseForm(w, r, maxFormBody); fp != nil {
		http.Error(w, fp.msg, fp.status)
		return false
	}
	return true
}

// formError turns a sign-in error into the status and message a page
// shows, or 0 for an error the page can't explain.
func formError(err error) (int, string) {
	if ie, ok := errors.AsType[*auth.InputError](err); ok {
		return http.StatusBadRequest, "The " + friendlyField(ie.Field) + " " + ie.Msg + "."
	}
	if rl, ok := errors.AsType[*auth.RateLimitedError](err); ok {
		if rl.Busy {
			return http.StatusTooManyRequests, "The server is busy. Try again in a moment."
		}
		return http.StatusTooManyRequests, "Too many failed attempts. Try again in " + strconv.Itoa(rl.Minutes()) + " minute(s)."
	}
	switch {
	case errors.Is(err, auth.ErrBadCredentials):
		return http.StatusUnauthorized, "That username and password don't match."
	case errors.Is(err, auth.ErrWrongCurrentPassword):
		return http.StatusBadRequest, "The current password is not right."
	case errors.Is(err, auth.ErrUsernameTaken):
		return http.StatusConflict, "That username is taken. Choose another."
	case errors.Is(err, auth.ErrInviteInvalid):
		return http.StatusNotFound, "This invite link is not valid: it was used, revoked or has expired. Ask an admin for a new one."
	case errors.Is(err, auth.ErrNoPassword):
		return http.StatusForbidden, "You sign in through your organization's proxy, so there is no Tidepool password to change."
	case errors.Is(err, auth.ErrProxyRequired):
		return http.StatusForbidden, "Open this link signed in through your organization's auth proxy: it links the account to your proxy identity."
	case errors.Is(err, auth.ErrProxyNameTaken):
		return http.StatusConflict, "Your proxy name already signs into a Tidepool account, so it can't be linked to another. Ask an admin."
	case errors.Is(err, auth.ErrAlreadyLinked):
		return http.StatusConflict, "This account is already linked to a proxy identity. Ask an admin."
	case errors.Is(err, auth.ErrProxyNameMismatch):
		return http.StatusForbidden, "This invite is for another proxy name than the one you are signed in to the proxy with. Ask an admin."
	case errors.Is(err, auth.ErrWrongPassword):
		return http.StatusBadRequest, "That password is not the account's password."
	case errors.Is(err, auth.ErrMustChangePassword):
		return http.StatusConflict, "The account has a temporary password. Sign in with it and change it, then open this link again."
	case errors.Is(err, auth.ErrProxyBuiltin):
		return http.StatusForbidden, "Your proxy name belongs to an account that signs in with a password. Ask an admin for a link invite."
	}
	return 0, ""
}

func friendlyField(f string) string {
	switch f {
	case "new_password":
		return "new password"
	case "display_name":
		return "display name"
	case "home_excludes":
		return "home excludes"
	case "login_shell":
		return "login shell"
	case "public_key":
		return "key"
	case "expires_at":
		return "expiry"
	}
	return f
}

// failForm re-renders a form page with err, or answers 500.
func (u *UI) failForm(w http.ResponseWriter, r *http.Request, page, title string, form formData, err error) {
	status, msg := formError(err)
	if status == 0 {
		u.logger.Error("ui: a form failed", slog.String("page", page), slog.String("error", err.Error()),
			slog.String("request_id", server.RequestID(r.Context())))
		status, msg = http.StatusInternalServerError, "Something went wrong. Try again; the request ID names the problem in the server log."
	}
	form.Error = msg
	u.renderStatus(w, r, status, page, pageData{Title: title, Bare: true, Form: form})
}

// seeOther redirects to a local path that auth.SafeNext has checked.
func seeOther(w http.ResponseWriter, path string) {
	w.Header().Set("Location", path)
	w.WriteHeader(http.StatusSeeOther)
}

func (u *UI) loginPage(w http.ResponseWriter, r *http.Request) {
	next := auth.SafeNext(r.URL.Query().Get("next"))
	if auth.FromContext(r.Context()) != nil {
		seeOther(w, next)
		return
	}
	u.renderPage(w, r, "login", pageData{Title: "Sign in", Bare: true, Form: formData{Next: next}})
}

func (u *UI) login(w http.ResponseWriter, r *http.Request) {
	if !readForm(w, r) {
		return
	}
	form := formData{Next: auth.SafeNext(r.PostForm.Get("next")), Username: r.PostForm.Get("username")}
	user, err := u.auth.SignIn(w, r, form.Username, r.PostForm.Get("password"))
	if err != nil {
		u.failForm(w, r, "login", "Sign in", form, err)
		return
	}
	target := form.Next
	if user.MustChangePassword {
		target = auth.PasswordPageTo(form.Next)
	}
	http.Redirect(w, r, target, http.StatusSeeOther)
}

func (u *UI) logout(w http.ResponseWriter, r *http.Request) {
	if err := u.auth.SignOut(w, r); err != nil {
		u.logger.Error("ui: signing out failed", slog.String("error", err.Error()))
	}
	http.Redirect(w, r, auth.LoginPage, http.StatusSeeOther)
}

func passwordForm(r *http.Request) formData {
	p := auth.FromContext(r.Context())
	return formData{Forced: p.MustChangePassword(), Proxy: p.Method != auth.MethodSession, Next: auth.SafeNext(r.URL.Query().Get("next"))}
}

// renderPassword writes the password page: on its own while the password
// is temporary, and as a tab of the account pages otherwise.
func (u *UI) renderPassword(w http.ResponseWriter, r *http.Request, status int, form formData, notice string) {
	data := pageData{Title: "Password", Bare: form.Forced, Form: form}
	if !form.Forced {
		data.Nav = nav("")
		data.Page = &accountView{Tabs: u.accountTabs(auth.FromContext(r.Context()), auth.PasswordPage), Error: form.Error, Notice: notice}
	}
	u.renderStatus(w, r, status, "password", data)
}

func (u *UI) passwordPage(w http.ResponseWriter, r *http.Request) {
	form := passwordForm(r)
	if form.Proxy {
		_, form.Error = formError(auth.ErrNoPassword)
	}
	u.renderPassword(w, r, http.StatusOK, form, "")
}

func (u *UI) changePassword(w http.ResponseWriter, r *http.Request) {
	form := passwordForm(r)
	if fp := parseForm(w, r, maxFormBody); fp != nil {
		form.Error = fp.msg
		u.renderPassword(w, r, fp.status, form, "")
		return
	}
	form.Next = auth.SafeNext(r.PostForm.Get("next"))
	password := r.PostForm.Get("new_password")
	if password != r.PostForm.Get("confirm_password") {
		form.Error = "The two new passwords don't match."
		u.renderPassword(w, r, http.StatusBadRequest, form, "")
		return
	}
	if err := u.auth.ChangePassword(w, r, r.PostForm.Get("current_password"), password); err != nil {
		status, msg := formError(err)
		if status == 0 {
			u.logger.Error("ui: a form failed", slog.String("page", "password"), slog.String("error", err.Error()),
				slog.String("request_id", server.RequestID(r.Context())))
			status, msg = http.StatusInternalServerError, "Something went wrong. Try again; the request ID names the problem in the server log."
		}
		form.Error = msg
		u.renderPassword(w, r, status, form, "")
		return
	}
	if form.Forced {
		seeOther(w, form.Next)
		return
	}
	u.renderPassword(w, r, http.StatusOK, form, "Your password is changed. Your other sessions have ended.")
}

// inviteForm is the invite page's form for token: through the auth
// proxy, the account or proxy name it applies to; for a link invite, the
// account it links and the proxy name it is for; and why the visitor
// can't accept it, when they can't. An invalid token shows the plain
// form, and accepting it says why.
func (u *UI) inviteForm(r *http.Request, token string) formData {
	ctx := r.Context()
	p := auth.FromContext(ctx)
	form := formData{Token: token, Proxy: p != nil && p.Method == auth.MethodProxy, ProxyName: auth.ProxyIdentity(ctx)}
	if token != "" {
		if inv, err := u.auth.InviteInfo(ctx, token); err == nil {
			form.Problem = auth.InviteProblemText(inv.Problem)
			if inv.Link() {
				form.LinkUser = inv.Username
			}
		}
	}
	return form
}

func (u *UI) invitePage(w http.ResponseWriter, r *http.Request) {
	form := u.inviteForm(r, r.URL.Query().Get("token"))
	status := http.StatusOK
	if form.Token == "" {
		status, form.Error = http.StatusNotFound, "This invite link is incomplete. Open the whole link an admin sent you."
	}
	u.renderStatus(w, r, status, "invite", pageData{Title: "Join", Bare: !form.Proxy, Form: form})
}

func (u *UI) acceptInvite(w http.ResponseWriter, r *http.Request) {
	if !readForm(w, r) {
		return
	}
	form := u.inviteForm(r, r.PostForm.Get("token"))
	form.Username = r.PostForm.Get("username")
	password := r.PostForm.Get("password")
	if !form.Proxy && form.ProxyName == "" && form.LinkUser == "" && password != r.PostForm.Get("confirm_password") {
		form.Error = "The two passwords don't match."
		u.renderStatus(w, r, http.StatusBadRequest, "invite", pageData{Title: "Join", Bare: true, Form: form})
		return
	}
	if _, err := u.auth.AcceptInvite(w, r, form.Token, form.Username, password); err != nil {
		u.failForm(w, r, "invite", "Join", form, err)
		return
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}
