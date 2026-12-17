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

// maxFormBody caps the sign-in, password and invite forms.
const maxFormBody = 8 << 10

// readForm parses a form post, which must be sent as
// application/x-www-form-urlencoded and be at most maxFormBody, with a
// read deadline. It answers the error and returns false when it can't.
func readForm(w http.ResponseWriter, r *http.Request) bool {
	if mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || mt != "application/x-www-form-urlencoded" {
		http.Error(w, "The form must be sent as application/x-www-form-urlencoded.", http.StatusUnsupportedMediaType)
		return false
	}
	server.LimitBody(w, r, maxFormBody)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "The form could not be read.", http.StatusBadRequest)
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
	}
	return 0, ""
}

func friendlyField(f string) string {
	switch f {
	case "new_password":
		return "new password"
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
		target = auth.PasswordPage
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
	return formData{Forced: p.MustChangePassword(), Proxy: p.Method != auth.MethodSession}
}

func (u *UI) passwordPage(w http.ResponseWriter, r *http.Request) {
	form := passwordForm(r)
	if form.Proxy {
		_, form.Error = formError(auth.ErrNoPassword)
	}
	u.renderPage(w, r, "password", pageData{Title: "Password", Bare: form.Forced, Form: form})
}

func (u *UI) changePassword(w http.ResponseWriter, r *http.Request) {
	if !readForm(w, r) {
		return
	}
	form := passwordForm(r)
	next := r.PostForm.Get("new_password")
	if next != r.PostForm.Get("confirm_password") {
		form.Error = "The two new passwords don't match."
		u.renderStatus(w, r, http.StatusBadRequest, "password", pageData{Title: "Password", Bare: form.Forced, Form: form})
		return
	}
	if err := u.auth.ChangePassword(w, r, r.PostForm.Get("current_password"), next); err != nil {
		status, msg := formError(err)
		if status == 0 {
			u.failForm(w, r, "password", "Password", form, err)
			return
		}
		form.Error = msg
		u.renderStatus(w, r, status, "password", pageData{Title: "Password", Bare: form.Forced, Form: form})
		return
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func inviteForm(r *http.Request, token string) formData {
	p := auth.FromContext(r.Context())
	return formData{Token: token, Proxy: p != nil && p.Method == auth.MethodProxy}
}

func (u *UI) invitePage(w http.ResponseWriter, r *http.Request) {
	form := inviteForm(r, r.URL.Query().Get("token"))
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
	form := inviteForm(r, r.PostForm.Get("token"))
	form.Username = r.PostForm.Get("username")
	password := r.PostForm.Get("password")
	if !form.Proxy && password != r.PostForm.Get("confirm_password") {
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
