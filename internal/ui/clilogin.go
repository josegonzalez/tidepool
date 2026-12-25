package ui

import (
	"errors"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/server"
)

// cliLoginView is what the page that approves `tidepool login` shows (PRD
// §7.26.3): the form for a device code, then the request to approve, and
// at the end what became of it.
type cliLoginView struct {
	Error string
	// Done says what became of the request, in place of the forms.
	Done string
	// Dead is a link whose request can't be answered, so there is no
	// form.
	Dead bool
	// Username is who approves, whom the token acts as.
	Username string

	// Request is set once a request is found.
	Request bool
	// Action is where the forms post, and Code the device code.
	Action string
	Code   string
	Device bool
	Client string
	// Address is the CLI's, and OtherAddress the browser's when they
	// differ. Either may be a proxy's.
	Address, OtherAddress       string
	MaybeProxy, OtherMaybeProxy bool
	Asked                       string
	// CheckCode is what the CLI of a loopback request shows too.
	CheckCode string

	TokenName string
	Scopes    []cliScope
	// NoAdmin says the CLI asked for admin and the user can't give it.
	NoAdmin bool
	Days    []cliDays
}

// cliScope and cliDays are the choices of scope and expiry.
type cliScope struct {
	Name, Text string
	Checked    bool
}

type cliDays struct {
	Days     int
	Selected bool
}

// cliLoginDays are the expiries the page offers.
var cliLoginDays = []int{1, 7, auth.CLILoginDefaultDays, 90, 365}

// cliLoginError turns an error of the page into its status and message,
// or 0 for one it can't explain.
func cliLoginError(err error) (int, string) {
	if errors.Is(err, auth.ErrCLILoginInvalid) {
		return http.StatusNotFound, "No sign-in is waiting for that. It may have expired or been answered already. Check the code, or start again from your terminal."
	}
	if errors.Is(err, auth.ErrCLILoginApprovals) {
		return http.StatusConflict, "You have approved the most sign-ins that may wait for their CLI at once. Let one finish, or try again in 10 minutes."
	}
	return accountError(err)
}

func (u *UI) renderCLILogin(w http.ResponseWriter, r *http.Request, status int, v *cliLoginView, err error) {
	if err != nil {
		var msg string
		if status, msg = cliLoginError(err); status == 0 {
			u.logger.Error("ui: a CLI sign-in failed", slog.String("error", err.Error()),
				slog.String("request_id", server.RequestID(r.Context())))
			status, msg = http.StatusInternalServerError, "Something went wrong. Try again; the request ID names the problem in the server log."
		}
		v.Error = msg
	}
	v.Username = principal(r).User.Username
	u.renderStatus(w, r, status, "cli-login", pageData{Title: "Sign in the CLI", Bare: true, Page: v})
}

// cliRequestView shows the request c, with the choices of f, or the
// defaults when it is nil. admin is never preselected: when the CLI asked
// for it, the user picks a scope.
func (u *UI) cliRequestView(w http.ResponseWriter, r *http.Request, c auth.CLILogin, ref auth.CLILoginRef, choice *auth.CLILoginChoice) *cliLoginView {
	p := principal(r)
	v := &cliLoginView{Request: true, Action: auth.CLILoginPage, Code: ref.Code, Device: c.Device, Client: c.Client, Address: c.ClientIP, MaybeProxy: c.MaybeProxy,
		Asked: ago(c.CreatedAt, u.auth.Now()), TokenName: c.TokenName(), CheckCode: c.CheckCode}
	if !c.Device {
		v.Action += "/" + c.ID
		// The answer redirects to the CLI's own listener, which browsers
		// check against the form's page too.
		w.Header().Set("Content-Security-Policy",
			strings.Replace(ContentSecurityPolicy, "form-action 'self'", "form-action 'self' "+c.CallbackOrigin(), 1))
	}
	if ip, maybeProxy := u.auth.ClientAddress(r); auth.ClientKey(ip) != auth.ClientKey(c.ClientIP) {
		v.OtherAddress, v.OtherMaybeProxy = ip, maybeProxy
	}
	scope, days := c.Scope, auth.CLILoginDefaultDays
	if scope == auth.ScopeAdmin {
		scope = ""
	}
	if choice != nil {
		v.TokenName, scope, days = choice.Name, choice.Scope, choice.Days
	}
	v.Scopes = []cliScope{{Name: auth.ScopeRead, Text: "GET requests only"}}
	if c.Scope != auth.ScopeRead {
		v.Scopes = append(v.Scopes, cliScope{Name: auth.ScopeVMControl, Text: "read, plus server actions such as connect, pause and stop"})
	}
	if c.Scope == auth.ScopeAdmin {
		if p.User.Role == auth.RoleAdmin {
			v.Scopes = append(v.Scopes, cliScope{Name: auth.ScopeAdmin, Text: "everything your admin role allows"})
		} else {
			v.NoAdmin = true
		}
	}
	for i := range v.Scopes {
		v.Scopes[i].Checked = v.Scopes[i].Name == scope
	}
	for _, d := range cliLoginDays {
		v.Days = append(v.Days, cliDays{Days: d, Selected: d == days})
	}
	return v
}

// cliCodePage asks for a device code. It never takes one from the link,
// so nobody can send a user a link to approve someone else's CLI.
func (u *UI) cliCodePage(w http.ResponseWriter, r *http.Request) {
	u.renderCLILogin(w, r, http.StatusOK, &cliLoginView{}, nil)
}

// cliLoginPage shows the loopback request the CLI opened the browser for.
func (u *UI) cliLoginPage(w http.ResponseWriter, r *http.Request) {
	ref := auth.CLILoginRef{ID: chi.URLParam(r, "id")}
	c, err := u.auth.FindCLILogin(r, ref)
	if err != nil {
		u.renderCLILogin(w, r, 0, &cliLoginView{Dead: ref.ID != ""}, err)
		return
	}
	u.renderCLILogin(w, r, http.StatusOK, u.cliRequestView(w, r, c, ref, nil), nil)
}

// cliLoginForm takes a device code and shows its request, or takes the
// user's answer to a request. The answer to a device request carries the
// code again.
func (u *UI) cliLoginForm(w http.ResponseWriter, r *http.Request) {
	if fp := parseForm(w, r, maxFormBody); fp != nil {
		u.renderCLILogin(w, r, 0, &cliLoginView{}, fp)
		return
	}
	f := r.PostForm
	ref := auth.CLILoginRef{ID: chi.URLParam(r, "id")}
	if ref.ID == "" {
		ref.Code = strings.TrimSpace(f.Get("code"))
	}
	if f.Get("answer") == "approve" {
		// Approved already, by a double click or a form sent again.
		if back := u.auth.CLILoginCallback(r, ref); back != "" {
			backToCLI(w, back)
			return
		}
	}
	c, err := u.auth.FindCLILogin(r, ref)
	if err != nil {
		u.renderCLILogin(w, r, 0, &cliLoginView{Dead: ref.ID != ""}, err)
		return
	}
	var back, done string
	switch f.Get("answer") {
	case "approve":
		days, derr := strconv.Atoi(f.Get("expires_in_days"))
		if derr != nil || days < 1 || time.Duration(days)*24*time.Hour > auth.MaxTokenLifetime {
			err = errExpiryDays
		}
		choice := auth.CLILoginChoice{Name: f.Get("name"), Scope: f.Get("scope"), Days: days}
		if err == nil {
			back, err = u.auth.ApproveCLILogin(r, ref, choice)
		}
		if err != nil && !errors.Is(err, auth.ErrCLILoginInvalid) {
			u.renderCLILogin(w, r, 0, u.cliRequestView(w, r, c, ref, &choice), err)
			return
		}
		done = "Approved. Go back to your terminal, where tidepool login finishes by itself."
	case "deny":
		back, err = u.auth.DenyCLILogin(r, ref)
		done = "Denied. The CLI that asked gets nothing."
	default:
		// The code form: nothing is changed by looking.
		audit.Skip(r.Context())
		u.renderCLILogin(w, r, http.StatusOK, u.cliRequestView(w, r, c, ref, nil), nil)
		return
	}
	switch {
	case err != nil:
		u.renderCLILogin(w, r, 0, &cliLoginView{Dead: ref.ID != ""}, err)
	case back != "":
		backToCLI(w, back)
	default:
		u.renderCLILogin(w, r, http.StatusOK, &cliLoginView{Done: done}, nil)
	}
}

// backToCLI sends the browser to the CLI's own listener, on 127.0.0.1.
func backToCLI(w http.ResponseWriter, back string) {
	w.Header().Set("Location", back)
	w.WriteHeader(http.StatusSeeOther)
}
