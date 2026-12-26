package ui

import (
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/go-chi/chi/v5"

	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/hosts"
	"github.com/josegonzalez/tidepool/internal/permissions"
	"github.com/josegonzalez/tidepool/internal/server"
)

// hostsPage is where the registered hosts' pages are.
const hostsPage = "/hosts"

// hostTerminalView is the web terminal's page for a registered host (PRD
// §7.35.9): the terminal as Login, or the choice of a login when there is
// none.
type hostTerminalView struct {
	// Name is the host's, HostHref its page, and Href this page without a
	// login.
	Name, HostHref, Href string
	// Login is the login the terminal opens as, and SocketPath the
	// WebSocket's path.
	Login, SocketPath string
	// Ask has the terminal wait for a click on Connect.
	Ask bool
	// Logins are those the user picks from, and Any is set for one who may
	// name another, with Suggested, their own account, filled in.
	Logins    []string
	Any       bool
	Suggested string
	// Problem says what was wrong with the login the page was asked for,
	// and Refused why there is none to use.
	Problem, Refused string
}

// Choice reports whether there is another login to pick.
func (v *hostTerminalView) Choice() bool { return v.Any || len(v.Logins) > 1 }

// hostRefused is why nobody logs in to the host with the access, or "".
func hostRefused(a hosts.Access) string {
	switch a.Denied {
	case "":
		if len(a.Logins) == 0 && !a.AnyLogin && a.Own == "" {
			return "You have no login on this host. Ask an admin for one."
		}
		return ""
	case hosts.DeniedProfile:
		return "This host's profile has problems, so it allows no connections. Ask an admin to fix it."
	case hosts.DeniedStanding:
		return "This host allows no standing access: each session there needs a grant for a limited time. Ask for one with tidepool access request."
	}
	return "This host allows only accounts Tidepool makes, and has no agent to make them. Ask an admin to change its profile."
}

// fromHostPages reports whether the browser says that the visit came from
// the list of hosts, the host's page or its terminal's choice of a login.
// Being of the same origin isn't enough: someone who follows another site's
// link signed out comes from the sign-in page, and a terminal shows links
// that whatever runs in it wrote. A page of another site, one of the same
// domain, which a preview may be, a link in a mail and a browser that
// doesn't say are all from elsewhere.
func fromHostPages(r *http.Request, id string) bool {
	if r.Header.Get("Sec-Fetch-Site") != "same-origin" {
		return false
	}
	from, err := url.Parse(r.Referer())
	if err != nil || !strings.EqualFold(from.Host, r.Host) {
		return false
	}
	host := hostsPage + "/" + id
	return slices.Contains([]string{hostsPage, host, host + "/terminal"}, from.Path)
}

// hostTerminalPage is the terminal on a registered host. It works out what
// to offer from the user's access now; the gateway decides again when the
// terminal opens.
//
// The query's login makes the page a link that opens a shell, so it
// connects by itself only when the browser says that the visit came from
// the pages that link to it (fromHostPages). Any other visit gets a Connect
// button first. The page can't be framed.
func (u *UI) hostTerminalPage(w http.ResponseWriter, r *http.Request) {
	p := auth.FromContext(r.Context())
	a, err := u.hosts.Access(r.Context(), p.User.ID, chi.URLParam(r, "id"))
	if errors.Is(err, hosts.ErrNotFound) {
		u.renderStatus(w, r, http.StatusNotFound, "host-missing", pageData{Title: "No such host", Nav: nav("Hosts")})
		return
	}
	if err != nil {
		u.logger.Error("ui: reading the access to a host", slog.String("error", err.Error()),
			slog.String("request_id", server.RequestID(r.Context())))
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		http.Error(w, "The page could not be rendered.", http.StatusInternalServerError)
		return
	}
	d := &hostTerminalView{Name: a.Host.Name, HostHref: hostsPage + "/" + url.PathEscape(a.Host.ID), Href: hostsPage + "/" + url.PathEscape(a.Host.ID) + "/terminal", Logins: a.Logins,
		Any: a.AnyLogin, Refused: hostRefused(a)}
	if a.Own != "" && !slices.Contains(a.Logins, a.Own) {
		// An admin's own account isn't among their logins.
		if d.Suggested = a.Own; !d.Any {
			d.Logins = append(slices.Clone(a.Logins), a.Own)
		}
	}
	status := http.StatusOK
	login := r.URL.Query().Get("login")
	switch {
	case d.Refused != "":
		status = http.StatusForbidden
	case login == "" && !d.Choice():
		d.Login = d.Logins[0]
	case login == "":
	// What was asked for isn't repeated: anyone can put it in a link.
	case !permissions.ValidLogin(login):
		status, d.Problem = http.StatusBadRequest, "That is no login a host can have."
	case !a.Allows(login):
		status, d.Problem = http.StatusForbidden, "You don't have that login on this host."
	default:
		d.Login = login
	}
	title := d.Name + " terminal"
	if d.Login != "" {
		d.SocketPath = "/api/hosts/" + url.PathEscape(a.Host.ID) + "/terminal"
		d.Ask = !fromHostPages(r, a.Host.ID)
		title = d.Login + " on " + title
	}
	w.Header().Set("Content-Security-Policy", TerminalContentSecurityPolicy)
	u.renderStatus(w, r, status, "host-terminal", pageData{Title: title, Nav: nav("Hosts"), Page: d})
}
