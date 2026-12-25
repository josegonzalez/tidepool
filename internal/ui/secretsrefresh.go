package ui

import (
	"net/http"
	"net/url"

	"github.com/go-chi/chi/v5"

	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/vms/vmsapi"
)

// serverSecrets is the page that says why a secrets refresh asked for
// from a server's page wasn't started.
type serverSecrets struct {
	ID, Name string
	Error    string
}

// refreshSecrets starts a refresh of the owner's server's secrets
// (§7.19.2) and goes back to the server's page, whose progress log
// shows it. A refresh that can't be started gets a page that says why.
func (u *UI) refreshSecrets(w http.ResponseWriter, r *http.Request) {
	if fp := parseForm(w, r, maxFormBody); fp != nil {
		http.Error(w, fp.msg, fp.status)
		return
	}
	ctx := r.Context()
	p := auth.FromContext(ctx)
	v, err := vmsapi.Visible(ctx, u.vms, p, chi.URLParam(r, "id"))
	if err != nil {
		u.serversFailed(w, r, err)
		return
	}
	if v.OwnerID != p.User.ID {
		http.Error(w, "Only the server's owner can refresh its secrets.", http.StatusForbidden)
		return
	}
	_, err = u.vms.RefreshSecrets(ctx, v.ID)
	if status, msg := vmsapi.SecretsRefreshProblem(err); status != 0 {
		u.renderStatus(w, r, status, "server-secrets", pageData{Title: "Secrets on " + v.Name, Nav: nav("Servers"),
			Page: &serverSecrets{ID: v.ID, Name: v.Name, Error: msg}})
		return
	}
	if err != nil {
		u.serversFailed(w, r, err)
		return
	}
	seeOther(w, "/vms/"+url.PathEscape(v.ID)+"#progress-heading")
}
