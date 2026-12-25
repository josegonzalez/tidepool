package ui

import (
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"strings"

	"github.com/go-chi/chi/v5"

	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/dotfiles"
	"github.com/josegonzalez/tidepool/internal/dotfiles/dotfilesapi"
	"github.com/josegonzalez/tidepool/internal/server"
	"github.com/josegonzalez/tidepool/internal/vms/vmsapi"
)

// The account's Dotfiles tab and running dotfiles again from a server's
// page (PRD §7.20.1).

const dotfilesPath = "/account/dotfiles"

// dotfilesData is the Dotfiles tab.
type dotfilesData struct {
	Tabs   []link
	Notice string
	Error  string
	// Field names the field the error is about.
	Field string
	dotfiles.Settings
	Updated dateText
	// InstallScripts are the scripts run without a command.
	InstallScripts []string
}

// showDotfiles renders the Dotfiles tab: with notice when err is nil,
// and with the error and the form's values otherwise.
func (u *UI) showDotfiles(w http.ResponseWriter, r *http.Request, notice string, err error, form *dotfiles.Settings) {
	p := principal(r)
	v := &dotfilesData{Tabs: u.accountTabs(p, dotfilesPath), Notice: notice, InstallScripts: dotfiles.InstallScripts}
	set, lerr := u.dotfiles.Get(r.Context(), p.User.ID)
	if lerr != nil {
		err, form = lerr, nil
	}
	v.Settings = set
	if !set.UpdatedAt.IsZero() {
		v.Updated = dateOf(set.UpdatedAt)
	}
	status := http.StatusOK
	if err != nil {
		var msg string
		if ie, ok := errors.AsType[*dotfiles.InputError](err); ok {
			status, msg, v.Field = http.StatusBadRequest, "The "+ie.Field+" "+ie.Msg+".", ie.Field
		} else if fp, ok := errors.AsType[*formProblem](err); ok {
			status, msg = fp.status, fp.msg
		} else {
			u.logger.Error("ui: the dotfiles form failed", slog.String("error", err.Error()),
				slog.String("request_id", server.RequestID(r.Context())))
			status, msg = http.StatusInternalServerError, "Something went wrong. Try again; the request ID names the problem in the server log."
		}
		v.Error, v.Notice = msg, ""
		if form != nil {
			v.Settings = *form
		}
	}
	u.renderStatus(w, r, status, "account-dotfiles", pageData{Title: "Dotfiles", Nav: nav(""), Page: v})
}

func (u *UI) dotfilesPage(w http.ResponseWriter, r *http.Request) {
	notice := ""
	if r.URL.Query().Get("done") == "saved" {
		notice = "Your dotfiles settings are saved. They run in each new home of yours, and when you run them again on a server."
	}
	u.showDotfiles(w, r, notice, nil, nil)
}

func (u *UI) saveDotfiles(w http.ResponseWriter, r *http.Request) {
	if fp := parseForm(w, r, dotfilesapi.MaxBody); fp != nil {
		u.showDotfiles(w, r, "", fp, nil)
		return
	}
	// A textarea sends CRLF line endings; the script keeps the ones sh
	// reads.
	in := dotfiles.Settings{Repo: strings.TrimSpace(r.PostForm.Get("repo")), Command: strings.TrimSpace(r.PostForm.Get("command")),
		Script: strings.ReplaceAll(r.PostForm.Get("script"), "\r\n", "\n")}
	if strings.TrimSpace(in.Script) == "" {
		in.Script = ""
	}
	if _, err := u.dotfiles.Set(r.Context(), principal(r).User.ID, in); err != nil {
		u.showDotfiles(w, r, "", err, &in)
		return
	}
	seeOther(w, dotfilesPath+"?done=saved")
}

// mountDotfiles adds the account's Dotfiles tab.
func (u *UI) mountDotfiles(r chi.Router) {
	r.Get(dotfilesPath, u.dotfilesPage)
	r.Post(dotfilesPath, u.saveDotfiles)
}

// serverDotfiles is the page that says why a dotfiles run asked for
// from a server's page wasn't started.
type serverDotfiles struct {
	ID, Name string
	Error    string
}

// runDotfiles starts a run of the owner's dotfiles on their server and
// goes back to the server's page, whose progress log shows the run as
// it goes. A run that can't be started gets a page that says why.
func (u *UI) runDotfiles(w http.ResponseWriter, r *http.Request) {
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
		http.Error(w, "Only the server's owner can run their dotfiles on it.", http.StatusForbidden)
		return
	}
	_, err = u.vms.RunDotfiles(ctx, v.ID)
	if status, msg := vmsapi.DotfilesRunProblem(err); status != 0 {
		u.renderStatus(w, r, status, "server-dotfiles", pageData{Title: "Dotfiles on " + v.Name, Nav: nav("Servers"),
			Page: &serverDotfiles{ID: v.ID, Name: v.Name, Error: msg}})
		return
	}
	if err != nil {
		u.serversFailed(w, r, err)
		return
	}
	seeOther(w, "/vms/"+url.PathEscape(v.ID)+"#progress-heading")
}
