package ui

import (
	"errors"
	"net/http"

	"github.com/go-chi/chi/v5"

	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/homeseed"
	"github.com/josegonzalez/tidepool/internal/vms"
	"github.com/josegonzalez/tidepool/internal/vms/vmsapi"
)

// Re-applying home files from a server's page (PRD §7.9.2.1): the first
// post asks the agent what it would write and shows the files that would
// be overwritten; the second, with confirm and the preview's overwrites,
// writes them and shows what was written and skipped.

// serverHome is the re-apply page's data.
type serverHome struct {
	ID, Name string
	// Done is a confirmed apply, whose result Result is; otherwise
	// Result is the preview.
	Done   bool
	Result homeseed.Result
	Error  string
}

// canApplyHome reports whether p may re-apply home files to v: their own
// running server.
func canApplyHome(p *auth.Principal, v vms.VM) bool {
	return p != nil && v.OwnerID == p.User.ID && v.State == vms.StateRunning
}

func (u *UI) applyHome(w http.ResponseWriter, r *http.Request) {
	if fp := parseForm(w, r, vmsapi.MaxHomeApplyBody); fp != nil {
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
		http.Error(w, "Only the server's owner can re-apply their home files to it.", http.StatusForbidden)
		return
	}
	var prev *homeseed.Preview
	if r.PostForm.Get("confirm") == "true" {
		prev = &homeseed.Preview{OverwriteDigest: r.PostForm.Get("overwrite_digest"), Overwritten: r.PostForm["overwritten"]}
		if len(prev.Overwritten) > homeseed.MaxListed {
			http.Error(w, "The preview lists too many files.", http.StatusBadRequest)
			return
		}
	}
	d := &serverHome{ID: v.ID, Name: v.Name, Done: prev != nil}
	status := http.StatusOK
	d.Result, err = u.vms.ApplyHome(ctx, v.ID, prev)
	switch {
	case errors.Is(err, vms.ErrHomeApplyBusy):
		status, d.Done = http.StatusTooManyRequests, false
		d.Error = "A home apply is already in progress, or there were too many previews in the last minute. " +
			"Try again shortly."
	case errors.Is(err, vms.ErrNoHomeApply):
		status, d.Done = http.StatusConflict, false
		d.Error = "The home files can't be applied now: the server must be running with its agent connected. " +
			"Try again in a moment."
	case err != nil:
		u.serversFailed(w, r, err)
		return
	}
	u.renderStatus(w, r, status, "server-home", pageData{Title: "Home files on " + v.Name, Nav: nav("Servers"), Page: d})
}
