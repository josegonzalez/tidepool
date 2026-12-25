package ui

import (
	"errors"
	"net/http"
	"slices"
	"strings"

	"github.com/go-chi/chi/v5"

	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/permissions"
	"github.com/josegonzalez/tidepool/internal/vms"
	"github.com/josegonzalez/tidepool/internal/vms/vmsapi"
)

// The sharing card of a server's page (PRD §7.17.1). Its owner, an
// admin and a user granted share see whom it is shared with, each with
// a permission set, and add and remove grants; a user it is shared with
// sees what they may do there and may leave. The forms follow the
// rules of the API's grants endpoints (vmsapi.Share and Unshare).

// sharingField marks a refused sharing form in a detailError.
const sharingField = "sharing"

// grantView is a grant in the card.
type grantView struct {
	Kind, SubjectID, Subject string
	// Set is the granted set's name, "" for one that is gone, and
	// Actions what it lets its users do on the server.
	Set, Actions string
	By           string
}

// sharingView is the sharing card.
type sharingView struct {
	// Manage shows the grants and their forms, and Off says the
	// server's template turns sharing off.
	Manage, Off bool
	Grants      []grantView
	// CanAdd offers the add form, with Sets to choose from; Full says
	// the server has the most grants it can.
	CanAdd, Full bool
	Sets         []option
	// Guest is set on a server shared with the viewer: Owner is its
	// owner, Actions what the viewer may do there and Self the viewer's
	// user id when a grant names them, so they can leave.
	Guest          bool
	Owner, Actions string
	Self           string
	Error          string
}

// actionsText lists server actions as the card says them.
func actionsText(actions []string) string {
	var out []string
	for _, a := range permissions.ServerActions {
		if slices.Contains(actions, a) {
			out = append(out, strings.ToLower(serverActionLabels[a]))
		}
	}
	if len(out) == 0 {
		return "see it"
	}
	return strings.Join(out, ", ")
}

// sharingCard returns the server's sharing card, nil when there is
// nothing to show: without sign-in, and on a terminated server.
func (u *UI) sharingCard(r *http.Request, v vms.VM, reach vmsapi.Reach) (*sharingView, error) {
	p := auth.FromContext(r.Context())
	if u.auth == nil || p == nil || v.State == vms.StateTerminated {
		return nil, nil
	}
	c := &sharingView{}
	if !reach.Owner {
		c.Guest, c.Owner, c.Actions = true, v.OwnerName, actionsText(reach.Actions())
	}
	grants, err := u.auth.ListGrants(r.Context(), v.ID)
	if err != nil {
		return nil, err
	}
	for _, g := range grants {
		if g.Kind == auth.SubjectUser && g.SubjectID == p.User.ID {
			c.Self = g.SubjectID
		}
	}
	if !reach.Can(permissions.ServerShare) {
		if !c.Guest {
			return nil, nil
		}
		return c, nil
	}
	c.Manage = true
	for _, g := range grants {
		gv := grantView{Kind: g.Kind, SubjectID: g.SubjectID, Subject: g.Subject, Set: g.SetName, By: g.GrantedName}
		if g.SetName != "" {
			gv.Actions = actionsText(g.Server)
		}
		c.Grants = append(c.Grants, gv)
	}
	ok, err := u.vms.SharingAllowed(r.Context(), v)
	if err != nil {
		return nil, err
	}
	c.Off = !ok
	c.Full = len(grants) >= auth.MaxServerGrants
	if c.Off || v.State == vms.StateTerminating {
		return c, nil
	}
	// The sets the viewer may grant: an admin any, and anyone else
	// those their own sets list as grantable.
	sets, err := u.auth.ListPermissionSets(r.Context())
	if err != nil {
		return nil, err
	}
	own, err := u.auth.Permissions(r.Context(), p.User.ID)
	if err != nil {
		return nil, err
	}
	for _, ps := range sets {
		if !ps.HiddenByConfig && (p.IsAdmin() || own.CanGrant(ps.Name)) {
			c.Sets = append(c.Sets, option{Value: ps.ID, Label: ps.Name})
		}
	}
	c.CanAdd = len(c.Sets) > 0
	return c, nil
}

// sharingAction returns the handler of a sharing form: do makes the
// change, and a refused one shows why on the server's page.
func (u *UI) sharingAction(do func(r *http.Request, p *auth.Principal, v vms.VM, reach vmsapi.Reach) error) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if fp := parseForm(w, r, maxFormBody); fp != nil {
			http.Error(w, fp.msg, fp.status)
			return
		}
		ctx := r.Context()
		p := auth.FromContext(ctx)
		v, reach, err := vmsapi.Allowed(ctx, u.vms, p, chi.URLParam(r, "id"), "")
		if err == nil {
			err = do(r, p, v, reach)
		}
		switch {
		case err == nil:
		case errors.Is(err, vms.ErrNotFound), errors.Is(err, vmsapi.ErrNotAllowed):
			u.serversFailed(w, r, err)
			return
		default:
			status, _, msg := vmsapi.GrantRefusal(err)
			if errors.Is(err, vms.ErrState) {
				status, msg = http.StatusConflict, "A server being terminated can't be shared."
			}
			if status == 0 {
				u.serversFailed(w, r, err)
				return
			}
			u.serverDetailWith(w, r, v, u.feed.Hub().Cursor(), status, "", detailError{Message: msg, Field: sharingField})
			return
		}
		// A user who left no longer sees the server: htmx, which would
		// look for the server's panel in the answer, is sent to the
		// list instead.
		if cur, err := vmsapi.ReachOf(ctx, p, v); err == nil && !cur.Sees() {
			if r.Header.Get("HX-Request") == "true" {
				w.Header().Set("HX-Redirect", serversPage)
				w.WriteHeader(http.StatusNoContent)
				return
			}
			seeOther(w, serversPage)
			return
		}
		seeOther(w, serversPage+"/"+v.ID)
	}
}

func (u *UI) shareServer(w http.ResponseWriter, r *http.Request) {
	u.sharingAction(func(r *http.Request, p *auth.Principal, v vms.VM, reach vmsapi.Reach) error {
		if !reach.Can(permissions.ServerShare) {
			return vmsapi.ErrNotAllowed
		}
		subject := strings.TrimSpace(r.PostForm.Get("subject"))
		if subject == "" {
			return auth.ErrNotFound
		}
		_, err := vmsapi.Share(r.Context(), u.vms, u.auth, p, v, r.PostForm.Get("kind"), subject, r.PostForm.Get("set"))
		return err
	})(w, r)
}

func (u *UI) unshareServer(w http.ResponseWriter, r *http.Request) {
	u.sharingAction(func(r *http.Request, p *auth.Principal, v vms.VM, reach vmsapi.Reach) error {
		return vmsapi.Unshare(r.Context(), u.auth, p, v, reach, r.PostForm.Get("kind"), r.PostForm.Get("subject"))
	})(w, r)
}
