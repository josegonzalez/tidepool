package ui

import (
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/go-chi/chi/v5"

	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/permissions"
	"github.com/josegonzalez/tidepool/internal/previews"
	"github.com/josegonzalez/tidepool/internal/previews/previewsapi"
	"github.com/josegonzalez/tidepool/internal/vms"
	"github.com/josegonzalez/tidepool/internal/vms/vmsapi"
)

// A server's previews on its page (PRD §7.18, §14.3): the previews card
// lists each preview's port, link and access, with a form to add one and
// buttons to change its access and remove it. The access isn't offered
// when the server's template forces one.

// previewField marks a refused previews form in a detailError.
const previewField = "preview"

// previewView is one preview on the card.
type previewView struct {
	ID        string
	Port      int
	URL       string
	Subdomain string
	// Access is the access in force, and Other the one its button
	// changes it to, "" when the template forces the access.
	Access, Other string
}

// previewsView is a server's previews card.
type previewsView struct {
	// Off says the installation has no preview domain.
	Off   bool
	Items []previewView
	// CanAdd offers the add form, and Choose its access field.
	CanAdd, Choose bool
	// Forced is the access the template forces, "" for none.
	Forced string
	// Domain is the preview domain, for the form's hint.
	Domain string
	Error  string
	// ReadOnly leaves out the forms that change previews.
	ReadOnly bool
}

// readOnly leaves the card with nothing to change: the server is shared
// with the viewer without the previews permission (§7.17.1).
func (c *previewsView) readOnly() {
	c.CanAdd, c.ReadOnly = false, true
	for i := range c.Items {
		c.Items[i].Other = ""
	}
}

// previewsCard returns the server's previews card, nil when previews
// aren't served.
func (u *UI) previewsCard(r *http.Request, v vms.VM) (*previewsView, error) {
	if u.previews == nil {
		return nil, nil
	}
	c := &previewsView{Domain: u.previews.Domain()}
	if c.Domain == "" {
		c.Off = true
		return c, nil
	}
	pol, err := u.previews.PolicyOf(r.Context(), v)
	if err != nil {
		return nil, err
	}
	list, err := u.previews.List(r.Context(), v)
	if err != nil {
		return nil, err
	}
	c.Forced, c.Choose = pol.Forced, pol.Forced == ""
	c.CanAdd = v.State != vms.StateTerminating && v.State != vms.StateTerminated && len(list) < previews.MaxPerServer
	for _, p := range list {
		pv := previewView{ID: p.ID, Port: p.Port, URL: p.URL, Subdomain: p.Subdomain, Access: p.Effective}
		if c.Choose && c.CanAdd {
			pv.Other = previews.AccessPublic
			if p.Access == previews.AccessPublic {
				pv.Other = previews.AccessPrivate
			}
		}
		c.Items = append(c.Items, pv)
	}
	return c, nil
}

// previewError is the status and message of a refused previews form, or
// 0 for another error.
func previewError(err error) (int, string) {
	if ie, ok := errors.AsType[*previews.InvalidError](err); ok {
		return http.StatusBadRequest, "The " + ie.Field + " is not valid: " + ie.Problem + "."
	}
	if _, msg := previewsapi.Refusal(err); msg != "" {
		return http.StatusConflict, msg
	}
	return 0, ""
}

// previewAction returns the handler of a previews form: find finds the
// server the form is about, with the API's access rules, and do makes
// the change. A refused change shows why on the server's page.
func (u *UI) previewAction(find func(r *http.Request, p *auth.Principal) (vms.VM, error),
	do func(r *http.Request, v vms.VM, p *auth.Principal) error) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if fp := parseForm(w, r, maxFormBody); fp != nil {
			http.Error(w, fp.msg, fp.status)
			return
		}
		ctx := r.Context()
		p := auth.FromContext(ctx)
		v, err := find(r, p)
		if errors.Is(err, previews.ErrNotFound) {
			err = vms.ErrNotFound
		}
		if err != nil {
			u.serversFailed(w, r, err)
			return
		}
		if err := do(r, v, p); err != nil {
			status, msg := previewError(err)
			if status == 0 {
				u.serversFailed(w, r, err)
				return
			}
			u.serverDetailWith(w, r, v, u.feed.Hub().Cursor(), status, "", detailError{Message: msg, Field: previewField})
			return
		}
		seeOther(w, serversPage+"/"+v.ID)
	}
}

func (u *UI) addPreview(w http.ResponseWriter, r *http.Request) {
	u.previewAction(func(r *http.Request, p *auth.Principal) (vms.VM, error) {
		v, _, err := vmsapi.Allowed(r.Context(), u.vms, p, chi.URLParam(r, "id"), permissions.ServerPreviews)
		return v, err
	}, func(r *http.Request, v vms.VM, p *auth.Principal) error {
		port, err := strconv.Atoi(strings.TrimSpace(r.PostForm.Get("port")))
		if err != nil {
			return &previews.InvalidError{Field: "port", Problem: "must be a port from 1 to 65535"}
		}
		_, err = u.previews.Add(r.Context(), v, previews.AddRequest{Port: port,
			Subdomain: strings.ToLower(strings.TrimSpace(r.PostForm.Get("subdomain"))), Access: r.PostForm.Get("access"), By: p.User.ID})
		return err
	})(w, r)
}

// previewServer finds the server of the preview a form names.
func (u *UI) previewServer(r *http.Request, p *auth.Principal) (vms.VM, error) {
	_, v, err := previewsapi.Visible(r.Context(), u.previews, p, chi.URLParam(r, "id"))
	return v, err
}

func (u *UI) changePreview(w http.ResponseWriter, r *http.Request) {
	u.previewAction(u.previewServer, func(r *http.Request, _ vms.VM, _ *auth.Principal) error {
		access := r.PostForm.Get("access")
		_, err := u.previews.Update(r.Context(), chi.URLParam(r, "id"), previews.Change{Access: &access})
		return err
	})(w, r)
}

func (u *UI) removePreview(w http.ResponseWriter, r *http.Request) {
	u.previewAction(u.previewServer, func(r *http.Request, _ vms.VM, _ *auth.Principal) error {
		return u.previews.Remove(r.Context(), chi.URLParam(r, "id"))
	})(w, r)
}
