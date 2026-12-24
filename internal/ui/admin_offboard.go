package ui

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/vms"
)

// Offboarding on a disabled user's admin page (PRD §7.26.2): when their
// data is deleted, or the hold that keeps it, what it holds now, moving
// the date, holding and releasing it, and transferring the volumes to
// another user.

// offboardView is the offboarding card of a disabled user's page.
type offboardView struct {
	// DeleteAt is the deletion date, and DeleteDay it as a date input's
	// value.
	DeleteAt  dateText
	DeleteDay string
	// Held is set while a hold keeps the data, with its reason, admin
	// and time.
	Held       bool
	HoldReason string
	HoldBy     string
	HoldAt     dateText
	// Offboarded is when the data was deleted, and Kept what was left.
	Offboarded dateText
	Done       bool
	Kept       []string
	// What the user holds now, Counted when the servers service is on.
	Counted                     bool
	Servers, Volumes, Snapshots int
	// Transfer is the transfer form's target, kept on an error.
	Transfer string
}

// loadOffboard fills the offboarding card of a disabled user's page.
func (u *UI) loadOffboard(ctx context.Context, v *userView, us auth.User) error {
	o := &offboardView{Held: us.Held(), HoldReason: us.HoldReason, Done: us.Offboarded(), Kept: us.OffboardKept}
	if !us.VolumesDeleteAfter.IsZero() {
		o.DeleteAt, o.DeleteDay = dateOf(us.VolumesDeleteAfter), us.VolumesDeleteAfter.UTC().Format(time.DateOnly)
	}
	if o.Held {
		o.HoldAt = dateOf(us.HoldAt)
		if by, err := u.auth.GetUser(ctx, us.HoldBy); err == nil {
			o.HoldBy = by.Username
		}
	}
	if o.Done {
		o.Offboarded = dateOf(us.OffboardedAt)
	}
	if u.vms != nil {
		servers, err := u.vms.List(ctx, vms.Filter{OwnerID: us.ID})
		if err != nil {
			return err
		}
		o.Servers = len(servers)
		vols, err := u.vms.Volumes(ctx, us.ID)
		if err != nil {
			return err
		}
		o.Volumes = len(vols)
		snaps, err := u.vms.Snapshots(ctx, us.ID)
		if err != nil {
			return err
		}
		o.Snapshots, o.Counted = len(snaps), true
	}
	v.Offboard = o
	return nil
}

var (
	errNoDate     = errors.New("ui: no deletion date")
	errNoTransfer = errors.New("ui: no transfer target")
)

// offboardError is the message of an offboarding form's error, or 0.
func offboardError(err error) (int, string) {
	if te, ok := errors.AsType[*vms.TransferError](err); ok {
		return http.StatusConflict, "Can't transfer: " + te.Problem + "."
	}
	switch {
	case errors.Is(err, errNoDate):
		return http.StatusBadRequest, "Choose a date."
	case errors.Is(err, errNoTransfer):
		return http.StatusBadRequest, "Enter the username of the user who gets the volumes."
	case errors.Is(err, auth.ErrNotDisabled):
		return http.StatusConflict, "The user isn't disabled. Reload the page."
	case errors.Is(err, auth.ErrOffboarded):
		return http.StatusConflict, "The user's data was already deleted."
	case errors.Is(err, auth.ErrNotHeld):
		return http.StatusConflict, "The user has no offboarding hold. Reload the page."
	}
	return 0, ""
}

func (u *UI) setOffboardDate(w http.ResponseWriter, r *http.Request) {
	if fp := parseForm(w, r, maxFormBody); fp != nil {
		u.showUser(w, r, "", "", fp, nil)
		return
	}
	day, err := time.Parse(time.DateOnly, strings.TrimSpace(r.PostForm.Get("delete_after")))
	if err != nil {
		u.showUser(w, r, "", "", errNoDate, nil)
		return
	}
	if _, err := u.auth.SetDeleteAfter(r.Context(), chi.URLParam(r, "id"), day.UTC()); err != nil {
		u.showUser(w, r, "", "", err, nil)
		return
	}
	userSaved(w, r, "offboard_date")
}

func (u *UI) holdOffboarding(w http.ResponseWriter, r *http.Request) {
	if fp := parseForm(w, r, maxFormBody); fp != nil {
		u.showUser(w, r, "", "", fp, nil)
		return
	}
	if _, err := u.auth.SetHold(r.Context(), principal(r), chi.URLParam(r, "id"), r.PostForm.Get("reason")); err != nil {
		u.showUser(w, r, "", "", err, nil)
		return
	}
	userSaved(w, r, "held")
}

func (u *UI) releaseOffboarding(w http.ResponseWriter, r *http.Request) {
	if fp := parseForm(w, r, maxFormBody); fp != nil {
		u.showUser(w, r, "", "", fp, nil)
		return
	}
	if _, err := u.auth.ReleaseHold(r.Context(), chi.URLParam(r, "id")); err != nil {
		u.showUser(w, r, "", "", err, nil)
		return
	}
	userSaved(w, r, "released")
}

func (u *UI) transferVolumes(w http.ResponseWriter, r *http.Request) {
	if fp := parseForm(w, r, maxFormBody); fp != nil {
		u.showUser(w, r, "", "", fp, nil)
		return
	}
	if u.vms == nil {
		http.NotFound(w, r)
		return
	}
	name := strings.TrimSpace(r.PostForm.Get("to"))
	keep := func(v *userView) {
		if v.Offboard != nil {
			v.Offboard.Transfer = name
		}
	}
	if name == "" {
		u.showUser(w, r, "", "", errNoTransfer, keep)
		return
	}
	to, err := u.auth.UserByName(r.Context(), name)
	if errors.Is(err, auth.ErrNotFound) {
		err = errNoSuchUser
	}
	if err == nil {
		_, err = u.vms.TransferUserData(r.Context(), chi.URLParam(r, "id"), to.ID, r.PostForm.Get("override_quota") == "on")
	}
	if err != nil {
		u.showUser(w, r, "", "", err, keep)
		return
	}
	userSaved(w, r, "transferred")
}
