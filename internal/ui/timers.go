package ui

import (
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/vms"
	"github.com/josegonzalez/tidepool/internal/vms/vmsapi"
)

// A server's timers on its pages (PRD §7.7.2, §7.8, §14.2, §14.3): the
// cards' chips, and the detail page's timers card with the pause and
// extend forms. Admins may pass the template's limits; the forms say
// so, and the pause and the activity feed name the override.

// timersView is a server's timers as the pages show them.
type timersView struct {
	// Idle and Life are how long until each action runs, "" when it
	// doesn't, with the action they take.
	Idle, IdleAction string
	Life, LifeAction string
	// Offline says the idle action waits for the agent's offline grace.
	Offline bool
	// Extended is how far the lifetime was extended, "" for none.
	Extended string
	// Paused is the pause in force.
	Paused        bool
	PausedUntil   string
	PausedUntilAt string
	PausedBy      string
	PauseOverride bool
	HoldsLifetime bool
}

// left writes how long until a timer as its chip does: 45s, 52m, 3h 5m,
// 2d 4h.
func left(d time.Duration) string {
	d = max(d, 0).Round(time.Second)
	switch {
	case d < time.Minute:
		return strconv.Itoa(int(d/time.Second)) + "s"
	case d < time.Hour:
		return strconv.Itoa(int(d/time.Minute)) + "m"
	case d < 24*time.Hour:
		return strconv.Itoa(int(d/time.Hour)) + "h " + strconv.Itoa(int(d%time.Hour/time.Minute)) + "m"
	}
	return strconv.Itoa(int(d/(24*time.Hour))) + "d " + strconv.Itoa(int(d%(24*time.Hour)/time.Hour)) + "h"
}

// viewTimers returns t as the pages show it at now, nil for a server
// without timers: terminated, or whose template is gone.
func viewTimers(t vms.Timers, now time.Time) *timersView {
	if t == (vms.Timers{}) {
		return nil
	}
	v := &timersView{IdleAction: t.IdleAction, LifeAction: t.LifetimeAction, Offline: t.Offline}
	if !t.IdleAt.IsZero() {
		v.Idle = left(t.IdleAt.Sub(now))
	}
	if !t.LifetimeAt.IsZero() {
		v.Life = left(t.LifetimeAt.Sub(now))
	}
	if t.LifetimeExtension > 0 {
		v.Extended = config.FormatDuration(t.LifetimeExtension)
	}
	if p := t.Pause; p != nil {
		at := p.ExpiresAt.UTC()
		v.Paused, v.PausedBy, v.PauseOverride, v.HoldsLifetime = true, p.SetByName, p.Override, p.HoldsLifetime
		v.PausedUntil, v.PausedUntilAt = at.Format("Jan 2 15:04 UTC"), at.Format(time.RFC3339)
	}
	return v
}

// timerForms are the detail page's pause and extend forms.
type timerForms struct {
	CanPause, CanExtend bool
	// PauseMax is the template's longest pause and PauseTotal the most
	// a server may spend paused in a lifetime and in a month; PauseOff
	// says the template doesn't allow pausing, so only an admin's
	// override can.
	PauseMax, PauseTotal string
	PauseOff             bool
	// ExtendLeft is how much the template's extend.max_total still
	// allows, and ExtendMax that total; ExtendOff says the template
	// doesn't allow extending.
	ExtendLeft, ExtendMax string
	ExtendOff             bool
	// Admin says the caller may pass the limits, as an override.
	Admin bool
	// Field names the form an error is about: pause or extend.
	Field string
}

// timerForms returns the detail page's forms for v, for a caller who
// may pass the limits when admin.
func (u *UI) timerForms(r *http.Request, v vms.VM, admin bool) (timerForms, error) {
	f := timerForms{Admin: admin}
	if slices.Contains([]vms.State{vms.StateTerminating, vms.StateTerminated, vms.StateFailed}, v.State) {
		return f, nil
	}
	pause, extend, err := u.vms.Rules(r.Context(), v)
	if err != nil {
		return f, err
	}
	f.PauseOff, f.ExtendOff = !pause.Allowed, !extend.Allowed
	f.CanPause = pause.Allowed || admin
	f.PauseMax = config.FormatDuration(pause.Max.Std())
	f.PauseTotal = config.FormatDuration(pause.MaxTotal.Std())
	f.CanExtend = !v.LifetimeStartedAt.IsZero() && (extend.Allowed || admin)
	f.ExtendMax = config.FormatDuration(extend.MaxTotal.Std())
	f.ExtendLeft = config.FormatDuration(max(extend.MaxTotal.Std()-v.LifetimeExtension, 0))
	return f, nil
}

// timerError returns a refused pause, unpause or extension as the page
// says it, with its status, or a 0 status for a failure it can't
// explain.
func timerError(err error) (int, string) {
	if ie, ok := errors.AsType[*vms.InvalidError](err); ok {
		return http.StatusBadRequest, "The " + strings.ReplaceAll(ie.Field, "_", " ") + " is not valid: " + ie.Problem + "."
	}
	switch {
	case errors.Is(err, vms.ErrState):
		return http.StatusConflict, "The server's state doesn't allow this."
	case errors.Is(err, vms.ErrPauseOff):
		return http.StatusConflict, "The server's template doesn't allow pausing."
	case errors.Is(err, vms.ErrExtendOff):
		return http.StatusConflict, "The server's template doesn't allow extending its lifetime."
	case errors.Is(err, vms.ErrNotPaused):
		return http.StatusConflict, "The server isn't paused."
	case errors.Is(err, vms.ErrNoLifetime):
		return http.StatusConflict, "The server's lifetime hasn't begun: it begins when the server next runs."
	}
	return 0, ""
}

// formDuration reads a form's duration field: empty is 0.
func formDuration(r *http.Request, field string) (time.Duration, error) {
	s := strings.TrimSpace(r.PostForm.Get("duration"))
	if s == "" {
		return 0, nil
	}
	d, err := config.ParseDuration(s)
	if err != nil || d <= 0 {
		return 0, &vms.InvalidError{Field: field, Problem: "must be a duration above 0, such as 2h"}
	}
	return d, nil
}

// timerAction returns the handler of a pause, unpause or extension from
// the detail page: it acts through the service with the API's access
// rules and goes back to the page, or shows the page with why it was
// refused.
func (u *UI) timerAction(field string, do func(r *http.Request, v vms.VM, p *auth.Principal) error) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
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
		if err := do(r, v, p); err != nil {
			status, msg := timerError(err)
			if status == 0 {
				u.serversFailed(w, r, err)
				return
			}
			cursor := u.feed.Hub().Cursor()
			if cur, gerr := u.vms.Get(ctx, v.ID); gerr == nil {
				v = cur
			}
			u.serverDetailWith(w, r, v, cursor, status, "", detailError{Message: msg, Field: field})
			return
		}
		seeOther(w, serversPage+"/"+v.ID)
	}
}

func (u *UI) pauseServer(w http.ResponseWriter, r *http.Request) {
	u.timerAction("pause", func(r *http.Request, v vms.VM, p *auth.Principal) error {
		d, err := formDuration(r, "duration")
		if err != nil {
			return err
		}
		_, _, err = u.vms.Pause(r.Context(), v.ID, vms.PauseRequest{Duration: d, By: p.User.ID, Admin: p.ActsAsAdmin()})
		return err
	})(w, r)
}

func (u *UI) resumeServer(w http.ResponseWriter, r *http.Request) {
	u.timerAction("pause", func(r *http.Request, v vms.VM, p *auth.Principal) error {
		_, err := u.vms.Unpause(r.Context(), v.ID, p.User.ID)
		return err
	})(w, r)
}

func (u *UI) extendServer(w http.ResponseWriter, r *http.Request) {
	u.timerAction("extend", func(r *http.Request, v vms.VM, p *auth.Principal) error {
		d, err := formDuration(r, "duration")
		if err != nil {
			return err
		}
		if d == 0 {
			return &vms.InvalidError{Field: "duration", Problem: "must be given, such as 2h"}
		}
		_, _, err = u.vms.Extend(r.Context(), v.ID, vms.ExtendRequest{Duration: d, By: p.User.ID, Admin: p.ActsAsAdmin()})
		return err
	})(w, r)
}
