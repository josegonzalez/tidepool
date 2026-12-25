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
	"github.com/josegonzalez/tidepool/internal/permissions"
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
	// IdleChip and LifeChip are the chips' warning classes (§7.22): amber
	// once the timer's warning was sent, red in its last minute.
	IdleChip, LifeChip string
	// Warning is the banner of the server's pending warning, nil when it
	// has none.
	Warning *warningView
}

// warningView is the banner of a server's pending warning (§7.22), from
// the first warning until the action runs or the deadline moves.
type warningView struct {
	// Reason is idle, lifetime or pause, and Text what the banner says:
	// "Stops for being idle in 15 minutes".
	Reason, Text string
	// At is when the action runs or the pause ends.
	At, AtText string
	// Pause and Extend show the banner's buttons, which the viewer may
	// use and the template allows: Pause pauses for as long as is
	// allowed, and Extend extends the lifetime by ExtendBy.
	Pause, Extend bool
	ExtendBy      string
	// ID and Href are the server's, for the buttons' ids and forms, and
	// Back is the page the forms go back to: "home" from a card.
	ID, Href, Back string
}

// extendStep is how far the banner's Extend button extends a lifetime,
// at most what the template's extend.max_total leaves.
const extendStep = time.Hour

// chipClass is a timer chip's warning class at now for a timer at at:
// "chip-danger" in its last minute and "chip-warn" once warned, "" else.
func chipClass(at time.Time, warned bool, now time.Time) string {
	switch {
	case !warned:
		return ""
	case at.Sub(now) <= time.Minute:
		return "chip-danger"
	}
	return "chip-warn"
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
	if w := t.Warning; w != nil {
		at := w.At.UTC()
		text := w.Phrase(now)
		if w.Reason == vms.ReasonPause {
			text = "The " + text
		} else {
			text = strings.ToUpper(text[:1]) + text[1:]
		}
		v.Warning = &warningView{Reason: w.Reason, Text: text, At: at.Format(time.RFC3339), AtText: at.Format("15:04 UTC")}
		v.IdleChip = chipClass(t.IdleAt, w.Reason == vms.ReasonIdle, now)
		v.LifeChip = chipClass(t.LifetimeAt, w.Reason == vms.ReasonLifetime, now)
	}
	return v
}

// warningActions shows the banner's buttons that the forms f allow and
// the template's rules allow, without an admin's override, which the
// timers card's forms offer: Pause before an idle action or the end of a
// pause, and before a lifetime action when a pause holds the lifetime;
// Extend before a lifetime action, by extendStep or what the template
// leaves.
func warningActions(s *serverView, f timerForms, back string) {
	if s.Timers == nil || s.Timers.Warning == nil {
		return
	}
	w := s.Timers.Warning
	w.ID, w.Href, w.Back = s.ID, s.Href, back
	w.Pause = f.CanPause && !f.PauseOff && (w.Reason != vms.ReasonLifetime || f.PauseHoldsLifetime)
	if by := min(extendStep, f.extendLeft); w.Reason == vms.ReasonLifetime && f.CanExtend && !f.ExtendOff && by > 0 {
		w.Extend, w.ExtendBy = true, config.FormatDuration(by)
	}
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
	// extendLeft is ExtendLeft as a duration.
	extendLeft time.Duration
	// PauseHoldsLifetime says a pause holds the lifetime timer too.
	PauseHoldsLifetime bool
	// Admin says the caller may pass the limits, as an override.
	Admin bool
	// NoResume hides the resume form: the server is shared with the
	// viewer without the pause permission (§7.17.1).
	NoResume bool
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
	f.PauseOff, f.ExtendOff, f.PauseHoldsLifetime = !pause.Allowed, !extend.Allowed, pause.HoldsLifetime
	f.CanPause = pause.Allowed || admin
	f.PauseMax = config.FormatDuration(pause.Max.Std())
	f.PauseTotal = config.FormatDuration(pause.MaxTotal.Std())
	f.CanExtend = !v.LifetimeStartedAt.IsZero() && (extend.Allowed || admin)
	f.ExtendMax = config.FormatDuration(extend.MaxTotal.Std())
	f.extendLeft = max(extend.MaxTotal.Std()-v.LifetimeExtension, 0)
	f.ExtendLeft = config.FormatDuration(f.extendLeft)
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
func (u *UI) timerAction(field, permission string, do func(r *http.Request, v vms.VM, p *auth.Principal) error) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if fp := parseForm(w, r, maxFormBody); fp != nil {
			http.Error(w, fp.msg, fp.status)
			return
		}
		ctx := r.Context()
		p := auth.FromContext(ctx)
		// A user the server is shared with needs the permission; without
		// one named, the form is its owner's and admins' alone.
		var v vms.VM
		var err error
		if permission == "" {
			v, err = vmsapi.Visible(ctx, u.vms, p, chi.URLParam(r, "id"))
		} else {
			v, _, err = vmsapi.Allowed(ctx, u.vms, p, chi.URLParam(r, "id"), permission)
		}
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
		if r.PostForm.Get("back") == "home" {
			seeOther(w, "/")
			return
		}
		seeOther(w, serversPage+"/"+v.ID)
	}
}

func (u *UI) pauseServer(w http.ResponseWriter, r *http.Request) {
	u.timerAction("pause", permissions.ServerPause, func(r *http.Request, v vms.VM, p *auth.Principal) error {
		d, err := formDuration(r, "duration")
		if err != nil {
			return err
		}
		_, _, err = u.vms.Pause(r.Context(), v.ID, vms.PauseRequest{Duration: d, By: p.User.ID, Admin: p.ActsAsAdmin()})
		return err
	})(w, r)
}

func (u *UI) resumeServer(w http.ResponseWriter, r *http.Request) {
	u.timerAction("pause", permissions.ServerPause, func(r *http.Request, v vms.VM, p *auth.Principal) error {
		_, err := u.vms.Unpause(r.Context(), v.ID, p.User.ID)
		return err
	})(w, r)
}

func (u *UI) extendServer(w http.ResponseWriter, r *http.Request) {
	u.timerAction("extend", "", func(r *http.Request, v vms.VM, p *auth.Principal) error {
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
