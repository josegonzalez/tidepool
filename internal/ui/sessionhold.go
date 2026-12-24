package ui

import (
	"errors"
	"net/http"

	"github.com/go-chi/chi/v5"

	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/recording"
	"github.com/josegonzalez/tidepool/internal/recording/recordingapi"
)

// The session page's legal hold card (PRD §7.30.4), for admins: whether
// the recording is held, why, by whom and since when, with a form that
// places the hold with a reason or lifts it. The form posts to the
// card's fragment, which answers the card again, or the page without
// JavaScript.

// holdView is the legal hold card.
type holdView struct {
	// Href is the card's fragment, which the form posts to.
	Href   string
	Held   bool
	Reason string
	By     string
	Since  dateText
	// Deleting says the recording's deletion has begun or is done, so
	// it can't be held.
	Deleting bool
	// Error says why the last change was refused; Value is the reason
	// typed.
	Error, Value string
	MaxReason    int
}

// holdOf returns the session's legal hold card for an admin, nil for
// anyone else or a session without a recording.
func holdOf(r *http.Request, s recording.Session) *holdView {
	rec := s.Recording
	if rec == nil || !auth.FromContext(r.Context()).ActsAsAdmin() {
		return nil
	}
	v := &holdView{Href: sessionsPage + "/" + s.ID + "/hold", Held: rec.LegalHold, MaxReason: recording.MaxHoldReason,
		Deleting: rec.State == recording.StateDeleted || !rec.DeletingAt.IsZero()}
	if rec.LegalHold {
		v.Reason, v.By, v.Since = rec.Hold.Reason, rec.Hold.ByName, optDate(rec.Hold.At)
	}
	return v
}

// holdMessages say why a hold change was refused.
var holdMessages = map[error]string{
	recording.ErrHoldReason: "Give a reason of at most 500 characters.",
	recording.ErrDeleting:   "The recording's deletion from the archive has begun, so it can't be held: its archived copy may be gone already.",
	recording.ErrDeleted:    "The recording was deleted under its retention.",
	recording.ErrNotHeld:    "The recording isn't under legal hold any more.",
}

// sessionHold places (action place) or lifts (action lift) the
// recording's legal hold and answers the card.
func (u *UI) sessionHold(w http.ResponseWriter, r *http.Request) {
	p := auth.FromContext(r.Context())
	s, err := recordingapi.Visible(r.Context(), u.sessions, p, chi.URLParam(r, "id"))
	if errors.Is(err, recording.ErrNotFound) || (err == nil && s.Recording == nil) || (err == nil && !p.ActsAsAdmin()) {
		http.Error(w, "No such session.", http.StatusNotFound)
		return
	}
	if err != nil {
		u.fragmentFailed(w, err)
		return
	}
	reason := r.FormValue("reason")
	if r.FormValue("action") == "lift" {
		_, err = u.sessions.LiftHold(r.Context(), s.Recording.ID, reason)
	} else {
		_, _, err = u.sessions.PlaceHold(r.Context(), s.Recording.ID, reason, p.User.ID)
	}
	var msg string
	for e, m := range holdMessages {
		if errors.Is(err, e) {
			msg, err = m, nil
		}
	}
	if err != nil {
		u.fragmentFailed(w, err)
		return
	}
	if r.Header.Get("HX-Request") == "" {
		// Without JavaScript the page shows the card again.
		http.Redirect(w, r, sessionsPage+"/"+s.ID, http.StatusSeeOther)
		return
	}
	if s, err = u.sessions.Get(r.Context(), s.ID); err != nil {
		u.fragmentFailed(w, err)
		return
	}
	v := holdOf(r, s)
	if msg != "" {
		v.Error, v.Value = msg, reason
	}
	u.renderFragment(w, "session-hold", v)
}
