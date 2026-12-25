package ui

import (
	"errors"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/recording"
	"github.com/josegonzalez/tidepool/internal/recording/recordingapi"
)

// The session page's archive card (PRD §7.16): where the recording is
// (on this server's disk, in the archive, or deleted), when its copies
// are deleted, and, for an archived recording whose local copy is gone,
// a button that fetches it back. While it is fetched the card polls its
// own fragment every second with the progress, and reloads the page
// once the recording is on the disk, so the player loads.

// archiveView is the archive card.
type archiveView struct {
	SessionID string
	// Href is the card's fragment, which the button posts to.
	Href string
	// State is the recording's state: local, archived, rehydrated or
	// deleted.
	State  string
	OnDisk bool
	// ArchivedAt, LocalUntil, DeleteAt and DeletedAt are set when they
	// apply.
	ArchivedAt, LocalUntil, DeleteAt, DeletedAt dateText
	Held                                        bool
	// ArchiveAfter, Local and Archive are the recording's own retention
	// (§7.16): its template's values when its session started, the
	// global ones for those it didn't store, and the floor.
	ArchiveAfter, Local, Archive string
	// CanFetch offers the button: archived and not on the disk.
	CanFetch bool
	// Unavailable says the recording is in an archive backend that
	// isn't configured now, in place of the button.
	Unavailable bool
	// Fetch is how fetching it back is going, when it was asked for.
	Fetch *fetchView
	// Reload says the copy has landed, so the page reloads.
	Reload bool
}

// fetchView is a rehydrate's progress.
type fetchView struct {
	State, Fetched, Size, Error string
	Percent                     int
	// Polling is set while it is queued or running.
	Polling bool
}

// optDate is dateOf, empty for the zero time.
func optDate(t time.Time) dateText {
	if t.IsZero() {
		return dateText{}
	}
	return dateOf(t)
}

// archiveOf returns the session's archive card, nil without a closed
// recording.
func (u *UI) archiveOf(r *http.Request, s recording.Session) *archiveView {
	rec := s.Recording
	if rec == nil || rec.State == recording.StateRecording {
		return nil
	}
	// Only those who see legal holds learn of one: for everyone else a
	// held recording shows the dates it would have without it (§7.30.4).
	full := recordingapi.FullView(r.Context(), recordingapi.Perms(u.perms), auth.FromContext(r.Context()))
	sch := u.sessions.UnheldSchedule(s)
	if full {
		sch = u.sessions.Schedule(s)
	}
	v := &archiveView{SessionID: s.ID, Href: sessionsPage + "/" + s.ID + "/rehydrate", State: rec.State, OnDisk: rec.OnDisk(),
		ArchivedAt: optDate(rec.ArchivedAt), LocalUntil: optDate(sch.LocalDeleteAt), DeleteAt: optDate(sch.DeleteAt),
		DeletedAt: optDate(rec.DeletedAt)}
	v.Held = rec.LegalHold && full
	eff := u.sessions.Effective(*rec)
	v.ArchiveAfter, v.Local, v.Archive = config.FormatDuration(eff.ArchiveAfter), config.FormatDuration(eff.Local),
		config.FormatDuration(eff.Archive)
	v.CanFetch = !v.OnDisk && rec.ArchiveRef != "" && (rec.State == recording.StateArchived || rec.State == recording.StateRehydrated)
	if v.CanFetch {
		// Only those who may watch it fetch it back.
		ok, err := recordingapi.SeesShared(r.Context(), auth.FromContext(r.Context()), s, recordingapi.LevelWatch)
		v.CanFetch = ok && err == nil
	}
	if v.CanFetch && u.sessions.ArchiveAvailable(*rec) != nil {
		v.CanFetch, v.Unavailable = false, true
	}
	if v.CanFetch {
		v.Fetch = fetchOf(u.sessions.RehydrateStatus(r.Context(), s), auth.FromContext(r.Context()).IsAdmin())
	}
	return v
}

// fetchOf is a rehydrate's progress; admins see a failure's whole
// error, with an archive script's stderr.
func fetchOf(st recording.RehydrateStatus, admin bool) *fetchView {
	if st.State == "" {
		return nil
	}
	msg := st.Error
	if admin && st.Detail != "" {
		msg = st.Detail
	}
	f := &fetchView{State: st.State, Fetched: size(st.Fetched), Size: size(st.Size), Error: msg,
		Polling: st.State == recording.RehydrateQueued || st.State == recording.RehydrateRunning}
	if st.Size > 0 {
		f.Percent = int(min(st.Fetched*100/st.Size, 100))
	}
	return f
}

// sessionArchive answers the archive card's fragment: GET reads how a
// fetch is going, POST starts one.
func (u *UI) sessionArchive(w http.ResponseWriter, r *http.Request) {
	p := auth.FromContext(r.Context())
	// Fetching a recording back is for those who may watch it: on a
	// shared server, with the grant's watch level (§7.17.1).
	s, err := recordingapi.VisibleFor(r.Context(), u.sessions, p, chi.URLParam(r, "id"), recordingapi.LevelWatch)
	if errors.Is(err, recording.ErrNotFound) || (err == nil && s.Recording == nil) {
		http.Error(w, "No such session.", http.StatusNotFound)
		return
	}
	if err != nil {
		u.fragmentFailed(w, err)
		return
	}
	if r.Method == http.MethodPost {
		actor := p.Actor()
		_, err := u.sessions.Rehydrate(r.Context(), s, &actor, r.FormValue("retry") == "1")
		if err != nil && !errors.Is(err, recording.ErrDeleted) && !errors.Is(err, recording.ErrNotReady) &&
			!errors.Is(err, recording.ErrArchiveUnavailable) {
			u.fragmentFailed(w, err)
			return
		}
		if r.Header.Get("HX-Request") == "" {
			// Without JavaScript the form posts here and the page shows
			// the progress.
			http.Redirect(w, r, sessionsPage+"/"+s.ID, http.StatusSeeOther)
			return
		}
		if s, err = u.sessions.Get(r.Context(), s.ID); err != nil {
			u.fragmentFailed(w, err)
			return
		}
	}
	v := u.archiveOf(r, s)
	if v == nil {
		http.Error(w, "The session has no recording to fetch.", http.StatusConflict)
		return
	}
	if v.OnDisk && r.Header.Get("HX-Request") != "" {
		// The copy has landed: the page reloads with the player.
		w.Header().Set("HX-Refresh", "true")
		v.Reload = true
	}
	u.renderFragment(w, "session-archive", v)
}
