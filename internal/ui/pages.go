package ui

import (
	"errors"
	"log/slog"
	"net/http"

	"github.com/josegonzalez/tidepool/internal/activity"
)

// home serves the activity page (PRD §14.2): the server cards' empty
// state until servers exist (M5.4), then the activity feed. An htmx
// request that targets the feed (its filters, or a reload after the live
// stream reset) gets the feed's section alone.
func (u *UI) home(w http.ResponseWriter, r *http.Request) {
	w.Header().Add("Vary", "HX-Request, HX-Target")
	fragment := r.Header.Get("HX-Request") == "true" && r.Header.Get("HX-Target") == feedTarget
	v, err := u.viewerFn(r)
	if err != nil {
		if fragment || !errors.Is(err, activity.ErrUnauthenticated) {
			u.viewerRefused(w, err)
			return
		}
		// Nobody is signed in: the page shows a sign-in prompt in place
		// of the feed.
		u.renderPage(w, r, "home", pageData{Title: "Activity", Nav: nav("Activity"), Page: &feedView{SignedOut: true}})
		return
	}
	f, err := feedFilter(r, v)
	if err != nil {
		// A hand-edited query falls back to the default filters.
		r.URL.RawQuery = ""
		f, _ = feedFilter(r, v)
	}
	feed := &feedView{}
	feed.setOptions(f)
	if u.feed != nil {
		if feed, err = u.loadFeed(r, f); err != nil {
			u.logger.Error("reading the activity feed", slog.String("error", err.Error()))
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			http.Error(w, "The page could not be rendered.", http.StatusInternalServerError)
			return
		}
	}
	if fragment {
		u.renderFragment(w, "activity", feed)
		return
	}
	u.renderPage(w, r, "home", pageData{Title: "Activity", Nav: nav("Activity"), Page: feed})
}

// renderPage fills in what every page shares (the theme and the account
// menu) and writes the page, or a plain 500 when it can't be rendered.
func (u *UI) renderPage(w http.ResponseWriter, r *http.Request, name string, data pageData) {
	data.Theme = themeFrom(r)
	data.Account = signedOut
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	// Pages will show per-user data; never keep them in a shared cache.
	h.Set("Cache-Control", "no-store")
	if err := u.pages.render(w, name, data); err != nil {
		u.logger.Error("rendering a page", slog.String("page", name), slog.String("error", err.Error()))
		h.Set("Content-Type", "text/plain; charset=utf-8")
		http.Error(w, "The page could not be rendered.", http.StatusInternalServerError)
	}
}
