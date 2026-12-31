package ui

import (
	"bytes"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"unicode/utf8"

	"github.com/josegonzalez/tidepool/internal/activity"
	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/visible"
)

// homeView is the activity page: the user's server cards, then the
// feed. Refused says a card's action was refused.
type homeView struct {
	Refused string
	// Warnings are the quota warnings of a card's start (§7.21.1).
	Warnings []string
	Cards    *cardsView
	Feed     *feedView
}

// home serves the activity page (PRD §14.2): the user's server cards,
// then the activity feed. An htmx request that targets the feed (its
// filters, or a reload after the live stream reset) gets the feed's
// section alone.
func (u *UI) home(w http.ResponseWriter, r *http.Request) {
	w.Header().Add("Vary", "HX-Request, HX-Target")
	fragment := r.Header.Get("HX-Request") == "true" && r.Header.Get("HX-Target") == feedTarget
	if r.Header.Get("HX-Request") == "true" && r.Header.Get("HX-Target") == cardsTarget {
		// The cards reload on their own, without the feed. Signed out,
		// as when the session ended while the page was open, they are
		// refused as the feed is, so htmx keeps the cards shown rather
		// than swap in an empty list.
		if auth.FromContext(r.Context()) == nil {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			http.Error(w, "Sign in to see servers.", http.StatusUnauthorized)
			return
		}
		cards, err := u.serverCards(r)
		if err != nil {
			u.logger.Error("reading the server cards", slog.String("error", err.Error()))
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			http.Error(w, "The page could not be rendered.", http.StatusInternalServerError)
			return
		}
		u.renderFragment(w, "server-cards", cards)
		return
	}
	v, err := u.viewerFn(r)
	if err != nil {
		if fragment || !errors.Is(err, activity.ErrUnauthenticated) {
			u.viewerRefused(w, err)
			return
		}
		// Nobody is signed in: the page shows a sign-in prompt in place
		// of the feed.
		u.renderPage(w, r, "home", pageData{Title: "Activity", Nav: nav("Activity"),
			Page: &homeView{Cards: &cardsView{}, Feed: &feedView{SignedOut: true}}})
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
	cards, err := u.serverCards(r)
	if err != nil {
		u.logger.Error("reading the server cards", slog.String("error", err.Error()))
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		http.Error(w, "The page could not be rendered.", http.StatusInternalServerError)
		return
	}
	u.renderPage(w, r, "home", pageData{Title: "Activity", Nav: nav("Activity"), Page: &homeView{Refused: u.homeRefusal(r),
		Warnings: u.homeWarnings(r), Cards: cards, Feed: feed}})
}

// renderPage fills in what every page shares (the theme and the account
// menu) and writes the page with status 200, or a plain 500 when it can't
// be rendered.
func (u *UI) renderPage(w http.ResponseWriter, r *http.Request, name string, data pageData) {
	u.renderStatus(w, r, http.StatusOK, name, data)
}

// accountFor is the account menu for the request's principal.
func accountFor(r *http.Request) account {
	p := auth.FromContext(r.Context())
	if p == nil {
		return signedOut
	}
	name := p.User.DisplayName
	if name == "" {
		name = p.User.Username
	}
	initial, _ := utf8.DecodeRuneInString(name)
	if visible.Text(string(initial)) != string(initial) {
		initial, _ = utf8.DecodeRuneInString(p.User.Username)
	}
	return account{
		Name: name, Initial: strings.ToUpper(string(initial)),
		Links: []link{{Label: "Account", Href: "/account"}},
		// Proxy users sign out at the proxy.
		SignOut: p.Method == auth.MethodSession,
	}
}

// navFor leaves the Admin link out of the top bar's links for anyone
// but an admin, who alone can open the admin pages.
func navFor(r *http.Request, links []link) []link {
	if p := auth.FromContext(r.Context()); p != nil && p.IsAdmin() {
		return links
	}
	out := links[:0:0]
	for _, l := range links {
		if l.Label != "Admin" {
			out = append(out, l)
		}
	}
	return out
}

// renderStatus is renderPage with another status.
func (u *UI) renderStatus(w http.ResponseWriter, r *http.Request, status int, name string, data pageData) {
	data.Theme = themeFrom(r)
	data.Account = accountFor(r)
	data.Nav = navFor(r, data.Nav)
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	// Pages show per-user data; never keep them in a shared cache.
	h.Set("Cache-Control", "no-store")
	var buf bytes.Buffer
	if err := u.pages.render(&buf, name, data); err != nil {
		u.logger.Error("rendering a page", slog.String("page", name), slog.String("error", err.Error()))
		h.Set("Content-Type", "text/plain; charset=utf-8")
		http.Error(w, "The page could not be rendered.", http.StatusInternalServerError)
		return
	}
	w.WriteHeader(status)
	_, _ = buf.WriteTo(w)
}
