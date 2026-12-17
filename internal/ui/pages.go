package ui

import (
	"log/slog"
	"net/http"
)

// home serves the activity page (PRD §14.2). It shows the empty states
// until servers and the activity feed exist.
func (u *UI) home(w http.ResponseWriter, r *http.Request) {
	u.renderPage(w, r, "home", pageData{Title: "Activity", Nav: nav("Activity")})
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
