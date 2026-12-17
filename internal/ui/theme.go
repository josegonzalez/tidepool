package ui

import "net/http"

// The theme modes (PRD §12): Auto follows the system's light or dark
// setting; Light and Dark pin one. The theme switch stores the choice in
// the tidepool_theme cookie (static/js/00-shell.js), and the server reads
// it to render <html data-theme>, so a page never flashes the wrong theme
// and needs no inline script.
const (
	themeCookie = "tidepool_theme"
	themeAuto   = "auto"
	themeLight  = "light"
	themeDark   = "dark"
)

// themeFrom returns the request's theme from its cookie, or Auto when it
// has none or an unknown value.
func themeFrom(r *http.Request) string {
	c, err := r.Cookie(themeCookie)
	if err != nil {
		return themeAuto
	}
	switch c.Value {
	case themeLight, themeDark:
		return c.Value
	}
	return themeAuto
}
