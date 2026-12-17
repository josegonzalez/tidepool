package ui

import "net/http"

// ContentSecurityPolicy is the policy on every UI response. Scripts,
// styles, fonts and connections (fetch, SSE and WebSockets) come only from
// the server itself: no inline scripts or styles, and no eval, which
// Alpine's CSP build and htmx with allowEval off don't need. Images may
// also be data: URLs, for the CSS's inline SVG textures. Pages can't be
// framed (frame-ancestors), forms post only to the server, and <base> and
// plugins are off.
//
// Templates must not use style attributes or inline <script> and <style>
// elements, and Alpine expressions must stay within what the CSP build
// evaluates (docs/development.md).
const ContentSecurityPolicy = "default-src 'self'; " +
	"script-src 'self'; " +
	"style-src 'self'; " +
	"img-src 'self' data:; " +
	"font-src 'self'; " +
	"connect-src 'self'; " +
	"object-src 'none'; " +
	"base-uri 'none'; " +
	"form-action 'self'; " +
	"frame-ancestors 'none'"

// SecurityHeaders sets the security headers on every response it wraps:
// the Content-Security-Policy, X-Frame-Options DENY for browsers without
// frame-ancestors, a Referrer-Policy that sends no referrer to other
// sites, and nosniff so responses are only used as their declared type.
// A handler that needs a different policy, such as a page with a
// terminal, replaces the header before it writes.
func SecurityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", ContentSecurityPolicy)
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "same-origin")
		h.Set("X-Content-Type-Options", "nosniff")
		next.ServeHTTP(w, r)
	})
}
