package auth

import (
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/server"
)

// PasswordPage is the UI page that changes a temporary password.
const PasswordPage = "/account/password"

// LoginPage is the UI's sign-in page.
const LoginPage = "/login"

// staticRoute is the route of the UI's static files, and loginRoute the
// sign-in page's.
const (
	staticRoute = "GET /static/*"
	loginRoute  = "GET " + LoginPage
)

// Middleware is the gate for every request to the main router (for
// server.Options.Middleware, after the audit log's): it finds the
// request's principal and puts it in the context and as the audit actor;
// refuses cross-origin writes from browsers (403 cross_origin, by
// Sec-Fetch-Site and Origin); and refuses a request without a principal
// unless its route is public: API requests with 401, page requests with a
// redirect to the sign-in page. A signed-in request must then satisfy
// its route's Rule (DefaultRules): admin only, browser only, the API
// token's scope and the developer's permissions; a route without a rule
// is refused. A session with a temporary password may only change it,
// read the account and sign out. Paths no route matches
// answer 401 to callers without a principal, so only signed-in callers
// learn which paths exist.
func (s *Service) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !safeMethod(r.Method) {
			if err := s.cop.Check(r); err != nil {
				server.WriteError(w, http.StatusForbidden, "cross_origin", "Cross-origin requests that change things are refused.")
				return
			}
		}
		s.warnForwarded(r)
		route := s.route(r)
		rule, ruled := s.rules[route]
		// The invite pages, static files, the sign-in page and paths no
		// route matches never create a proxy account or refuse a proxy
		// name: the invite page's static files, or the browser's own
		// requests such as /favicon.ico, would otherwise create the
		// account before an invite could link the name. The account is
		// created on the name's first other request.
		linking := rule.ProxyLink || route == "" || route == staticRoute || route == loginRoute
		p, pending, err := s.authenticate(w, r, linking)
		if d, ok := errors.AsType[*Denial](err); ok {
			typ := d.TargetType
			if typ == "" {
				typ = "user"
			}
			s.recordFailure(r, d.Action, audit.Target{Type: typ, Name: d.Target}, map[string]any{"reason": d.Reason}, d.Status, d.Code)
			server.WriteError(w, d.Status, d.Code, d.Message)
			return
		}
		if err != nil {
			s.logger.Error("auth: finding the principal failed", slog.String("error", err.Error()),
				slog.String("request_id", server.RequestID(r.Context())))
			server.WriteError(w, http.StatusInternalServerError, "internal_error", "The server failed; the request ID names it in the server log.")
			return
		}
		ctx := r.Context()
		if p != nil {
			ctx = audit.WithActor(WithPrincipal(ctx, p), p.Actor())
			r = r.WithContext(ctx)
		}
		if pending.name != "" && rule.ProxyLink {
			r = r.WithContext(withProxyIdentity(ctx, pending))
		}
		switch {
		case rule.Public:
		case p == nil && route == "" && pending.name != "":
			// No redirect to the sign-in page, which would follow up
			// a stray request for a proxy name that has no account.
			server.WriteError(w, http.StatusNotFound, "not_found", "Not found.")
			return
		case p == nil:
			s.unauthorized(w, r)
			return
		case p.MustChangePassword() && !rule.MustChangeOK:
			s.mustChange(w, r)
			return
		case route == "":
			// No route matches: the router answers 404 or 405.
		case !ruled || rule.agentRule():
			// An agent route is served only by the agent listener.
			s.noRule(w, r, route)
			return
		case !s.allowed(w, r, p, rule):
			return
		}
		// Public routes don't slide the session: their responses, such as
		// static files and the OIDC documents, may be cached publicly
		// and must not carry the session cookie.
		if p != nil && !rule.Public {
			s.slide(w, r, p)
		}
		next.ServeHTTP(w, r)
	})
}

// ForwardedWarnInterval is the least time between two warnings that a
// request came with X-Forwarded-For while auth.proxy.trusted_proxies is
// unset.
const ForwardedWarnInterval = time.Hour

// warnForwarded warns, at most once per ForwardedWarnInterval, that a
// request arrived through a reverse proxy the server doesn't trust: every
// client then shares the proxy's address, and so one sign-in rate limit.
func (s *Service) warnForwarded(r *http.Request) {
	if r.Header.Get("X-Forwarded-For") == "" || s.cfg().Auth.Proxy.TrustsForwardedHeaders() {
		return
	}
	if s.warn.allow("forwarded_untrusted", ForwardedWarnInterval, s.clock.Now()) {
		s.logger.Warn("auth: a request came with X-Forwarded-For but auth.proxy.trusted_proxies is unset; "+
			"every client behind the proxy shares one address and one rate limit", slog.String("peer", r.RemoteAddr))
	}
}

func safeMethod(m string) bool {
	return m == http.MethodGet || m == http.MethodHead || m == http.MethodOptions
}

// route returns "METHOD /pattern" for the route r will match, or "".
func (s *Service) route(r *http.Request) string {
	rc := chi.RouteContext(r.Context())
	if rc == nil || rc.Routes == nil {
		return ""
	}
	method := r.Method
	if method == http.MethodHead {
		// GetHead answers HEAD wherever GET is.
		method = http.MethodGet
	}
	path := r.URL.RawPath
	if path == "" {
		path = r.URL.Path
	}
	pattern := rc.Routes.Find(chi.NewRouteContext(), method, path)
	if pattern == "" {
		return ""
	}
	return method + " " + pattern
}

// authenticate tries the extra authenticators, then the proxy header,
// then the session cookie. On a public route (linking), a trusted proxy
// user name that signs into no account is returned as proxyName, without
// a principal; Middleware keeps it for ProxyLink routes.
func (s *Service) authenticate(w http.ResponseWriter, r *http.Request, linking bool) (p *Principal, pending pendingProxy, err error) {
	for _, a := range s.extra {
		if p, err := a.Authenticate(w, r); p != nil || err != nil {
			return p, pendingProxy{}, err
		}
	}
	if p, pp, err := s.resolveProxy(r, linking); p != nil || pp.name != "" || err != nil {
		return p, pp, err
	}
	p, err = s.resolveSession(r)
	return p, pendingProxy{}, err
}

func isAPI(r *http.Request) bool { return strings.HasPrefix(r.URL.Path, "/api/") }

// pageRequest reports whether r is a browser's request for a page, or a
// plain form post from one, which gets a redirect rather than an error.
// htmx requests and event streams (EventSource asks for
// text/event-stream) get the error.
func pageRequest(r *http.Request) bool {
	return !isAPI(r) && (r.Method == http.MethodGet || formPost(r)) && r.Header.Get("HX-Request") == "" &&
		!strings.Contains(r.Header.Get("Accept"), "text/event-stream")
}

// formPost reports whether r is a browser's form post.
func formPost(r *http.Request) bool {
	return r.Method == http.MethodPost && strings.HasPrefix(r.Header.Get("Content-Type"), "application/x-www-form-urlencoded")
}

// returnTo is the page to go back to after signing in: the page asked for,
// or for a form post, the page the form was on.
func returnTo(r *http.Request) string {
	if r.Method == http.MethodGet {
		return SafeNext(r.URL.RequestURI())
	}
	ref, err := url.Parse(r.Referer())
	if err != nil || ref.Host != r.Host {
		return "/"
	}
	return SafeNext(ref.RequestURI())
}

func (s *Service) unauthorized(w http.ResponseWriter, r *http.Request) {
	if pageRequest(r) {
		target := LoginPage
		if next := returnTo(r); next != "/" {
			target += "?next=" + url.QueryEscape(next)
		}
		http.Redirect(w, r, target, http.StatusSeeOther)
		return
	}
	server.WriteError(w, http.StatusUnauthorized, "unauthorized", "Sign in, or send an API token.")
}

func (s *Service) mustChange(w http.ResponseWriter, r *http.Request) {
	if pageRequest(r) {
		// A path on this server: returnTo checked it with SafeNext.
		w.Header().Set("Location", PasswordPageTo(returnTo(r)))
		w.WriteHeader(http.StatusSeeOther)
		return
	}
	server.WriteError(w, http.StatusForbidden, "password_change_required", "Choose a new password first; the current one is temporary.")
}

// PasswordPageTo is PasswordPage, going on to next, which SafeNext has
// checked, once the password is changed.
func PasswordPageTo(next string) string {
	if next == "/" {
		return PasswordPage
	}
	return PasswordPage + "?next=" + url.QueryEscape(next)
}

// SafeNext returns next when it is a path on this server, and "/"
// otherwise, so a sign-in link can't send the browser to another site.
func SafeNext(next string) string {
	if next == "" || !strings.HasPrefix(next, "/") || strings.HasPrefix(next, "//") || strings.ContainsAny(next, "\\\r\n\t") {
		return "/"
	}
	u, err := url.Parse(next)
	if err != nil || u.Scheme != "" || u.Host != "" {
		return "/"
	}
	return next
}

// RequireAdmin refuses requests whose principal isn't an admin, with 403
// (or 401 without a principal).
func RequireAdmin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := FromContext(r.Context())
		switch {
		case p == nil:
			server.WriteError(w, http.StatusUnauthorized, "unauthorized", "Sign in, or send an API token.")
		case !p.IsAdmin():
			server.WriteError(w, http.StatusForbidden, "forbidden", "Only admins can do this.")
		default:
			next.ServeHTTP(w, r)
		}
	})
}

// RequireSession refuses requests that didn't sign in through a browser
// (a session or the proxy), such as API tokens, with 403
// session_required: account and user management need a person at a
// browser, as in Logpond.
func RequireSession(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if p := FromContext(r.Context()); p == nil || p.Method == MethodToken {
			server.WriteError(w, http.StatusForbidden, "session_required", "Do this from a browser session, not with an API token.")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// AdminCheck reports nil for an admin principal, errUnauthenticated
// without a principal and errForbidden for anyone else, for authorization
// hooks such as auditapi.Options.Authorize.
func AdminCheck(unauthenticated, forbidden error) func(r *http.Request) error {
	return func(r *http.Request) error {
		p := FromContext(r.Context())
		switch {
		case p == nil:
			return unauthenticated
		case !p.IsAdmin():
			return forbidden
		}
		return nil
	}
}
