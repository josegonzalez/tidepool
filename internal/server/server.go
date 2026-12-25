// Package server is the control server's HTTP side (PRD §9, §13): the chi
// router for the UI and the JSON API on server.http_listen, the Prometheus
// endpoint on server.metrics_listen, the middleware every request passes
// through, and the lifecycle that serves both until the context ends and
// then shuts them down within a deadline.
//
// Every request gets a request ID (X-Request-Id), is logged through slog
// when it ends (method, path without its query and capped in length, route
// pattern, status, size, duration, client address and request ID; never
// headers, cookies or the query, which can hold credentials), is counted
// in the HTTP metrics by route pattern, and has a panic turned into a 500
// error response, or an aborted one when the response had started.
// Ordinary routes have a context that ends after RequestTimeout; stream
// routes (Options.MountStreams) don't.
package server

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/config"
)

// DefaultRequestTimeout is how long an ordinary request's context lasts
// when Options.RequestTimeout is zero.
const DefaultRequestTimeout = 60 * time.Second

// Options configures a Server.
type Options struct {
	// Config returns the configuration in effect, such as
	// config.Manager.Current. It is called per request, so reloaded
	// values apply to the next one.
	Config func() *config.Config
	// Logger receives the request logs and server errors.
	Logger *slog.Logger
	// Clock times requests and the shutdown deadline. The default is the
	// system clock.
	Clock clock.Clock
	// Registry receives the HTTP metrics, and is what /metrics serves.
	Registry *prometheus.Registry
	// Checks are the /healthz checks, by name.
	Checks map[string]Check
	// RequestTimeout bounds each ordinary request's context. Zero means
	// DefaultRequestTimeout.
	RequestTimeout time.Duration
	// Mount, when set, adds ordinary routes to the main router, such as
	// the /api routes of later subsystems. Their contexts end after
	// RequestTimeout.
	Mount func(r chi.Router)
	// Middleware runs on every request to the main router, after the
	// request ID, logging and panic recovery and before any route, such
	// as the audit log's recording of write requests.
	Middleware []func(http.Handler) http.Handler
	// MountStreams, when set, adds long-lived routes to the main router:
	// the event streams (§13.11) and WebSockets such as the web terminal.
	// They have the other middleware but no request timeout, and last
	// until the client leaves or the server shuts down.
	MountStreams func(r chi.Router)
	// MountAgent, when set, adds the agent listener's routes (§13.12),
	// served on server.agent_listen apart from the main router, with
	// AgentMiddleware after the request ID, logging and panic recovery.
	// Their contexts end after RequestTimeout.
	MountAgent      func(r chi.Router)
	AgentMiddleware []func(http.Handler) http.Handler
	// Hosts are other sites served on server.http_listen, such as the
	// preview domain (§7.18): a request one of them matches goes to its
	// handler after the request ID, logging and panic recovery, and
	// reaches neither Middleware nor any route, so such a site shares
	// nothing with the UI and the API. It has no request timeout.
	Hosts []Host
	// MountAgentStreams, when set, adds long-lived routes to the agent
	// listener, such as the tunnel (§7.6.2): they have AgentMiddleware
	// but no request timeout, and last until the agent leaves or the
	// server shuts down.
	MountAgentStreams func(r chi.Router)
}

// Host is another site served on server.http_listen.
type Host struct {
	// Label names the site's requests in the log and the metrics, in
	// place of a route pattern.
	Label string
	// Match reports whether the request is the site's.
	Match   func(r *http.Request) bool
	Handler http.Handler
}

// Server builds the control server's HTTP handlers.
type Server struct {
	config   func() *config.Config
	logger   *slog.Logger
	clock    clock.Clock
	registry *prometheus.Registry
	checks   map[string]Check
	timeout  time.Duration
	metrics  *httpMetrics
	hosts    []Host
	handler  http.Handler
	agent    http.Handler
}

// New returns a Server. It registers the HTTP metrics on o.Registry, so
// each Registry takes one Server.
func New(o Options) *Server {
	s := &Server{
		config:   o.Config,
		logger:   o.Logger,
		clock:    o.Clock,
		registry: o.Registry,
		checks:   o.Checks,
		timeout:  o.RequestTimeout,
		hosts:    o.Hosts,
	}
	if s.clock == nil {
		s.clock = clock.New()
	}
	if s.timeout <= 0 {
		s.timeout = DefaultRequestTimeout
	}
	s.metrics = newHTTPMetrics(o.Registry)
	s.handler = s.routes(o.Middleware, o.Mount, o.MountStreams)
	s.agent = s.agentRoutes(o.AgentMiddleware, o.MountAgent, o.MountAgentStreams)
	return s
}

// Handler returns the router served on server.http_listen.
func (s *Server) Handler() http.Handler { return s.handler }

// AgentHandler returns the router served on server.agent_listen.
func (s *Server) AgentHandler() http.Handler { return s.agent }

// agentRoutes builds the agent listener's router: mount's routes behind
// the request timeout, streams' routes without it, and nothing else, not
// even /healthz. Requests without a verified client certificate, and
// refused ones, close their connection.
func (s *Server) agentRoutes(mws []func(http.Handler) http.Handler, mount, streams func(chi.Router)) http.Handler {
	r := chi.NewRouter()
	r.Use(requestID, s.observe, s.recoverPanics, closeRefused)
	r.Use(mws...)
	r.NotFound(notFound)
	r.MethodNotAllowed(methodNotAllowed)
	r.Group(func(r chi.Router) {
		r.Use(s.limitTime)
		if mount != nil {
			mount(r)
		}
	})
	if streams != nil {
		r.Group(streams)
	}
	return r
}

// MetricsHandler returns the handler served on server.metrics_listen: GET
// /metrics, and a JSON 404 for anything else.
func (s *Server) MetricsHandler() http.Handler {
	r := chi.NewRouter()
	r.Use(requestID, middleware.GetHead)
	r.NotFound(notFound)
	r.MethodNotAllowed(methodNotAllowed)
	r.Method(http.MethodGet, "/metrics", promhttp.HandlerFor(s.registry, promhttp.HandlerOpts{
		ErrorLog:      slog.NewLogLogger(s.logger.Handler(), slog.LevelError),
		ErrorHandling: promhttp.ContinueOnError,
	}))
	return r
}

// routes builds the main router: /healthz and mount's routes behind the
// request timeout, and streams' routes without it. HEAD is answered
// wherever GET is.
func (s *Server) routes(mws []func(http.Handler) http.Handler, mount, streams func(chi.Router)) http.Handler {
	r := chi.NewRouter()
	r.Use(requestID, s.observe, s.recoverPanics, s.otherHosts, middleware.GetHead)
	r.Use(mws...)
	r.NotFound(notFound)
	r.MethodNotAllowed(methodNotAllowed)
	r.Group(func(r chi.Router) {
		r.Use(s.limitTime)
		r.Get("/healthz", s.health)
		if mount != nil {
			mount(r)
		}
	})
	if streams != nil {
		r.Group(streams)
	}
	return r
}

// otherHosts hands a request one of Options.Hosts matches to that site's
// handler, in place of the router.
func (s *Server) otherHosts(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for _, h := range s.hosts {
			if h.Match(r) {
				// The label stands in for the route pattern observe
				// reads once the request ends.
				if rc := chi.RouteContext(r.Context()); rc != nil {
					rc.RoutePatterns = []string{h.Label}
				}
				h.Handler.ServeHTTP(w, r)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// WriteJSON writes v as a JSON response with the given status, for
// handlers mounted with Options.Mount.
func WriteJSON(w http.ResponseWriter, status int, v any) { writeJSON(w, status, v) }

// WriteError writes the error envelope of PRD §13.1 with the given status,
// code and message, for handlers mounted with Options.Mount.
func WriteError(w http.ResponseWriter, status int, code, message string) {
	writeError(w, status, code, message)
}

// writeJSON writes v as a JSON response with the given status.
func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// writeError writes the error envelope of PRD §13.1.
func writeError(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, gen.Error{Error: gen.ErrorBody{Code: code, Message: message}})
}

func notFound(w http.ResponseWriter, _ *http.Request) {
	writeError(w, http.StatusNotFound, "not_found", "No such path.")
}

// allMethods are the methods a 405's Allow header can name.
var allMethods = []string{
	http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut,
	http.MethodPatch, http.MethodDelete, http.MethodOptions,
}

// methodNotAllowed answers 405 with an Allow header naming the methods the
// path takes. chi sets Allow only in its own 405 handler, so the methods
// are found by matching the path against the router.
func methodNotAllowed(w http.ResponseWriter, r *http.Request) {
	if rctx := chi.RouteContext(r.Context()); rctx != nil && rctx.Routes != nil {
		var allowed []string
		for _, m := range allMethods {
			if rctx.Routes.Match(chi.NewRouteContext(), m, r.URL.Path) {
				allowed = append(allowed, m)
			}
		}
		if slices.Contains(allowed, http.MethodGet) && !slices.Contains(allowed, http.MethodHead) {
			// GetHead answers HEAD wherever GET is.
			allowed = append(allowed, http.MethodHead)
		}
		w.Header().Set("Allow", strings.Join(allowed, ", "))
	}
	writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "The path does not take this method.")
}
