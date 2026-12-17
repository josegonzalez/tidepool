package server

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"runtime/debug"
	"strconv"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/metrics"
)

// RequestIDHeader carries a request's ID, both ways.
const RequestIDHeader = "X-Request-Id"

// validRequestID is what a client's own request ID must look like to be
// kept; anything else is replaced, so the ID is safe to log and echo.
var validRequestID = regexp.MustCompile(`^[A-Za-z0-9._:/-]{1,128}$`)

type requestIDKey struct{}

// RequestID returns the ID of the request ctx belongs to, or "".
func RequestID(ctx context.Context) string {
	id, _ := ctx.Value(requestIDKey{}).(string)
	return id
}

// requestID gives every request an ID: the client's X-Request-Id when it
// is valid, or a new random one. The response carries it.
func requestID(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := r.Header.Get(RequestIDHeader)
		if !validRequestID.MatchString(id) {
			id = rand.Text()
		}
		w.Header().Set(RequestIDHeader, id)
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), requestIDKey{}, id)))
	})
}

// unmatchedRoute labels requests no route matched, so a scan of random
// paths can't create a metric series per path.
const unmatchedRoute = "unmatched"

// httpMetrics are the request metrics, labeled by route pattern.
type httpMetrics struct {
	requests *prometheus.CounterVec
	duration *prometheus.HistogramVec
}

func newHTTPMetrics(reg prometheus.Registerer) *httpMetrics {
	m := &httpMetrics{
		requests: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: metrics.Namespace,
			Name:      "http_requests_total",
			Help:      "HTTP requests by method, route pattern and status code.",
		}, []string{"method", "route", "code"}),
		duration: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Namespace: metrics.Namespace,
			Name:      "http_request_duration_seconds",
			Help:      "HTTP request durations by method and route pattern.",
			Buckets:   prometheus.DefBuckets,
		}, []string{"method", "route"}),
	}
	reg.MustRegister(m.requests, m.duration)
	return m
}

// knownMethods are the methods metrics name; others count as "other".
var knownMethods = map[string]bool{
	http.MethodGet: true, http.MethodHead: true, http.MethodPost: true, http.MethodPut: true,
	http.MethodPatch: true, http.MethodDelete: true, http.MethodOptions: true,
}

// observe logs each request when it ends and counts it in the metrics.
func (s *Server) observe(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := s.clock.Now()
		ww := middleware.NewWrapResponseWriter(w, r.ProtoMajor)
		defer func() {
			elapsed := s.clock.Since(start)
			status := ww.Status()
			if status == 0 {
				// The handler wrote nothing, which net/http sends as 200.
				status = http.StatusOK
			}
			route := unmatchedRoute
			if rc := chi.RouteContext(r.Context()); rc != nil && rc.RoutePattern() != "" {
				route = rc.RoutePattern()
			}
			method := r.Method
			if !knownMethods[method] {
				method = "other"
			}
			s.metrics.requests.WithLabelValues(method, route, strconv.Itoa(status)).Inc()
			s.metrics.duration.WithLabelValues(method, route).Observe(elapsed.Seconds())
			s.logger.LogAttrs(r.Context(), slog.LevelInfo, "request",
				slog.String("method", r.Method),
				slog.String("path", logPath(r.URL.Path)),
				slog.String("route", route),
				slog.Int("status", status),
				slog.Int("bytes", ww.BytesWritten()),
				slog.Float64("duration_ms", float64(elapsed.Microseconds())/1000),
				slog.String("client_ip", ClientIP(r, s.config().Auth.Proxy)),
				slog.String("request_id", RequestID(r.Context())),
			)
		}()
		next.ServeHTTP(ww, r)
	})
}

// maxLoggedPath is the most of a path the request log keeps, so a client
// can't fill the log with one huge request line.
const maxLoggedPath = 2048

// logPath returns path cut to maxLoggedPath bytes, marked when cut.
func logPath(path string) string {
	if len(path) <= maxLoggedPath {
		return path
	}
	return strings.ToValidUTF8(path[:maxLoggedPath], "") + "...(truncated)"
}

// recoverPanics turns a panic in a handler into a logged error and a 500
// error response, or, when the response had started, an aborted one.
// http.ErrAbortHandler keeps its meaning: it aborts the response without
// a log.
func (s *Server) recoverPanics(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			v := recover()
			if v == nil {
				return
			}
			if err, ok := v.(error); ok && errors.Is(err, http.ErrAbortHandler) {
				panic(v)
			}
			s.logger.LogAttrs(r.Context(), slog.LevelError, "handler panicked",
				slog.String("panic", fmt.Sprint(v)),
				slog.String("stack", string(debug.Stack())),
				slog.String("request_id", RequestID(r.Context())),
			)
			if ww, ok := w.(middleware.WrapResponseWriter); ok && ww.Status() != 0 {
				// The status is sent: abort the response, so the client
				// sees a broken one rather than a short body that looks
				// complete.
				panic(http.ErrAbortHandler)
			}
			writeError(w, http.StatusInternalServerError, "internal_error", "The server failed; the request ID names it in the server log.")
		}()
		next.ServeHTTP(w, r)
	})
}

// limitTime ends each request's context after the request timeout.
// Handlers that do slow work pass the context on, so it stops with the
// request.
func (s *Server) limitTime(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), s.timeout)
		defer cancel()
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// ClientIP returns the address of the client that sent r. It is the TCP
// peer, unless the peer is one of auth.proxy.trusted_proxies and those
// were set explicitly (config.AuthProxy.TrustsForwardedHeaders): then it
// is the rightmost X-Forwarded-For entry that isn't a trusted proxy, so a
// client can't choose its address by sending the header itself.
func ClientIP(r *http.Request, p config.AuthProxy) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	peer, err := netip.ParseAddr(host)
	if err != nil {
		return host
	}
	peer = peer.Unmap().WithZone("")
	if !p.TrustsForwardedHeaders() || !trusted(peer, p.TrustedProxies) {
		return peer.String()
	}
	var hops []string
	for _, v := range r.Header.Values("X-Forwarded-For") {
		hops = append(hops, strings.Split(v, ",")...)
	}
	client := peer
	for i := len(hops) - 1; i >= 0; i-- {
		addr, err := netip.ParseAddr(strings.TrimSpace(hops[i]))
		if err != nil {
			// A malformed hop ends the chain: everything left of it
			// may be forged.
			break
		}
		client = addr.Unmap().WithZone("")
		if !trusted(client, p.TrustedProxies) {
			break
		}
	}
	return client.String()
}

// PeerTrusted reports whether r's TCP peer is one of
// auth.proxy.trusted_proxies and those were set explicitly
// (config.AuthProxy.TrustsForwardedHeaders), so its forwarding headers
// and the proxy user header are believed.
func PeerTrusted(r *http.Request, p config.AuthProxy) bool {
	if !p.TrustsForwardedHeaders() {
		return false
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	peer, err := netip.ParseAddr(host)
	return err == nil && trusted(peer.Unmap().WithZone(""), p.TrustedProxies)
}

// RequestHTTPS reports whether the client reached the server over HTTPS:
// TLS on this connection, or X-Forwarded-Proto: https from a trusted peer
// (PeerTrusted). With several values, the first, set by the proxy the
// client reached, counts.
func RequestHTTPS(r *http.Request, p config.AuthProxy) bool {
	if r.TLS != nil {
		return true
	}
	if !PeerTrusted(r, p) {
		return false
	}
	proto, _, _ := strings.Cut(r.Header.Get("X-Forwarded-Proto"), ",")
	return strings.EqualFold(strings.TrimSpace(proto), "https")
}

// trusted reports whether addr is one of the IP addresses or CIDRs in
// list. Configuration validation has checked every entry parses.
func trusted(addr netip.Addr, list []string) bool {
	for _, s := range list {
		if strings.Contains(s, "/") {
			if prefix, err := netip.ParsePrefix(s); err == nil && prefix.Contains(addr) {
				return true
			}
			continue
		}
		if a, err := netip.ParseAddr(s); err == nil && a.Unmap() == addr {
			return true
		}
	}
	return false
}
