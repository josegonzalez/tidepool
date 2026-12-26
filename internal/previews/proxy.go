package previews

import (
	"context"
	"errors"
	"fmt"
	"html"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/http/httputil"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/tunnel"
	"github.com/josegonzalez/tidepool/internal/vms"
)

// The preview domain's requests (PRD §7.18, §8.7.2). The control server
// hands every request whose host is under users.preview.domain to
// Handler, before the UI's routes, sign-in and audit middleware: a
// preview host serves a server's port and nothing of Tidepool's own but
// the paths under ReservedPath.
//
// A private preview is opened with a cookie of its own host, never the
// UI's session cookie, which browsers don't send here. A browser without
// one is sent to the UI's AuthorizePath, which checks its session there
// and sends it back with a single-use ticket for this preview; the
// preview's host swaps the ticket for its cookie. The cookie names the
// preview, the user and the session, and every request checks them
// again, so signing out of the UI, or losing access to the server, ends
// it. The cookie is kept from the server's port, and so is any cookie
// of that name the port's response sets.
//
// Every preview is one site to a browser, so a page of one preview can
// send a request to another with the viewer's cookie for it. A private
// preview takes requests from its own pages and from the pages of its
// server's other previews (a front end on one port calling its API on
// another), and refuses those another server's preview or another site
// sends (originAllowed).

const (
	// ReservedPath is the prefix of the paths on a preview host that
	// Tidepool answers itself, which never reach the server's port.
	ReservedPath = "/.tidepool/"
	// ticketPath swaps a ticket for the preview host's cookie.
	ticketPath = ReservedPath + "auth"
	// AuthorizePath is the UI's page that sends a signed-in browser back
	// to a private preview with a ticket.
	AuthorizePath = "/previews/authorize"

	// CookieSecure and CookiePlain name a preview host's cookie: the
	// __Host- prefix needs Secure, so plain HTTP uses the bare name, as
	// the session's does.
	CookieSecure = "__Host-tidepool_preview"
	CookiePlain  = "tidepool_preview"

	// CookieTTL is how long a preview host's cookie lasts before the
	// browser is sent through the UI again, and TicketTTL how long a
	// ticket does.
	CookieTTL = 8 * time.Hour
	TicketTTL = time.Minute
	// ProxyCookieTTL is CookieTTL for a sign-in through the auth proxy,
	// which has no session to check and whose admin group the cookie
	// carries as it was.
	ProxyCookieTTL = time.Hour

	// MaxConns is how many requests and upgraded connections previews
	// have in flight to one server at once. An agent's tunnel carries a
	// bounded number of streams, which SSH sessions share, so previews
	// take only part of them. MaxPublicConns of them are public
	// previews' at most, so anonymous connections can't keep the owner
	// out of the private ones.
	MaxConns       = 32
	MaxPublicConns = 24
	// slotWait is how long a request waits for one of them and then for a
	// stream of the tunnel, in all.
	slotWait = 2 * time.Second
	// SweepInterval is how often Run checks the requests still open.
	SweepInterval = time.Minute
	// LeftInterval is how often Run looks for requests whose clients left.
	LeftInterval = 15 * time.Second

	// routeTTL is how long a host's preview, server and policy are
	// remembered between reads.
	routeTTL = 5 * time.Second
	// maxRoutes bounds the remembered hosts.
	maxRoutes = 4096
	// tokenPrefix starts every Tidepool API token (auth.TokenPrefix).
	tokenPrefix = "tp_"
	// idleConnTimeout closes a kept connection to a server's port, and
	// maxIdleConns and maxIdlePerPort bound the kept ones: with the
	// MaxConns in flight they stay well under a tunnel's streams.
	idleConnTimeout = 30 * time.Second
	maxIdleConns    = 16
	maxIdlePerPort  = 2
	// burstIdleTimeout is idleConnTimeout for the connections made while a
	// server has more than maxIdlePerPort requests in flight, as when a
	// page loads: the next requests use them again, and the tunnel has
	// their streams back soon after the last.
	burstIdleTimeout = time.Second
	// burstWait is how long a request waits for a stream before those are
	// closed too. The next requests for the same port would use them, and
	// closing them also ends the dials other requests began.
	burstWait = slotWait / 8
	// requestIDHeader is the control server's request ID
	// (server.RequestIDHeader).
	requestIDHeader = "X-Request-Id"
)

// clientHeaders are request headers that say where a request came from,
// beside the X-Forwarded- and X-Original- ones: the proxy says that
// itself, so what the client sent of them is dropped.
var clientHeaders = []string{"Forwarded", "X-Real-Ip", "X-Client-Ip", "True-Client-Ip", "Front-End-Https"}

var (
	// ErrOffline is a server whose agent isn't connected.
	ErrOffline = errors.New("previews: the server's agent is not connected")
	// ErrRefused is a port nothing on the server listens on.
	ErrRefused = errors.New("previews: the server refused the connection")
	// errBusy is a server with MaxConns preview requests in flight.
	errBusy = errors.New("previews: too many connections to the server")
	// errCrowded is a server whose agent's tunnel has no stream left for a
	// preview.
	errCrowded = errors.New("previews: the server's tunnel is crowded")
)

// Grant is the sign-in a private preview's cookie stands for.
type Grant struct {
	// UserID is the user, and Session the UI session they signed in
	// with, "" for the auth proxy.
	UserID  string
	Session string
	// GroupAdmin is set when the auth proxy's admin group made the user
	// an admin.
	GroupAdmin bool
	// Absolute is when the session ends for good; zero for none.
	Absolute time.Time
}

// Viewer is a grant's user, as they are now.
type Viewer struct {
	UserID string
	Admin  bool
}

// Sessions checks the grants of private previews; auth.Service does.
type Sessions interface {
	// PreviewViewer returns the grant's user when the grant still
	// holds: the user is enabled and the session it came from is live.
	PreviewViewer(ctx context.Context, g Grant) (Viewer, bool, error)
	// TrackPreview returns a context that ends when the grant does, as
	// by signing out, for a preview's long-lived connections, and the
	// function that stops tracking it.
	TrackPreview(ctx context.Context, g Grant) (context.Context, func())
}

// route is a preview host's preview, server and policy.
type route struct {
	p   Preview
	v   vms.VM
	pol Policy
}

type cachedRoute struct {
	rt  route
	err error
	at  time.Time
}

// proxy serves previews.
type proxy struct {
	s        *Service
	dial     func(ctx context.Context, vmID string, port int, public bool) (net.Conn, error)
	traffic  func(vmID string)
	sessions Sessions
	key      func() []byte
	clientIP func(r *http.Request) string
	https    func(r *http.Request) bool
	secure   func(r *http.Request) bool
	left     func(r *http.Request) bool
	rp       *httputil.ReverseProxy
	// tr makes the connections, and burst those made while the server has
	// many requests in flight.
	tr, burst *http.Transport
	limits    limiter

	mu      sync.Mutex
	load    map[string]*load
	nonces  map[string]time.Time
	next    uint64
	streams map[uint64]stream
}

// load is the requests in flight to one server.
type load struct {
	total, public int
	// waiting are those that wait for a place, the first first.
	waiting []*waiter
}

// waiter is a request that waits for a place; got closes once it has one.
type waiter struct {
	public bool
	got    chan struct{}
}

// stream is one request in flight through a preview.
type stream struct {
	preview, sub string
	// grant is the viewer's sign-in, nil when the preview was public.
	grant   *Grant
	started time.Time
	cancel  context.CancelFunc
	// left reports whether the client is gone.
	left func() bool
}

// proxied is what a request in flight carries in its context.
type proxied struct {
	rt route
	// header is the response's, as the control server began it.
	header http.Header
	// until is how long the request may wait for a place and a stream.
	until time.Time

	// conn ends once the request has a connection or ended, and got ends
	// it, both under mu: the transport goes on dialing for a request that
	// took another's connection meanwhile.
	mu   sync.Mutex
	conn context.Context
	got  context.CancelFunc
}

// trace returns ctx, of the request, with what keeps conn.
func (pd *proxied) trace(ctx context.Context) context.Context {
	return httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		// Again when a kept connection turned out to be closed.
		GetConn: func(string) {
			pd.mu.Lock()
			defer pd.mu.Unlock()
			pd.conn, pd.got = context.WithCancel(ctx)
		},
		GotConn: func(httptrace.GotConnInfo) {
			pd.mu.Lock()
			defer pd.mu.Unlock()
			pd.got()
		},
	})
}

// wanted is the context of a connection the request waits for.
func (pd *proxied) wanted() context.Context {
	pd.mu.Lock()
	defer pd.mu.Unlock()
	return pd.conn
}

func newProxy(s *Service, o Options) *proxy {
	x := &proxy{s: s, dial: o.Dial, traffic: o.Traffic, sessions: o.Sessions, key: o.Key, clientIP: o.ClientIP, https: o.HTTPS,
		secure: o.Secure, left: o.Left, load: map[string]*load{}, nonces: map[string]time.Time{},
		streams: map[uint64]stream{}}
	if x.traffic == nil {
		x.traffic = func(string) {}
	}
	if x.clientIP == nil {
		x.clientIP = func(r *http.Request) string {
			host, _, _ := net.SplitHostPort(r.RemoteAddr)
			return host
		}
	}
	if x.https == nil {
		x.https = func(r *http.Request) bool { return r.TLS != nil }
	}
	if x.left == nil {
		x.left = func(*http.Request) bool { return false }
	}
	if x.secure == nil {
		x.secure = x.https
	}
	x.tr = &http.Transport{
		DialContext:         x.dialContext,
		MaxIdleConns:        maxIdleConns,
		MaxIdleConnsPerHost: maxIdlePerPort,
		IdleConnTimeout:     idleConnTimeout,
		DisableCompression:  true,
	}
	x.burst = x.tr.Clone()
	x.burst.MaxIdleConns, x.burst.MaxIdleConnsPerHost, x.burst.IdleConnTimeout = 0, MaxConns, burstIdleTimeout
	x.rp = &httputil.ReverseProxy{
		Rewrite:   x.rewrite,
		Transport: roundTripper(x.roundTrip),
		// Responses are sent on as they come, for event streams.
		FlushInterval:  -1,
		ModifyResponse: modifyResponse,
		ErrorHandler:   x.upstreamError,
		ErrorLog:       slog.NewLogLogger(s.log.Handler(), slog.LevelDebug),
	}
	return x
}

// Claims reports whether the request is for the preview domain: its
// host is the domain or under it.
func (s *Service) Claims(r *http.Request) bool {
	domain := s.Domain()
	if domain == "" {
		return false
	}
	host := hostOf(r.Host)
	return host == domain || strings.HasSuffix(host, "."+domain)
}

// Handler serves the preview domain's requests.
func (s *Service) Handler() http.Handler { return http.HandlerFunc(s.proxy.serve) }

// hostOf is a Host header's name, in lowercase without its port.
func hostOf(hostport string) string {
	host := hostport
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		host = h
	}
	return strings.ToLower(strings.TrimSuffix(host, "."))
}

// changed forgets what is remembered of a preview that changed, and
// ends the requests in flight through it.
func (s *Service) changed(id string, subdomains ...string) {
	s.mu.Lock()
	// A read that began before the change doesn't put the old route
	// back.
	s.gen++
	for _, sub := range subdomains {
		delete(s.routes, sub)
	}
	s.mu.Unlock()
	s.proxy.limits.forget(id)
	s.proxy.mu.Lock()
	defer s.proxy.mu.Unlock()
	for _, st := range s.proxy.streams {
		if st.preview == id {
			st.cancel()
		}
	}
}

// route finds the preview of a subdomain, with its server and policy,
// reading them again every routeTTL.
func (s *Service) route(ctx context.Context, sub string) (route, error) {
	now := s.clock.Now()
	s.mu.Lock()
	c, ok := s.routes[sub]
	gen := s.gen
	s.mu.Unlock()
	if ok && now.Sub(c.at) < routeTTL {
		return c.rt, c.err
	}
	rt, err := s.readRoute(ctx, sub)
	if err != nil && !errors.Is(err, ErrNotFound) {
		return route{}, err
	}
	s.mu.Lock()
	if s.gen == gen {
		if len(s.routes) >= maxRoutes {
			clear(s.routes)
		}
		s.routes[sub] = cachedRoute{rt: rt, err: err, at: now}
	}
	s.mu.Unlock()
	return rt, err
}

func (s *Service) readRoute(ctx context.Context, sub string) (route, error) {
	if !labelRE.MatchString(sub) {
		return route{}, ErrNotFound
	}
	p, err := scan(s.st.ReadDB().QueryRowContext(ctx, `SELECT `+columns+` FROM previews WHERE subdomain = ?`, sub))
	if err != nil {
		return route{}, err
	}
	v, err := s.servers(ctx, p.VMID)
	if errors.Is(err, vms.ErrNotFound) || (err == nil && v.State == vms.StateTerminated) {
		return route{}, ErrNotFound
	}
	if err != nil {
		return route{}, err
	}
	pol, err := s.PolicyOf(ctx, v)
	if err != nil {
		return route{}, err
	}
	return route{p: s.fill(p, pol), v: v, pol: pol}, nil
}

// page answers a request the proxy doesn't forward.
func page(w http.ResponseWriter, status int, message string) {
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Cache-Control", "no-store")
	h.Set("Content-Security-Policy", "default-src 'none'")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Frame-Options", "DENY")
	w.WriteHeader(status)
	title := strconv.Itoa(status) + " " + http.StatusText(status)
	_, _ = fmt.Fprintf(w, "<!doctype html>\n<html lang=\"en\"><meta charset=\"utf-8\"><title>%s</title>\n<h1>%s</h1>\n<p>%s</p>\n</html>\n",
		html.EscapeString(title), html.EscapeString(title), html.EscapeString(message))
}

func (x *proxy) serve(w http.ResponseWriter, r *http.Request) {
	domain := x.s.Domain()
	sub, under := strings.CutSuffix(hostOf(r.Host), "."+domain)
	if domain == "" || !under {
		page(w, http.StatusNotFound, "There is no preview here.")
		return
	}
	rt, err := x.s.route(r.Context(), sub)
	switch {
	case errors.Is(err, ErrNotFound):
		page(w, http.StatusNotFound, "There is no preview here.")
		return
	case err != nil:
		x.s.log.Error("previews: finding a preview", "error", err.Error())
		page(w, http.StatusInternalServerError, "Tidepool failed to find this preview.")
		return
	}
	if strings.HasPrefix(r.URL.Path, ReservedPath) {
		x.reserved(w, r, rt)
		return
	}
	// A request can stay open for as long as its app likes (an event
	// stream, a long poll, a download, an upgraded connection): it ends
	// when the preview changes, and a private one when its viewer's
	// sign-in or access does. It is noted before its viewer is checked,
	// so a change that lands during the check ends it.
	pd := &proxied{rt: rt, header: w.Header()}
	ctx, cancel := context.WithCancel(context.WithValue(r.Context(), routeKey{}, pd))
	defer cancel()
	st := stream{preview: rt.p.ID, sub: rt.p.Subdomain, started: x.s.clock.Now(), cancel: cancel,
		left: func() bool { return x.left(r) }}
	public := rt.p.Effective == AccessPublic
	if public {
		defer x.track(st)()
	} else {
		if r.Method == http.MethodOptions && r.Header.Get("Access-Control-Request-Method") != "" {
			x.preflight(w, r, rt)
			return
		}
		if !x.originAllowed(r, rt) {
			page(w, http.StatusForbidden, "This preview is private, and only its own pages and those of its server's other previews can send it requests.")
			return
		}
		if g, ok := x.cookieGrant(r, rt); ok && x.sessions != nil {
			st.grant = &g
			defer x.track(st)()
			var done func()
			ctx, done = x.sessions.TrackPreview(ctx, g)
			defer done()
		}
		if !x.authorize(w, r, rt, st.grant) {
			return
		}
	}
	if public || rt.pol.LimitPrivate {
		if ok, wait := x.limits.allow(rt.p.ID, rt.pol.Limit, x.s.clock.Now()); !ok {
			w.Header().Set("Retry-After", strconv.Itoa(max(int((wait+time.Second-1)/time.Second), 1)))
			page(w, http.StatusTooManyRequests, "This preview is getting too many requests. Try again in a moment.")
			return
		}
	}
	if rt.v.State != vms.StateRunning {
		page(w, http.StatusServiceUnavailable, fmt.Sprintf("The server %s is not running.", rt.v.Name))
		return
	}
	pd.until = x.s.clock.Now().Add(slotWait)
	if !x.acquire(ctx, rt.v.ID, public) {
		x.upstreamError(w, r.WithContext(ctx), errBusy)
		return
	}
	defer x.release(rt.v.ID, public)
	x.traffic(rt.v.ID)
	defer x.traffic(rt.v.ID)
	// An app may answer while the request's body still arrives. Without
	// this the HTTP/1 server throws away the rest of the body as the answer
	// starts, and the app gets it cut short. HTTP/2 has no need of it and
	// says it isn't supported.
	_ = http.NewResponseController(w).EnableFullDuplex()
	x.rp.ServeHTTP(w, r.WithContext(ctx))
}

type routeKey struct{}

// routeOf is the route of a request in flight.
func routeOf(ctx context.Context) route {
	if pd, _ := ctx.Value(routeKey{}).(*proxied); pd != nil {
		return pd.rt
	}
	return route{}
}

// originAllowed reports whether a private preview takes the request by
// where it came from: its own pages, the pages of its server's other
// previews, and anything that isn't a page's request, as a browser
// opening the address or a command-line client. A browser names the
// page in Origin on every request but a plain GET, and says in
// Sec-Fetch-Site whether a GET came from another host; the Referer then
// tells a page of the server's other previews, whose images, scripts
// and frames these are, from the rest.
func (x *proxy) originAllowed(r *http.Request, rt route) bool {
	site := r.Header.Get("Sec-Fetch-Site")
	if origin := r.Header.Get("Origin"); origin != "" {
		// A page that sends no referrer names itself null, to its own
		// host too.
		return (origin == "null" && site == "same-origin") || x.sameServer(r, rt, origin)
	}
	if site != "same-site" && site != "cross-site" {
		return true
	}
	// A link or an address typed on another site opens the page, in a
	// tab of its own: a frame is another page's to hide.
	dest := r.Header.Get("Sec-Fetch-Dest")
	if (r.Method == http.MethodGet || r.Method == http.MethodHead) && r.Header.Get("Sec-Fetch-Mode") == "navigate" &&
		r.Header.Get("Upgrade") == "" && (dest == "" || dest == "document") {
		return true
	}
	return x.sameServer(r, rt, r.Header.Get("Referer"))
}

// sameServer reports whether from, an Origin or a Referer, is a page of
// the request's own preview or of another preview of its server.
func (x *proxy) sameServer(r *http.Request, rt route, from string) bool {
	u, err := url.Parse(from)
	if err != nil || u.Host == "" {
		return false
	}
	host := hostOf(u.Host)
	if host == hostOf(r.Host) {
		return true
	}
	sub, under := strings.CutSuffix(host, "."+x.s.Domain())
	if !under {
		return false
	}
	other, err := x.s.route(r.Context(), sub)
	return err == nil && other.v.ID == rt.v.ID
}

// preflight answers a CORS preflight to a private preview, which a
// browser sends without the preview's cookie, so the app could only be
// asked by letting a request through unsigned. A page of the server's
// other previews, as a front end asking before it calls its API on
// another port, is told to go ahead with the request, which the app
// then answers with its own CORS headers; any other page is refused.
func (x *proxy) preflight(w http.ResponseWriter, r *http.Request, rt route) {
	origin := r.Header.Get("Origin")
	if !x.sameServer(r, rt, origin) {
		page(w, http.StatusForbidden, "This preview is private, and only its own pages and those of its server's other previews can send it requests.")
		return
	}
	h := w.Header()
	h.Set("Access-Control-Allow-Origin", origin)
	h.Set("Access-Control-Allow-Credentials", "true")
	h.Set("Access-Control-Allow-Methods", r.Header.Get("Access-Control-Request-Method"))
	if asked := r.Header.Get("Access-Control-Request-Headers"); asked != "" {
		h.Set("Access-Control-Allow-Headers", asked)
	}
	h.Set("Access-Control-Max-Age", "600")
	h.Set("Vary", "Origin")
	w.WriteHeader(http.StatusNoContent)
}

// track registers a request in flight, and returns what forgets it.
func (x *proxy) track(st stream) func() {
	x.mu.Lock()
	defer x.mu.Unlock()
	x.next++
	id := x.next
	x.streams[id] = st
	return func() {
		x.mu.Lock()
		defer x.mu.Unlock()
		delete(x.streams, id)
	}
}

// room reports whether the server has a place for one more request.
func (l *load) room(public bool) bool {
	return l.total < MaxConns && (!public || l.public < MaxPublicConns)
}

// take takes a place, which room said there is.
func (l *load) take(public bool) {
	l.total++
	if public {
		l.public++
	}
}

// acquire takes one of the server's MaxConns places for a request,
// waiting up to slotWait for one behind those that came before, and
// reports whether it got it.
func (x *proxy) acquire(ctx context.Context, vmID string, public bool) bool {
	x.mu.Lock()
	l := x.load[vmID]
	if l == nil {
		l = &load{}
		x.load[vmID] = l
	}
	// There is none while another that could take it waits (release).
	if l.room(public) {
		l.take(public)
		x.mu.Unlock()
		return true
	}
	w := &waiter{public: public, got: make(chan struct{})}
	l.waiting = append(l.waiting, w)
	x.mu.Unlock()
	late := x.s.clock.NewTimer(slotWait)
	defer late.Stop()
	select {
	case <-w.got:
		return true
	case <-late.C():
	case <-ctx.Done():
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	i := slices.Index(l.waiting, w)
	if i < 0 {
		// It got one just now.
		return true
	}
	l.waiting = slices.Delete(l.waiting, i, i+1)
	return false
}

// release gives a request's place back, to the first that waits for one it
// may take.
func (x *proxy) release(vmID string, public bool) {
	x.mu.Lock()
	defer x.mu.Unlock()
	l := x.load[vmID]
	l.total--
	if public {
		l.public--
	}
	if i := slices.IndexFunc(l.waiting, func(w *waiter) bool { return l.room(w.public) }); i >= 0 {
		w := l.waiting[i]
		l.take(w.public)
		l.waiting = slices.Delete(l.waiting, i, i+1)
		close(w.got)
	}
	if l.total == 0 {
		delete(x.load, vmID)
	}
}

// Run checks the requests in flight every SweepInterval, and every
// LeftInterval whether their clients are still there, until ctx ends.
func (s *Service) Run(ctx context.Context) {
	t := s.clock.NewTicker(SweepInterval)
	defer t.Stop()
	left := s.clock.NewTicker(LeftInterval)
	defer left.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-left.C():
			s.proxy.endLeft()
		case <-t.C():
			s.Sweep(ctx)
		}
	}
}

// endLeft ends the requests whose clients are gone. The context of most
// ends by itself; that of one with an upload its app doesn't read doesn't,
// as nothing reads its connection then.
func (x *proxy) endLeft() {
	x.mu.Lock()
	open := slices.Collect(maps.Values(x.streams))
	x.mu.Unlock()
	for _, st := range open {
		if st.left() {
			st.cancel()
		}
	}
}

// Sweep ends the requests open for SweepInterval or longer that
// wouldn't be let through now: their preview is gone or became private
// under them, or their viewer no longer has access to the server. What
// changes a preview ends its requests at once, and so does the end of a
// sign-in; this catches the rest, as a template that now forces private
// previews, or a server that changed hands.
func (s *Service) Sweep(ctx context.Context) {
	x, now := s.proxy, s.clock.Now()
	x.mu.Lock()
	var open []stream
	for _, st := range x.streams {
		if now.Sub(st.started) >= SweepInterval {
			open = append(open, st)
		}
	}
	x.mu.Unlock()
	routes := map[string]*route{}
	for _, st := range open {
		rt, read := routes[st.sub]
		if !read {
			r, err := s.readRoute(ctx, st.sub)
			if err != nil && !errors.Is(err, ErrNotFound) {
				s.log.Error("previews: checking an open request", "error", err.Error())
				continue
			}
			if err == nil {
				rt = &r
			}
			routes[st.sub] = rt
		}
		if !x.holds(ctx, st, rt) {
			st.cancel()
		}
	}
}

// holds reports whether a request in flight would still be let through
// the route its host has now, nil for none.
func (x *proxy) holds(ctx context.Context, st stream, rt *route) bool {
	switch {
	case rt == nil || rt.p.ID != st.preview:
		return false
	case rt.p.Effective == AccessPublic:
		return true
	case st.grant == nil || x.sessions == nil:
		return false
	}
	viewer, live, err := x.sessions.PreviewViewer(ctx, *st.grant)
	if err != nil {
		x.s.log.Error("previews: checking an open request's viewer", "error", err.Error())
		return true
	}
	if !live {
		return false
	}
	ok, err := x.s.CanView(ctx, viewer.UserID, viewer.Admin || st.grant.GroupAdmin, rt.v)
	if err != nil {
		x.s.log.Error("previews: checking an open request's viewer", "error", err.Error())
		return true
	}
	return ok
}

// AccessChanged ends the requests in flight of the users that wouldn't
// be let through now, however long they have been open: what they may
// reach changed, as a server no longer shared with them (§7.17.1).
func (s *Service) AccessChanged(ctx context.Context, userIDs []string) {
	x := s.proxy
	x.mu.Lock()
	var open []stream
	for _, st := range x.streams {
		if st.grant != nil && slices.Contains(userIDs, st.grant.UserID) {
			open = append(open, st)
		}
	}
	x.mu.Unlock()
	for _, st := range open {
		var rt *route
		r, err := s.readRoute(ctx, st.sub)
		if err != nil && !errors.Is(err, ErrNotFound) {
			s.log.Error("previews: checking an open request", "error", err.Error())
			continue
		}
		if err == nil {
			rt = &r
		}
		if !x.holds(ctx, st, rt) {
			st.cancel()
		}
	}
}

// reserved answers Tidepool's own paths on a preview host.
func (x *proxy) reserved(w http.ResponseWriter, r *http.Request, rt route) {
	if r.URL.Path != ticketPath || (r.Method != http.MethodGet && r.Method != http.MethodHead) {
		page(w, http.StatusNotFound, "There is nothing here.")
		return
	}
	now := x.s.clock.Now()
	c, ok := verify(x.signingKey(), kindTicket, r.URL.Query().Get("token"), now)
	if !ok || c.Preview != rt.p.ID || !x.useNonce(c.Nonce, now) {
		page(w, http.StatusForbidden, "This sign-in link has expired or was already used. Open the preview again.")
		return
	}
	expires := now.Add(CookieTTL)
	if c.Absolute != 0 && time.Unix(c.Absolute, 0).Before(expires) {
		expires = time.Unix(c.Absolute, 0)
	}
	if c.Session == "" && now.Add(ProxyCookieTTL).Before(expires) {
		expires = now.Add(ProxyCookieTTL)
	}
	c.Nonce, c.Expires = "", expires.Unix()
	secure := x.secure(r)
	ck := &http.Cookie{Name: cookieName(secure), Value: sign(x.signingKey(), kindCookie, c), Path: "/",
		MaxAge: max(int(expires.Sub(now).Seconds()), 1), HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode}
	// As the UI's session cookie: plain HTTP works when the operator
	// allows it.
	ck.Secure = secure
	http.SetCookie(w, ck)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	//nolint:gosec // G710: safePath keeps the redirect to a path on this host
	http.Redirect(w, r, safePath(r.URL.Query().Get("next")), http.StatusSeeOther)
}

func (x *proxy) signingKey() []byte {
	if x.key == nil {
		return nil
	}
	return x.key()
}

// useNonce marks a ticket's nonce used, and reports whether it was
// unused. Nonces are kept until their tickets expire.
func (x *proxy) useNonce(nonce string, now time.Time) bool {
	x.mu.Lock()
	defer x.mu.Unlock()
	for n, until := range x.nonces {
		if !now.Before(until) {
			delete(x.nonces, n)
		}
	}
	if _, used := x.nonces[nonce]; used || nonce == "" {
		return false
	}
	x.nonces[nonce] = now.Add(TicketTTL)
	return true
}

func cookieName(secure bool) string {
	if secure {
		return CookieSecure
	}
	return CookiePlain
}

// safePath returns next when it is a path on this host, and "/"
// otherwise.
func safePath(next string) string {
	if next == "" || !strings.HasPrefix(next, "/") || strings.HasPrefix(next, "//") || strings.ContainsAny(next, "\\\r\n\t") {
		return "/"
	}
	u, err := url.Parse(next)
	if err != nil || u.Scheme != "" || u.Host != "" {
		return "/"
	}
	return next
}

// Ticket returns the URL on the preview's host that gives a browser the
// preview's cookie for the grant and then goes to next, a path on the
// host. It is good once, for TicketTTL.
func (s *Service) Ticket(p Preview, g Grant, next string) string {
	c := claims{Preview: p.ID, User: g.UserID, Session: g.Session, GroupAdmin: g.GroupAdmin,
		Expires: s.clock.Now().Add(TicketTTL).Unix(), Nonce: newID()}
	if !g.Absolute.IsZero() {
		c.Absolute = g.Absolute.Unix()
	}
	q := url.Values{"token": {sign(s.proxy.signingKey(), kindTicket, c)}, "next": {safePath(next)}}
	return s.URL(p.Subdomain) + ticketPath + "?" + q.Encode()
}

// navigation reports whether the request is a browser opening a page,
// which can follow a redirect to sign in.
func navigation(r *http.Request) bool {
	if r.Method != http.MethodGet || r.Header.Get("Upgrade") != "" {
		return false
	}
	// A frame is no place to sign in: the UI refuses it too, so a page
	// can't get a preview its cookie without the viewer seeing it open.
	if dest := r.Header.Get("Sec-Fetch-Dest"); dest != "" && dest != "document" {
		return false
	}
	if mode := r.Header.Get("Sec-Fetch-Mode"); mode != "" {
		return mode == "navigate"
	}
	return strings.Contains(r.Header.Get("Accept"), "text/html")
}

// authorize checks a private preview's request: it reports whether the
// grant of its cookie, nil for none, still holds and its user may open
// the server's previews. Otherwise it answers the request, sending a
// browser opening a page through the UI to sign in.
func (x *proxy) authorize(w http.ResponseWriter, r *http.Request, rt route, g *Grant) bool {
	if g != nil {
		viewer, live, err := x.sessions.PreviewViewer(r.Context(), *g)
		can := false
		if err == nil && live {
			can, err = x.s.CanView(r.Context(), viewer.UserID, viewer.Admin || g.GroupAdmin, rt.v)
		}
		switch {
		case err != nil:
			x.s.log.Error("previews: checking a preview's viewer", "error", err.Error())
			page(w, http.StatusInternalServerError, "Tidepool failed to check your sign-in.")
			return false
		case live && can:
			return true
		case live:
			page(w, http.StatusForbidden, "You don't have access to this preview.")
			return false
		}
	}
	public := x.s.cfg().Server.PublicURL
	if !navigation(r) || public == "" {
		w.Header().Set("WWW-Authenticate", `Cookie realm="tidepool preview"`)
		page(w, http.StatusUnauthorized, "This preview is private. Open it in a browser signed in to Tidepool.")
		return false
	}
	q := url.Values{"preview": {rt.p.ID}, "next": {r.URL.RequestURI()}}
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, strings.TrimSuffix(public, "/")+AuthorizePath+"?"+q.Encode(), http.StatusSeeOther)
	return false
}

// cookieGrant reads the grant of the request's preview cookie, when it
// is one this preview's host was given and hasn't expired.
func (x *proxy) cookieGrant(r *http.Request, rt route) (Grant, bool) {
	ck, err := r.Cookie(cookieName(x.secure(r)))
	if err != nil {
		return Grant{}, false
	}
	c, ok := verify(x.signingKey(), kindCookie, ck.Value, x.s.clock.Now())
	if !ok || c.Preview != rt.p.ID {
		return Grant{}, false
	}
	g := Grant{UserID: c.User, Session: c.Session, GroupAdmin: c.GroupAdmin}
	if c.Absolute != 0 {
		g.Absolute = time.Unix(c.Absolute, 0)
	}
	return g, true
}

// rewrite points a request at its server's port. The address names the
// server and the port for dialContext; the Host header stays the
// preview's, as the app's links and cookies expect.
func (x *proxy) rewrite(pr *httputil.ProxyRequest) {
	rt := routeOf(pr.In.Context())
	pr.Out.URL.Scheme = "http"
	pr.Out.URL.Host = net.JoinHostPort(rt.v.ID, strconv.Itoa(rt.p.Port))
	pr.Out.Host = pr.In.Host
	// The trailers the client sends after its body go on with it.
	pr.Out.Trailer = pr.In.Trailer
	for name := range pr.Out.Header {
		if strings.HasPrefix(name, "X-Forwarded-") || strings.HasPrefix(name, "X-Original-") || slices.Contains(clientHeaders, name) {
			pr.Out.Header.Del(name)
		}
	}
	pr.Out.Header.Set("X-Forwarded-For", x.clientIP(pr.In))
	pr.Out.Header.Set("X-Forwarded-Host", pr.In.Host)
	proto := "http"
	if x.https(pr.In) {
		proto = "https"
	}
	pr.Out.Header.Set("X-Forwarded-Proto", proto)
	// A Tidepool API token sent here by mistake stays here; the app's
	// own Authorization passes through.
	if scheme, token, _ := strings.Cut(pr.In.Header.Get("Authorization"), " "); strings.EqualFold(scheme, "Bearer") &&
		strings.HasPrefix(strings.TrimSpace(token), tokenPrefix) {
		pr.Out.Header.Del("Authorization")
	}
	stripCookie(pr.Out.Header)
}

// stripCookie takes the preview's cookie, which is Tidepool's and not
// the app's, out of a request's Cookie header, and leaves the rest of
// the header as the client wrote it.
func stripCookie(h http.Header) {
	lines := h.Values("Cookie")
	if len(lines) == 0 {
		return
	}
	h.Del("Cookie")
	for _, line := range lines {
		pairs := strings.Split(line, ";")
		kept := pairs[:0]
		for _, pair := range pairs {
			name, _, _ := strings.Cut(pair, "=")
			if name = strings.TrimSpace(name); name != CookieSecure && name != CookiePlain {
				kept = append(kept, pair)
			}
		}
		if rest := strings.TrimLeft(strings.Join(kept, ";"), " "); rest != "" {
			h.Add("Cookie", rest)
		}
	}
}

// modifyResponse takes out of an app's response what isn't the app's to
// send: a cookie of the preview's name, so it can't replace the one its
// host was given, and Clear-Site-Data, which would clear the cookies of
// every host of the site. When the app names the request itself, its
// X-Request-Id is the response's and the control server's own is left
// out.
func modifyResponse(resp *http.Response) error {
	if set := resp.Header.Values("Set-Cookie"); len(set) > 0 {
		resp.Header.Del("Set-Cookie")
		for _, line := range set {
			name, _, _ := strings.Cut(line, "=")
			if name = strings.TrimSpace(name); name != CookieSecure && name != CookiePlain {
				resp.Header.Add("Set-Cookie", line)
			}
		}
	}
	resp.Header.Del("Clear-Site-Data")
	if pd, _ := resp.Request.Context().Value(routeKey{}).(*proxied); pd != nil && resp.Header.Get(requestIDHeader) != "" {
		pd.header.Del(requestIDHeader)
	}
	return nil
}

// roundTripper is a RoundTrip func as an http.RoundTripper.
type roundTripper func(r *http.Request) (*http.Response, error)

func (f roundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// roundTrip sends a request in flight to its server.
func (x *proxy) roundTrip(r *http.Request) (*http.Response, error) {
	many := false
	if pd, _ := r.Context().Value(routeKey{}).(*proxied); pd != nil {
		x.mu.Lock()
		l := x.load[pd.rt.v.ID]
		many = l != nil && l.total > maxIdlePerPort
		x.mu.Unlock()
		r = r.WithContext(pd.trace(r.Context()))
	}
	if many {
		return x.burst.RoundTrip(r)
	}
	return x.tr.RoundTrip(r)
}

// dialContext connects to the server and port the address names. The
// requests in flight are what is bounded (acquire), and so the
// connections are: one each, and those kept idle between them. When the
// tunnel has no stream for one, the idle ones are closed, as they are better
// used by requests, and it waits for one while the request has no other
// connection and may still wait.
func (x *proxy) dialContext(ctx context.Context, _, addr string) (net.Conn, error) {
	vmID, portText, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		return nil, err
	}
	if x.dial == nil {
		return nil, ErrOffline
	}
	pd, _ := ctx.Value(routeKey{}).(*proxied)
	if pd == nil {
		pd = &proxied{until: x.s.clock.Now().Add(slotWait), conn: ctx}
	}
	wanted := pd.wanted()
	var soon, late clock.Timer
	for {
		c, err := x.dial(ctx, vmID, port, pd.rt.p.Effective == AccessPublic)
		crowded, ok := errors.AsType[*tunnel.CrowdedError](err)
		if !ok || wanted.Err() != nil {
			return c, err
		}
		if late == nil {
			x.tr.CloseIdleConnections()
			soon, late = x.s.clock.NewTimer(burstWait), x.s.clock.NewTimer(x.s.clock.Until(pd.until))
			defer soon.Stop()
			defer late.Stop()
		}
		select {
		case <-crowded.Freed:
		case <-soon.C():
			x.burst.CloseIdleConnections()
		case <-late.C():
			return nil, err
		case <-wanted.Done():
			return nil, err
		}
	}
}

// upstreamError answers a request whose server couldn't be reached.
func (x *proxy) upstreamError(w http.ResponseWriter, r *http.Request, err error) {
	rt := routeOf(r.Context())
	switch {
	case errors.Is(err, ErrOffline):
		page(w, http.StatusServiceUnavailable, fmt.Sprintf("The server %s is not connected to Tidepool right now.", rt.v.Name))
	case errors.Is(err, errBusy):
		w.Header().Set("Retry-After", "1")
		page(w, http.StatusServiceUnavailable, fmt.Sprintf("The server %s has too many preview connections open.", rt.v.Name))
	case errors.Is(err, errCrowded):
		w.Header().Set("Retry-After", "1")
		page(w, http.StatusServiceUnavailable, fmt.Sprintf("The server %s has too many connections open; try again in a moment.", rt.v.Name))
	case errors.Is(err, ErrRefused):
		page(w, http.StatusBadGateway, fmt.Sprintf("Nothing answered on port %d of %s.", rt.p.Port, rt.v.Name))
	default:
		x.s.log.Debug("previews: a preview's request failed", "preview", rt.p.ID, "error", err.Error())
		page(w, http.StatusBadGateway, fmt.Sprintf("The request to port %d of %s failed.", rt.p.Port, rt.v.Name))
	}
}
