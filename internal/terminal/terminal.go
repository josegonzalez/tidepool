// Package terminal is the web terminal's WebSocket (PRD §7.14, §13.6):
// GET /api/vms/{id}/terminal upgrades to a WebSocket that carries a
// terminal session on the caller's own server, which the gateway opens
// as it does an SSH session (gateway.Server.OpenWeb), so it is routed,
// limited, audited and recorded like one.
//
// GET /api/hosts/{id}/terminal is the same on a registered host, as one of
// the caller's logins there (§7.35.9).
//
// The protocol is small. The browser sends binary messages with the
// user's input and text messages with a JSON control message, of which
// there is one: {"type":"resize","cols":N,"rows":N}. The server sends
// binary messages with the terminal's output and, when the session
// ends, a text message {"type":"exit","status":N} (status left out when
// the session ended without one), then closes the WebSocket normally.
//
// The route is for browsers only (a web sign-in, not an API token), the
// WebSocket must come from the UI's own origin, and every message is at
// most MaxMessage bytes. Input is limited by bytes, InputRate a second
// after a burst of InputBurst, each message counting messageCost bytes
// besides its own, so typing, pastes and mouse reports all fit; control
// messages are limited by count, Rate a second after a burst of Burst. A
// browser that breaks a limit is closed.
package terminal

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"
	"github.com/go-chi/chi/v5"

	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/gateway"
	"github.com/josegonzalez/tidepool/internal/hosts"
	"github.com/josegonzalez/tidepool/internal/permissions"
	"github.com/josegonzalez/tidepool/internal/server"
	"github.com/josegonzalez/tidepool/internal/vms"
	"github.com/josegonzalez/tidepool/internal/vms/vmsapi"
)

// Route is the terminal's route.
const Route = "/api/vms/{id}/terminal"

// HostRoute is the terminal's route on a registered host (PRD §7.35.9).
const HostRoute = "/api/hosts/{id}/terminal"

// Session is an open terminal session (gateway.WebSession).
type Session interface {
	io.ReadWriteCloser
	Resize(cols, rows int) error
	Exit() (status int, ok bool)
}

// Options configures the terminal's route.
type Options struct {
	// Servers reads a server (vms.Service.Get). Required.
	Servers func(ctx context.Context, id string) (vms.VM, error)
	// Hosts, when set, returns what the user may do on the registered host
	// with the id, or hosts.ErrNotFound (hosts.Service.Access), for
	// HostRoute.
	Hosts func(ctx context.Context, userID, id string) (hosts.Access, error)
	// Open opens a session (gateway.Server.OpenWeb). Required.
	Open func(ctx context.Context, r gateway.WebRequest) (Session, error)
	// Join, when set, watches or joins a live session
	// (gateway.Server.Join), for the live view's route (live.go).
	Join func(ctx context.Context, r gateway.JoinRequest) (Watcher, error)
	// ClientIP is the request's client address. Required.
	ClientIP func(r *http.Request) string
	// MaxMessage is the most bytes in one message from the browser;
	// InputRate and InputBurst limit its input, in bytes a second and
	// bytes; Rate and Burst limit its control messages, in messages a
	// second and messages. The defaults below when zero.
	MaxMessage int64
	InputRate  float64
	InputBurst float64
	Rate       float64
	Burst      float64
	// KeepAlive, when set, returns what is called on each input message,
	// to slide the browser session's idle expiry while the user types
	// (auth.Service.KeepAlive).
	KeepAlive func(*auth.Principal) func(context.Context)
	// PingEvery is how often the server pings the browser, so a proxy
	// in front doesn't drop a quiet terminal; DefaultPingEvery when zero.
	PingEvery time.Duration
	Clock     clock.Clock
	Logger    *slog.Logger

	// pinged, when set, sees each ping's result. Tests set it.
	pinged func(error)
}

// The defaults of Options.
const (
	DefaultMaxMessage = 64 << 10
	DefaultInputRate  = 1 << 20
	DefaultInputBurst = 4 << 20
	DefaultRate       = 20
	DefaultBurst      = 100
	DefaultPingEvery  = 30 * time.Second
)

// messageCost is what each input message counts against the input limit
// besides its bytes, so many small messages are limited as well as big
// ones.
const messageCost = 64

// finishWait is how long a session that takes no more input has to send the
// rest of its output, such as why it was refused, and its exit status.
const finishWait = 5 * time.Second

// Terminal sizes are bounded to [1, MaxSize] columns and rows.
const MaxSize = 500

// readBuffer is the most output sent in one message.
const readBuffer = 32 << 10

// Mount returns the function that adds the terminal's route to a
// router, for server.Options.MountStreams, behind
// auth.Service.TrackStreams, so signing out, or anything else that ends
// the web session, closes the terminal.
func Mount(o Options) func(chi.Router) {
	if o.MaxMessage <= 0 {
		o.MaxMessage = DefaultMaxMessage
	}
	if o.InputRate <= 0 {
		o.InputRate = DefaultInputRate
	}
	if o.InputBurst <= 0 {
		o.InputBurst = DefaultInputBurst
	}
	if o.KeepAlive == nil {
		o.KeepAlive = func(*auth.Principal) func(context.Context) { return func(context.Context) {} }
	}
	if o.Rate <= 0 {
		o.Rate = DefaultRate
	}
	if o.Burst <= 0 {
		o.Burst = DefaultBurst
	}
	if o.PingEvery <= 0 {
		o.PingEvery = DefaultPingEvery
	}
	if o.Clock == nil {
		o.Clock = clock.New()
	}
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	return func(r chi.Router) {
		r.Get(Route, func(w http.ResponseWriter, r *http.Request) { serve(w, r, o) })
		if o.Hosts != nil {
			r.Get(HostRoute, func(w http.ResponseWriter, r *http.Request) { serveHost(w, r, o) })
		}
		if o.Join != nil {
			r.Get(LiveRoute, func(w http.ResponseWriter, r *http.Request) { serveLive(w, r, o) })
		}
	}
}

// serve checks the request, upgrades it and runs the session.
func serve(w http.ResponseWriter, r *http.Request, o Options) {
	ctx := r.Context()
	p := auth.FromContext(ctx)
	if !sameOrigin(r) {
		server.WriteError(w, http.StatusForbidden, "cross_origin", "Cross-origin requests that change things are refused.")
		return
	}
	v, err := o.Servers(ctx, chi.URLParam(r, "id"))
	var reach vmsapi.Reach
	can := false
	if err == nil {
		reach, err = vmsapi.ReachOf(ctx, p, v)
	}
	if err == nil {
		can, err = vmsapi.CanConnect(ctx, p, v)
	}
	switch {
	case errors.Is(err, vms.ErrNotFound), err == nil && !reach.Sees():
		server.WriteError(w, http.StatusNotFound, "not_found", "No such object.")
		return
	case err != nil:
		failed(w, r, o, "terminal: reading the server", err)
		return
	case !can:
		server.WriteError(w, http.StatusForbidden, "forbidden",
			"You can open a terminal only on your own servers and on those shared with you to connect to.")
		return
	}
	// host opens a shell on the server itself, not its devcontainer
	// (§7.20.3); the gateway checks the caller may.
	upgrade(w, r, o, p, gateway.WebRequest{Server: v.ID, Host: r.URL.Query().Get("host") == "true"})
}

// serveHost is serve for a registered host, as the login the query names.
// A host the caller can't see isn't found, as in the API. Whether they
// have the login is the gateway's to say, in the terminal, and it audits
// the refusal.
func serveHost(w http.ResponseWriter, r *http.Request, o Options) {
	p := auth.FromContext(r.Context())
	if !sameOrigin(r) {
		server.WriteError(w, http.StatusForbidden, "cross_origin", "Cross-origin requests that change things are refused.")
		return
	}
	a, err := o.Hosts(r.Context(), p.User.ID, chi.URLParam(r, "id"))
	if errors.Is(err, hosts.ErrNotFound) {
		server.WriteError(w, http.StatusNotFound, "not_found", "No such object.")
		return
	}
	if err != nil {
		failed(w, r, o, "terminal: reading the access to a host", err)
		return
	}
	login := r.URL.Query().Get("login")
	if !permissions.ValidLogin(login) {
		server.WriteError(w, http.StatusBadRequest, "invalid_request", "Name the login to use on the host in the query's login.")
		return
	}
	upgrade(w, r, o, p, gateway.WebRequest{HostID: a.Host.ID, Login: login})
}

// failed answers a request that failed for err, and logs it.
func failed(w http.ResponseWriter, r *http.Request, o Options, what string, err error) {
	o.Logger.Error(what, slog.String("error", err.Error()), slog.String("request_id", server.RequestID(r.Context())))
	server.WriteError(w, http.StatusInternalServerError, "internal_error", "The server failed; the request ID names it in the server log.")
}

// upgrade upgrades the request, whose origin was checked, and runs the
// session req for its caller.
func upgrade(w http.ResponseWriter, r *http.Request, o Options, p *auth.Principal, req gateway.WebRequest) {
	ctx := r.Context()
	req.User, req.ClientIP = p.User, o.ClientIP(r)
	req.Cols, req.Rows = sizeParam(r, "cols", 80), sizeParam(r, "rows", 24)
	// The origin was checked above; Accept checks it again.
	ws, err := websocket.Accept(w, r, nil)
	if err != nil {
		return
	}
	defer func() { _ = ws.CloseNow() }()
	ws.SetReadLimit(o.MaxMessage)
	run(ctx, ws, req, o, o.KeepAlive(p))
}

// sameOrigin reports whether a browser's WebSocket comes from the page's
// own origin: by Sec-Fetch-Site when the browser sends it, and by its
// Origin, which must be there, matching the request's host.
func sameOrigin(r *http.Request) bool {
	if site := r.Header.Get("Sec-Fetch-Site"); site != "" && site != "same-origin" {
		return false
	}
	origin := r.Header.Get("Origin")
	if origin == "" {
		return false
	}
	u, err := url.Parse(origin)
	return err == nil && u.Host != "" && strings.EqualFold(u.Host, r.Host)
}

// sizeParam is a terminal size from the query, bounded, or def.
func sizeParam(r *http.Request, name string, def int) int {
	n, err := strconv.Atoi(r.URL.Query().Get(name))
	if err != nil {
		return def
	}
	return bound(n)
}

// bound bounds a terminal size to [1, MaxSize].
func bound(n int) int { return min(max(n, 1), MaxSize) }

// exitMessage is the message that ends a session.
type exitMessage struct {
	Type   string `json:"type"`
	Status *int   `json:"status,omitempty"`
}

// refuse tells the browser why the session couldn't open, as the gateway
// tells an SSH client: the message on the terminal and exit status 1.
func refuse(ctx context.Context, ws *websocket.Conn, err error, log *slog.Logger) {
	msg := "the gateway couldn't open the terminal; try again in a moment"
	if r := (&gateway.Refusal{}); errors.As(err, &r) {
		msg = r.Message
	} else {
		log.Warn("terminal: opening a session", slog.String("error", err.Error()))
	}
	_ = ws.Write(ctx, websocket.MessageBinary, []byte("tidepool: "+msg+"\r\n"))
	status := 1
	end(ctx, ws, &status)
}

// end sends the exit message and closes the WebSocket normally.
func end(ctx context.Context, ws *websocket.Conn, status *int) {
	b, _ := json.Marshal(exitMessage{Type: "exit", Status: status})
	_ = ws.Write(ctx, websocket.MessageText, b)
	_ = ws.Close(websocket.StatusNormalClosure, "the session ended")
}

// control is a control message from the browser.
type control struct {
	Type string `json:"type"`
	Cols int    `json:"cols"`
	Rows int    `json:"rows"`
}

// message is one the browser sent, or why there are no more.
type message struct {
	typ  websocket.MessageType
	data []byte
	err  error
	// size is a control message's content, once it is checked.
	size control
}

// receive passes what the browser sends to msgs, one message at a time, until
// it leaves or ctx ends.
func receive(ctx context.Context, ws *websocket.Conn, msgs chan<- message) {
	for {
		typ, b, err := ws.Read(ctx)
		select {
		case msgs <- message{typ: typ, data: b, err: err}:
		case <-ctx.Done():
			return
		}
		if err != nil {
			return
		}
	}
}

// opened is a session that Open returned, or why it didn't.
type opened struct {
	sess Session
	err  error
}

// run opens the session req and relays it until it ends, the browser leaves
// or breaks a limit, or ctx ends. Reaching a machine can take a while: a
// browser that leaves meanwhile stops the attempt, and what it sends waits
// for the session.
func run(ctx context.Context, ws *websocket.Conn, req gateway.WebRequest, o Options, alive func(context.Context)) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	msgs := make(chan message)
	go receive(ctx, ws, msgs)
	go ping(ctx, ws, o)
	in := &input{ws: ws, bytes: newLimiter(o.InputRate, o.InputBurst, o.Clock), controls: newLimiter(o.Rate, o.Burst, o.Clock), most: int(o.InputBurst)}

	ready := make(chan opened, 1)
	go func() {
		sess, err := o.Open(ctx, req)
		ready <- opened{sess, err}
	}()
	var op opened
	for opening := true; opening; {
		select {
		case op = <-ready:
			opening = false
		case m := <-msgs:
			if m.err == nil && in.take(m, func() { alive(ctx) }) {
				continue
			}
			cancel()
			if op = <-ready; op.err == nil {
				_ = op.sess.Close()
			}
			return
		}
	}
	if op.err != nil {
		refuse(ctx, ws, op.err, o.Logger)
		return
	}
	sess := op.sess
	var closeOnce sync.Once
	// Closing the session is the user leaving, unless the session ended
	// first.
	closeSess := func() { closeOnce.Do(func() { _ = sess.Close() }) }
	defer closeSess()

	outDone := make(chan struct{})
	go func() {
		defer close(outDone)
		buf := make([]byte, readBuffer)
		for {
			n, err := sess.Read(buf)
			if n > 0 {
				if werr := ws.Write(ctx, websocket.MessageBinary, buf[:n]); werr != nil {
					cancel()
					return
				}
			}
			if err != nil {
				var status *int
				if s, ok := sess.Exit(); ok {
					status = &s
				}
				end(ctx, ws, status)
				cancel()
				return
			}
		}
	}()

	in.start(sess)
	var late chan struct{}
	for ok := true; ok; {
		if in.refused && late == nil {
			// The session is over but for its last output.
			late = make(chan struct{})
			timer := o.Clock.AfterFunc(finishWait, func() { close(late) })
			defer timer.Stop()
		}
		select {
		case m := <-msgs:
			ok = m.err == nil && in.take(m, func() { alive(ctx) })
		case <-ctx.Done():
			ok = false
		case <-late:
			ok = false
		}
	}
	closeSess()
	cancel()
	<-outDone
}

// input is what the browser sends, within the limits. It waits until the
// session is open.
type input struct {
	ws              *websocket.Conn
	bytes, controls *limiter
	sess            Session
	// refused is that the session takes no more input, which is then dropped.
	refused bool
	// waiting is what was sent before the session opened, with at most most
	// bytes of input, of which held are taken. A message counts messageCost
	// besides its bytes.
	waiting    []message
	held, most int
}

// take handles a message, calling typed for input, and reports whether to
// go on: a browser that breaks a limit is closed.
func (in *input) take(m message, typed func()) bool {
	if m.typ == websocket.MessageBinary {
		if in.sess == nil {
			in.held += len(m.data) + messageCost
			// What it was read into can be far bigger than it is.
			m.data = bytes.Clone(m.data)
		}
		if !in.bytes.allow(float64(len(m.data)+messageCost)) || in.held > in.most {
			_ = in.ws.Close(websocket.StatusPolicyViolation, "too much input")
			return false
		}
		typed()
	} else {
		if !in.controls.allow(1) {
			_ = in.ws.Close(websocket.StatusPolicyViolation, "too many messages")
			return false
		}
		if json.Unmarshal(m.data, &m.size) != nil || m.size.Type != "resize" {
			_ = in.ws.Close(websocket.StatusUnsupportedData, "unknown message")
			return false
		}
		m.data = nil
	}
	if in.sess == nil {
		in.waiting = append(in.waiting, m)
	} else {
		in.pass(m)
	}
	return true
}

// pass gives the session a message, unless it takes no more.
func (in *input) pass(m message) {
	switch {
	case in.refused:
	case m.typ == websocket.MessageBinary:
		_, err := in.sess.Write(m.data)
		in.refused = err != nil
	default:
		_ = in.sess.Resize(bound(m.size.Cols), bound(m.size.Rows))
	}
}

// start gives the session, now open, what waited for it.
func (in *input) start(sess Session) {
	in.sess = sess
	for _, m := range in.waiting {
		in.pass(m)
	}
	in.waiting, in.held = nil, 0
}

// ping pings the browser every PingEvery until ctx ends.
func ping(ctx context.Context, ws *websocket.Conn, o Options) {
	t := o.Clock.NewTicker(o.PingEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C():
			// A ping still unanswered at the next tick ends the
			// terminal.
			pctx, cancel := context.WithCancel(ctx)
			timer := o.Clock.AfterFunc(o.PingEvery, cancel)
			err := ws.Ping(pctx)
			timer.Stop()
			cancel()
			if o.pinged != nil {
				o.pinged(err)
			}
			if err != nil && ctx.Err() == nil {
				// A browser that doesn't answer pings won't answer a
				// close handshake either: drop it.
				_ = ws.CloseNow()
				return
			}
		}
	}
}

// limiter is a token bucket.
type limiter struct {
	rate, burst, tokens float64
	last                time.Time
	clock               clock.Clock
}

func newLimiter(rate, burst float64, c clock.Clock) *limiter {
	return &limiter{rate: rate, burst: burst, tokens: burst, last: c.Now(), clock: c}
}

// allow takes n tokens, or reports that there aren't as many.
func (l *limiter) allow(n float64) bool {
	now := l.clock.Now()
	l.tokens = min(l.burst, l.tokens+now.Sub(l.last).Seconds()*l.rate)
	l.last = now
	if l.tokens < n {
		return false
	}
	l.tokens -= n
	return true
}
