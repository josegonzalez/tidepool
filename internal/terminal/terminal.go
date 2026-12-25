// Package terminal is the web terminal's WebSocket (PRD §7.14, §13.6):
// GET /api/vms/{id}/terminal upgrades to a WebSocket that carries a
// terminal session on the caller's own server, which the gateway opens
// as it does an SSH session (gateway.Server.OpenWeb), so it is routed,
// limited, audited and recorded like one.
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
	"github.com/josegonzalez/tidepool/internal/server"
	"github.com/josegonzalez/tidepool/internal/vms"
	"github.com/josegonzalez/tidepool/internal/vms/vmsapi"
)

// Route is the terminal's route.
const Route = "/api/vms/{id}/terminal"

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
		o.Logger.Error("terminal: reading the server", slog.String("error", err.Error()),
			slog.String("request_id", server.RequestID(ctx)))
		server.WriteError(w, http.StatusInternalServerError, "internal_error", "The server failed; the request ID names it in the server log.")
		return
	case !can:
		server.WriteError(w, http.StatusForbidden, "forbidden",
			"You can open a terminal only on your own servers and on those shared with you to connect to.")
		return
	}
	cols, rows := sizeParam(r, "cols", 80), sizeParam(r, "rows", 24)
	// The origin was checked above; Accept checks it again.
	ws, err := websocket.Accept(w, r, nil)
	if err != nil {
		return
	}
	defer func() { _ = ws.CloseNow() }()
	ws.SetReadLimit(o.MaxMessage)
	// host opens a shell on the server itself, not its devcontainer
	// (§7.20.3); the gateway checks the caller may.
	host := r.URL.Query().Get("host") == "true"
	sess, err := o.Open(ctx, gateway.WebRequest{User: p.User, ClientIP: o.ClientIP(r), Server: v.ID, Cols: cols, Rows: rows, Host: host})
	if err != nil {
		refuse(ctx, ws, err, o.Logger)
		return
	}
	run(ctx, ws, sess, o, o.KeepAlive(p))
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

// run relays the session until it ends, the browser leaves or breaks a
// limit, or ctx ends.
func run(ctx context.Context, ws *websocket.Conn, sess Session, o Options, alive func(context.Context)) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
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
	go ping(ctx, ws, o)

	input := newLimiter(o.InputRate, o.InputBurst, o.Clock)
	controls := newLimiter(o.Rate, o.Burst, o.Clock)
	for {
		typ, msg, err := ws.Read(ctx)
		if err != nil {
			break
		}
		if typ == websocket.MessageBinary {
			if !input.allow(float64(len(msg) + messageCost)) {
				_ = ws.Close(websocket.StatusPolicyViolation, "too much input")
				break
			}
			alive(ctx)
			if _, err := sess.Write(msg); err != nil {
				break
			}
			continue
		}
		if !controls.allow(1) {
			_ = ws.Close(websocket.StatusPolicyViolation, "too many messages")
			break
		}
		var c control
		if json.Unmarshal(msg, &c) != nil || c.Type != "resize" {
			_ = ws.Close(websocket.StatusUnsupportedData, "unknown message")
			break
		}
		_ = sess.Resize(bound(c.Cols), bound(c.Rows))
	}
	closeSess()
	cancel()
	<-outDone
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
