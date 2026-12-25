package terminal

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"

	"github.com/coder/websocket"
	"github.com/go-chi/chi/v5"

	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/gateway"
	"github.com/josegonzalez/tidepool/internal/server"
)

// The live view's WebSocket (PRD §7.17.2, §13.6): GET
// /api/sessions/{id}/live watches a live session, or with ?mode=write
// asks to join it read-write, through gateway.Server.Join, so it is
// allowed, asked about, audited and limited as a join through the
// gateway is.
//
// The server sends text messages with a JSON control message and binary
// messages with the session's output:
//
//	{"type":"status","message":"..."}  what the join waits for
//	{"type":"joined","write":bool,"silent":bool,"user":"...","server":"..."}
//	{"type":"size","cols":N,"rows":N}  the session's terminal size
//	{"type":"end","reason":"..."}      the watch ended, then a close
//
// A read-write joiner's binary messages are its input, limited as the
// terminal's are; a view-only watcher's are dropped. The browser sends
// no text messages. The route is for browsers only, from the UI's own
// origin, as the terminal's is.

// LiveRoute is the live view's route.
const LiveRoute = "/api/sessions/{id}/live"

// Watcher is a live session's watcher (gateway.Watcher).
type Watcher interface {
	Next(ctx context.Context) (gateway.LiveEvent, error)
	Write(p []byte) (int, error)
	Close()
	Reason() string
	Writable() bool
	Silent() bool
	Info() gateway.LiveInfo
}

// liveMessage is a control message to the browser.
type liveMessage struct {
	Type    string `json:"type"`
	Message string `json:"message,omitempty"`
	Reason  string `json:"reason,omitempty"`
	Write   bool   `json:"write,omitempty"`
	Silent  bool   `json:"silent,omitempty"`
	User    string `json:"user,omitempty"`
	Server  string `json:"server,omitempty"`
	Cols    int    `json:"cols,omitempty"`
	Rows    int    `json:"rows,omitempty"`
}

func sendLive(ctx context.Context, ws *websocket.Conn, m liveMessage) error {
	b, _ := json.Marshal(m)
	return ws.Write(ctx, websocket.MessageText, b)
}

// endLive tells the browser why the watch ended and closes the
// WebSocket normally.
func endLive(ctx context.Context, ws *websocket.Conn, reason string) {
	_ = sendLive(ctx, ws, liveMessage{Type: "end", Reason: reason})
	_ = ws.Close(websocket.StatusNormalClosure, "the watch ended")
}

// browserMessage is a message the browser sent.
type browserMessage struct {
	typ websocket.MessageType
	msg []byte
}

// serveLive checks the request, upgrades it, joins and relays the
// session.
func serveLive(w http.ResponseWriter, r *http.Request, o Options) {
	ctx := r.Context()
	p := auth.FromContext(ctx)
	if !sameOrigin(r) {
		server.WriteError(w, http.StatusForbidden, "cross_origin", "Cross-origin requests that change things are refused.")
		return
	}
	write := r.URL.Query().Get("mode") == "write"
	ws, err := websocket.Accept(w, r, nil)
	if err != nil {
		return
	}
	defer func() { _ = ws.CloseNow() }()
	ws.SetReadLimit(o.MaxMessage)
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	// The browser's messages are read from the start, so its leaving
	// while the join waits withdraws the request.
	msgs := make(chan browserMessage)
	go func() {
		defer cancel()
		for {
			typ, msg, err := ws.Read(ctx)
			if err != nil {
				return
			}
			select {
			case msgs <- browserMessage{typ, msg}:
			case <-ctx.Done():
				return
			}
		}
	}()
	wt, err := o.Join(ctx, gateway.JoinRequest{User: p.User, SessionID: chi.URLParam(r, "id"), Write: write,
		ClientIP: o.ClientIP(r), Via: "web", Status: func(msg string) {
			_ = sendLive(ctx, ws, liveMessage{Type: "status", Message: msg})
		}})
	if err != nil {
		reason := "the gateway couldn't join the session; try again in a moment"
		if rf := (&gateway.Refusal{}); errors.As(err, &rf) {
			reason = rf.Message
		} else if ctx.Err() == nil {
			o.Logger.Warn("terminal: joining a session", slog.String("error", err.Error()))
		}
		endLive(ctx, ws, reason)
		return
	}
	defer wt.Close()
	info := wt.Info()
	if sendLive(ctx, ws, liveMessage{Type: "joined", Write: wt.Writable(), Silent: wt.Silent(), User: info.Username,
		Server: info.Target.Name}) != nil {
		return
	}
	go ping(ctx, ws, o)
	go relayLiveInput(ctx, ws, wt, msgs, o, o.KeepAlive(p), cancel)
	for {
		ev, err := wt.Next(ctx)
		if err != nil {
			if ctx.Err() == nil {
				endLive(ctx, ws, wt.Reason())
			}
			return
		}
		if ev.Data == nil {
			err = sendLive(ctx, ws, liveMessage{Type: "size", Cols: ev.Cols, Rows: ev.Rows})
		} else {
			err = ws.Write(ctx, websocket.MessageBinary, ev.Data)
		}
		if err != nil {
			return
		}
	}
}

// relayLiveInput passes a read-write joiner's input to the session, and
// drops a view-only watcher's; a browser that breaks a limit or sends a
// text message is closed, and cancel ends the watch. Input the session
// refuses stops the relay without ending the watch, which the gateway
// ends with its reason (the session's input closed, or the session
// ended), for the page to say.
func relayLiveInput(ctx context.Context, ws *websocket.Conn, wt Watcher, msgs <-chan browserMessage, o Options,
	alive func(context.Context), cancel func()) {
	refused := false
	defer func() {
		if !refused {
			cancel()
		}
	}()
	input := newLimiter(o.InputRate, o.InputBurst, o.Clock)
	for {
		var m browserMessage
		select {
		case m = <-msgs:
		case <-ctx.Done():
			return
		}
		if m.typ != websocket.MessageBinary {
			_ = ws.Close(websocket.StatusUnsupportedData, "unknown message")
			return
		}
		if !input.allow(float64(len(m.msg) + messageCost)) {
			_ = ws.Close(websocket.StatusPolicyViolation, "too much input")
			return
		}
		if !wt.Writable() {
			continue
		}
		alive(ctx)
		if _, err := wt.Write(m.msg); err != nil {
			refused = true
			return
		}
	}
}
