// Package activityapi serves the activity feed's event stream, GET
// /api/events (PRD §13.11): the caller's feed as Server-Sent Events.
package activityapi

import (
	"encoding/json"
	"errors"
	"net"
	"net/http"

	"github.com/go-chi/chi/v5"

	"github.com/josegonzalez/tidepool/internal/activity"
	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/events"
	"github.com/josegonzalez/tidepool/internal/server"
)

// Options configures the routes.
type Options struct {
	// Feed is the activity feed. Required.
	Feed *activity.Feed
	// Viewer names the caller, or refuses the request with
	// activity.ErrUnauthenticated (401) or another error (500). Nil
	// refuses every request (activity.Nobody); until sign-in exists the
	// server passes activity.PreSignIn.
	Viewer activity.ViewerFunc
	// ClientIP returns the client's address, which keys the open-stream
	// cap of a request nobody is signed in for. Nil uses the TCP peer.
	ClientIP func(*http.Request) string
}

// MountStreams returns the function that adds GET /api/events to a
// router, for server.Options.MountStreams: the stream lasts until the
// client leaves, the stream's lifetime ends or the hub closes.
func MountStreams(o Options) func(chi.Router) {
	if o.Viewer == nil {
		o.Viewer = activity.Nobody
	}
	if o.ClientIP == nil {
		o.ClientIP = PeerIP
	}
	return func(r chi.Router) {
		r.Get("/api/events", func(w http.ResponseWriter, r *http.Request) { stream(w, r, o) })
	}
}

// PeerIP returns the address of the TCP peer that sent r.
func PeerIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func stream(w http.ResponseWriter, r *http.Request, o Options) {
	v, err := o.Viewer(r)
	switch {
	case errors.Is(err, activity.ErrUnauthenticated):
		server.WriteError(w, http.StatusUnauthorized, "unauthorized", "Sign in or send an API token.")
		return
	case err != nil:
		server.WriteError(w, http.StatusInternalServerError, "internal_error", "The server failed; the request ID names it in the server log.")
		return
	}
	q := r.URL.Query()
	f := activity.Filter{Viewer: v, Who: q.Get("who"), Kind: q.Get("kind")}
	if err := f.Validate(); err != nil {
		server.WriteError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	o.Feed.Hub().Serve(w, r, events.StreamOptions{
		Filter: f.MatchesEvent,
		Render: render,
		Key:    activity.StreamKey(v, o.ClientIP(r)),
		Error: func(w http.ResponseWriter, _ *http.Request, status int, code, message string) {
			server.WriteError(w, status, code, message)
		},
	})
}

// render is an activity event's data: the entry as JSON.
func render(ev events.Event) ([]byte, error) {
	return json.Marshal(Model(ev.Data.(activity.Entry)))
}

// Model returns e as the API's ActivityEntry.
func Model(e activity.Entry) gen.ActivityEntry {
	m := gen.ActivityEntry{
		Id:      e.ID,
		At:      e.At,
		Kind:    gen.ActivityKind(e.Kind),
		Action:  e.Action,
		Actor:   gen.ActivityActor{Id: opt(e.ActorID), Name: e.ActorName},
		OwnerId: opt(e.OwnerID),
		Summary: e.Summary,
	}
	if e.TargetType != "" || e.TargetID != "" || e.TargetName != "" {
		m.Target = &gen.ActivityTarget{Type: opt(e.TargetType), Id: opt(e.TargetID), Name: opt(e.TargetName)}
	}
	return m
}

// opt returns a pointer to s, or nil for "".
func opt(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}
