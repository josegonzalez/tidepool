package vmsapi

import (
	"encoding/json"
	"net/http"

	"github.com/go-chi/chi/v5"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/events"
	"github.com/josegonzalez/tidepool/internal/server"
	"github.com/josegonzalez/tidepool/internal/vms"
)

// StreamOptions configures the server stream's route.
type StreamOptions struct {
	// Service is servers. Required.
	Service *vms.Service
}

// MountStreams returns the function that adds GET /api/vms/{id}/stream
// to a router, for server.Options.MountStreams, behind
// auth.Service.TrackStreams so the stream ends when the access it was
// opened with is revoked.
func MountStreams(o StreamOptions) func(chi.Router) {
	return func(r chi.Router) {
		r.Get("/api/vms/{id}/stream", func(w http.ResponseWriter, r *http.Request) { stream(w, r, o.Service) })
	}
}

// stream serves a server's state and progress log as Server-Sent Events
// (§13.11), to a caller who sees the server as GET /api/vms/{id} checks:
// a state event with the server each time its state changes, a progress
// event with each line added to its log, and a warning event each time
// its pending warning changes (§7.22). It has /api/events'
// resume, heartbeat, lifetime and limits, which the hub gives every
// stream, and shares the caller's open-stream cap with it.
func stream(w http.ResponseWriter, r *http.Request, svc *vms.Service) {
	p := auth.FromContext(r.Context())
	v, reach, err := Allowed(r.Context(), svc, p, chi.URLParam(r, "id"), "")
	if err != nil {
		writeErr(w, err)
		return
	}
	svc.Hub().Serve(w, r, events.StreamOptions{
		Filter: func(ev events.Event) bool {
			id, ok := vms.StreamVM(ev)
			if !ok {
				id, ok = vms.StreamSessionsVM(ev)
			}
			return ok && id == v.ID
		},
		Render: func(ev events.Event) ([]byte, error) { return renderStream(ev, reach.Owner) },
		Key:    "user:" + p.User.ID,
		Error: func(w http.ResponseWriter, _ *http.Request, status int, code, message string) {
			server.WriteError(w, status, code, message)
		},
	})
}

// renderStream is a server stream event's data: the server, the
// progress line or the pending warning, as JSON, for the server's owner and
// admins, or anyone else (vms.Event.For).
func renderStream(ev events.Event, owner bool) ([]byte, error) {
	switch d := ev.Data.(type) {
	case vms.VM:
		return json.Marshal(VMJSON(d))
	case vms.WarningEvent:
		return json.Marshal(gen.VMWarningEvent{Warning: WarningJSON(d.Warning)})
	case vms.SessionsEvent:
		return []byte("{}"), nil
	}
	return json.Marshal(EventJSON(ev.Data.(vms.Line).Event.For(owner)))
}

// EventJSON is a progress log line as the API shows it.
func EventJSON(e vms.Event) gen.VMEvent {
	out := gen.VMEvent{Id: e.ID, At: e.At, Kind: e.Kind, Detail: e.Detail}
	if e.Step != "" {
		step, status := gen.BootstrapStep(e.Step), gen.BootstrapStatus(e.Status)
		out.Step, out.Status = &step, &status
	}
	return out
}
