package recordingapi

import (
	"errors"
	"log/slog"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/josegonzalez/tidepool/internal/agentlimit"
	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/enroll/enrollapi"
	"github.com/josegonzalez/tidepool/internal/pki"
	"github.com/josegonzalez/tidepool/internal/recording"
	"github.com/josegonzalez/tidepool/internal/server"
)

// Limits on what an agent sends (PRD §7.12).
const (
	// MaxPiece is the most bytes of a recording one request carries.
	MaxPiece = 1 << 20
	// maxReport bounds a start or end report: an end lists up to 1000
	// files of paths up to 1 KiB.
	maxReport = 2 << 20
	// maxUploads is the most pieces one agent sends at once.
	maxUploads = 2
	// pieceBurst and pieceEvery are each agent's budget of pieces: 32,
	// then one more each 250ms, so 4 MiB a second.
	pieceBurst = 32
	pieceEvery = 250 * time.Millisecond
	// reportBurst and reportEvery are each agent's budget of session
	// starts and ends: 64, then one more each 250ms.
	reportBurst = 64
	reportEvery = 250 * time.Millisecond
	// maxAgents bounds the agents whose budgets are kept.
	maxAgents = 10000
)

// AgentOptions configures the agent's direct session routes.
type AgentOptions struct {
	// Service is sessions and recordings. Required.
	Service *recording.Service
	Clock   clock.Clock
	Logger  *slog.Logger
}

type agentAPI struct {
	svc   *recording.Service
	clk   clock.Clock
	log   *slog.Logger
	limit *agentlimit.Limits
	// reports limits each agent's session starts and ends.
	reports *agentlimit.Limits

	mu      sync.Mutex
	sending map[string]int
}

// MountAgent returns the function that adds the direct session routes to
// the agent listener's router, for server.Options.MountAgent: POST
// /agent/sessions, POST /agent/sessions/{id}/end and POST
// /agent/recordings/{session}. Their access rules (Agent rules) are in
// internal/auth's route policy, checked by auth.AgentGate.
func MountAgent(o AgentOptions) func(chi.Router) {
	a := &agentAPI{svc: o.Service, clk: o.Clock, log: o.Logger, sending: map[string]int{},
		limit: agentlimit.New(pieceBurst, pieceEvery, maxAgents), reports: agentlimit.New(reportBurst, reportEvery, maxAgents)}
	if a.clk == nil {
		a.clk = clock.New()
	}
	if a.log == nil {
		a.log = slog.Default()
	}
	return func(r chi.Router) {
		r.Post("/agent/sessions", a.start)
		r.Post("/agent/sessions/{id}/end", a.end)
		r.Post("/agent/recordings/{session}", a.append)
	}
}

// agent is the server or registered host whose agent made the request.
func (a *agentAPI) agent(w http.ResponseWriter, r *http.Request) (pki.Identity, bool) {
	w.Header().Set("Cache-Control", "no-store")
	// AgentGate's authenticator always sets the agent on these routes.
	agent, _ := enrollapi.AgentFrom(r.Context())
	if agent.Identity.Kind != pki.KindVM && agent.Identity.Kind != pki.KindHost {
		server.WriteError(w, http.StatusForbidden, "not_a_server", "Only the agents of servers and registered hosts record direct sessions.")
		return pki.Identity{}, false
	}
	return agent.Identity, true
}

// report takes one of the agent's session starts and ends, or answers
// 429.
func (a *agentAPI) report(w http.ResponseWriter, id pki.Identity) bool {
	ok, wait := a.reports.Take(id, a.clk.Now())
	if !ok {
		w.Header().Set("Retry-After", strconv.Itoa(int((wait+time.Second-1)/time.Second)))
		server.WriteError(w, http.StatusTooManyRequests, "rate_limited", "The agent is reporting sessions too fast.")
	}
	return ok
}

func (a *agentAPI) start(w http.ResponseWriter, r *http.Request) {
	id, ok := a.agent(w, r)
	if !ok || !a.report(w, id) {
		return
	}
	var in gen.AgentSessionStart
	if !server.DecodeJSON(w, r, maxReport, &in) {
		return
	}
	d := recording.DirectStart{Ref: in.Ref, Kind: string(in.Kind), Login: in.Login, Command: deref(in.Command),
		PTY:       in.Pty,
		StartedAt: in.StartedAt, ClientAddr: deref(in.ClientAddr), KeyFingerprint: deref(in.KeyFingerprint), Lease: deref(in.Lease)}
	if in.CommandBytes != nil {
		d.CommandBytes = *in.CommandBytes
	}
	if in.Transfer != nil {
		d.Transfer = string(*in.Transfer)
	}
	s, err := a.svc.StartDirect(r.Context(), id, d)
	if err != nil {
		a.writeErr(w, id, err)
		return
	}
	out := gen.AgentSession{Id: s.ID}
	if s.Recording != nil {
		size, err := a.svc.DirectSize(*s.Recording)
		if err != nil {
			a.writeErr(w, id, err)
			return
		}
		out.RecordingSize = size
	}
	server.WriteJSON(w, http.StatusOK, out)
}

func (a *agentAPI) end(w http.ResponseWriter, r *http.Request) {
	id, ok := a.agent(w, r)
	if !ok || !a.report(w, id) {
		return
	}
	var in gen.AgentSessionEnd
	if !server.DecodeJSON(w, r, maxReport, &in) {
		return
	}
	e := recording.DirectEnd{EndedAt: in.EndedAt, Reason: string(in.Reason), ExitStatus: in.ExitStatus, BytesIn: in.BytesIn,
		BytesOut: in.BytesOut}
	if in.Files != nil {
		for _, f := range *in.Files {
			e.Files = append(e.Files, recording.TransferFile{Path: f.Path, Direction: string(f.Direction), Size: f.SizeBytes,
				Transferred: f.TransferredBytes, Outcome: string(f.Outcome), Error: deref(f.Error)})
		}
	}
	if in.FilesIncomplete != nil {
		e.FilesIncomplete = *in.FilesIncomplete
	}
	if in.FilesOmitted != nil {
		e.FilesOmitted = *in.FilesOmitted
	}
	if rec := in.Recording; rec != nil {
		e.Recording = &recording.DirectRecording{Size: rec.SizeBytes, SHA256: rec.Sha256, Incomplete: rec.Incomplete}
	}
	if err := a.svc.EndDirect(r.Context(), id, chi.URLParam(r, "id"), e); err != nil {
		a.writeErr(w, id, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *agentAPI) append(w http.ResponseWriter, r *http.Request) {
	id, ok := a.agent(w, r)
	if !ok {
		return
	}
	offset, err := strconv.ParseInt(r.URL.Query().Get("offset"), 10, 64)
	if err != nil || offset < 0 {
		badRequest(w, "offset", "must be a number of bytes from 0")
		return
	}
	if r.Header.Get("Content-Type") != "application/octet-stream" {
		server.WriteError(w, http.StatusUnsupportedMediaType, "unsupported_media_type", "The body must be sent as application/octet-stream.")
		return
	}
	n := r.ContentLength
	if n < 0 {
		server.WriteError(w, http.StatusBadRequest, "bad_request", "The body must have a Content-Length.")
		return
	}
	if n > MaxPiece {
		server.WriteError(w, http.StatusRequestEntityTooLarge, "payload_too_large", "A piece of a recording is at most 1 MiB.")
		return
	}
	if !a.acquire(w, id) {
		return
	}
	defer a.release(id)
	server.LimitBody(w, r, MaxPiece)
	size, err := a.svc.AppendDirect(r.Context(), id, chi.URLParam(r, "session"), offset, r.Body, n)
	if err != nil {
		a.writeErr(w, id, err)
		return
	}
	server.WriteJSON(w, http.StatusOK, gen.AgentRecordingSize{Size: size})
}

// acquire takes one of the agent's places to send a piece, and one of its
// pieces' budget, or answers 429.
func (a *agentAPI) acquire(w http.ResponseWriter, id pki.Identity) bool {
	a.mu.Lock()
	if a.sending[id.ID] >= maxUploads {
		a.mu.Unlock()
		w.Header().Set("Retry-After", "1")
		server.WriteError(w, http.StatusTooManyRequests, "rate_limited", "The agent is sending too many pieces at once.")
		return false
	}
	ok, wait := a.limit.Take(id, a.clk.Now())
	if !ok {
		a.mu.Unlock()
		w.Header().Set("Retry-After", strconv.Itoa(int((wait+time.Second-1)/time.Second)))
		server.WriteError(w, http.StatusTooManyRequests, "rate_limited", "The agent is sending its recordings too fast.")
		return false
	}
	a.sending[id.ID]++
	a.mu.Unlock()
	return true
}

func (a *agentAPI) release(id pki.Identity) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.sending[id.ID]--; a.sending[id.ID] <= 0 {
		delete(a.sending, id.ID)
	}
}

// writeErr answers a direct session call's error.
func (a *agentAPI) writeErr(w http.ResponseWriter, id pki.Identity, err error) {
	var off *recording.OffsetError
	switch {
	case errors.As(err, &off):
		server.WriteJSON(w, http.StatusConflict, gen.Error{Error: gen.ErrorBody{Code: "offset_mismatch",
			Message: "The offset isn't where the recording ends; send from details.size.", Details: &map[string]any{"size": off.Size}}})
	case errors.Is(err, recording.ErrDirectInvalid):
		server.WriteError(w, http.StatusBadRequest, "bad_request", "The report isn't a valid direct session of this server.")
	case errors.Is(err, recording.ErrDirectServer):
		server.WriteError(w, http.StatusNotFound, "unknown_server", "No live server has this agent's id.")
	case errors.Is(err, recording.ErrNotFound):
		server.WriteError(w, http.StatusNotFound, "unknown_session", "This server has no such direct session.")
	case errors.Is(err, recording.ErrDirectEnded):
		server.WriteError(w, http.StatusConflict, "session_ended", "The session has ended.")
	case errors.Is(err, recording.ErrDirectNotRecorded):
		server.WriteError(w, http.StatusConflict, "not_recorded", "The server's template doesn't record sessions.")
	case errors.Is(err, recording.ErrDirectTooLarge):
		server.WriteError(w, http.StatusRequestEntityTooLarge, "recording_too_large", "The recording would pass 1 GiB.")
	case errors.Is(err, recording.ErrDiskFull):
		w.Header().Set("Retry-After", "60")
		server.WriteError(w, http.StatusServiceUnavailable, "disk_full",
			"The control server's disk is almost full; keep the recording and send it later.")
	case errors.Is(err, recording.ErrDirectTooMany):
		w.Header().Set("Retry-After", "60")
		server.WriteError(w, http.StatusTooManyRequests, "too_many_sessions", "The server has too many direct sessions open.")
	default:
		if _, ok := errors.AsType[*http.MaxBytesError](err); ok {
			server.WriteError(w, http.StatusRequestEntityTooLarge, "payload_too_large", "A piece of a recording is at most 1 MiB.")
			return
		}
		a.log.Error("recording: a direct session call failed", slog.String("vm", id.ID), slog.String("error", err.Error()))
		server.WriteError(w, http.StatusInternalServerError, "internal_error", "The server failed; the request ID names it in the server log.")
	}
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}
