package recordingapi

import (
	"errors"
	"net/http"
	"strings"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/recording"
	"github.com/josegonzalez/tidepool/internal/recording/search"
	"github.com/josegonzalez/tidepool/internal/server"
)

// Legal hold (PRD §7.30.4): admins place and lift a recording's hold,
// or those of every recording a search finds. The route policy keeps
// these routes to admins.

// maxBody is the most a hold request's body may be.
const maxBody = 16 << 10

// HoldJSON is a recording's legal hold as the API shows it, nil when it
// isn't held.
func HoldJSON(r *recording.Recording) *gen.RecordingHold {
	if r == nil || !r.LegalHold {
		return nil
	}
	return &gen.RecordingHold{Reason: r.Hold.Reason, By: optional(r.Hold.ByName), ById: optional(r.Hold.ByID), At: r.Hold.At}
}

// writeHoldErr answers a hold's error.
func writeHoldErr(w http.ResponseWriter, err error) {
	var mismatch *recording.CountMismatchError
	switch {
	case errors.Is(err, recording.ErrHoldReason):
		badRequest(w, "reason", "placing or lifting a hold needs a reason of 1 to 500 characters")
	case errors.Is(err, recording.ErrDeleting):
		server.WriteError(w, http.StatusConflict, "recording_deleting",
			"The recording's deletion from the archive has begun under its retention, so it can't be held: its archived copy may be gone already.")
	case errors.Is(err, recording.ErrNotHeld):
		server.WriteError(w, http.StatusConflict, "not_held", "The recording isn't under legal hold.")
	case errors.Is(err, recording.ErrTooMany):
		server.WriteError(w, http.StatusConflict, "too_many",
			"The search finds more than 10,000 recordings to change; narrow it with a query or a shorter range.")
	case errors.As(err, &mismatch):
		server.WriteJSON(w, http.StatusConflict, gen.Error{Error: gen.ErrorBody{Code: "count_mismatch",
			Message: "A different number of recordings match now than the count sent; count them again with a dry run.",
			Details: &map[string]any{"expected_count": mismatch.Expected, "matched": mismatch.Matched}}})
	default:
		writeErr(w, err)
	}
}

func (a *api) hold(w http.ResponseWriter, r *http.Request) {
	var body gen.RecordingHoldRequest
	if !server.DecodeJSON(w, r, maxBody, &body) {
		return
	}
	s, err := a.visibleRecording(r)
	if err != nil {
		writeErr(w, err)
		return
	}
	s, _, err = a.svc.PlaceHold(r.Context(), s.Recording.ID, body.Reason, auth.FromContext(r.Context()).User.ID)
	if err != nil {
		writeHoldErr(w, err)
		return
	}
	server.WriteJSON(w, http.StatusOK, RecordingJSON(r.Context(), a.svc, s))
}

func (a *api) release(w http.ResponseWriter, r *http.Request) {
	var body gen.RecordingReleaseRequest
	if !server.DecodeJSON(w, r, maxBody, &body) {
		return
	}
	s, err := a.visibleRecording(r)
	if err != nil {
		writeErr(w, err)
		return
	}
	s, err = a.svc.LiftHold(r.Context(), s.Recording.ID, body.Reason)
	if err != nil {
		writeHoldErr(w, err)
		return
	}
	server.WriteJSON(w, http.StatusOK, RecordingJSON(r.Context(), a.svc, s))
}

func (a *api) holds(w http.ResponseWriter, r *http.Request) {
	var body gen.RecordingHoldsRequest
	if !server.DecodeJSON(w, r, maxBody, &body) {
		return
	}
	q := strings.TrimSpace(deref(body.Q))
	if q == "" && body.From == nil && body.To == nil {
		badRequest(w, "q", "a hold by search needs a query or a range, never every recording at once")
		return
	}
	dry := body.DryRun != nil && *body.DryRun
	if !dry && body.ExpectedCount == nil {
		badRequest(w, "expected_count", "it is required unless dry_run; send the count a dry run answered")
		return
	}
	srch, err := ParseSearch(q)
	if err == nil && srch.Where == "" && body.From == nil && body.To == nil {
		err = errors.New("a hold by search needs a query or a range, never every recording at once")
	}
	if err != nil {
		badRequest(w, "q", err.Error())
		return
	}
	p := auth.FromContext(r.Context())
	req := recording.HoldRequest{Filter: recording.Filter{Where: srch.Where, Args: srch.Args}, Hold: body.Hold,
		Reason: deref(body.Reason), ByID: p.User.ID, DryRun: dry}
	if body.From != nil {
		req.Filter.From = *body.From
	}
	if body.To != nil {
		req.Filter.To = *body.To
	}
	if body.ExpectedCount != nil {
		req.Expected = *body.ExpectedCount
	}
	NarrowSearch(p, false, &req.Filter)
	ctx, cancel := a.index.Bound(r.Context())
	defer cancel()
	res, err := a.svc.HoldMatching(ctx, req)
	if err != nil {
		writeHoldErr(w, search.TimedOut(ctx, err))
		return
	}
	server.WriteJSON(w, http.StatusOK, gen.RecordingHoldsResult{Matched: res.Matched, Changed: res.Changed, DryRun: dry})
}
