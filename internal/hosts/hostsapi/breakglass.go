package hostsapi

import (
	"net/http"
	"strconv"

	"github.com/go-chi/chi/v5"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/hosts"
	"github.com/josegonzalez/tidepool/internal/recording/recordingapi"
	"github.com/josegonzalez/tidepool/internal/server"
)

func glassHosts(hs []hosts.ReviewHost) []gen.BreakGlassHost {
	out := make([]gen.BreakGlassHost, len(hs))
	for i, h := range hs {
		out[i] = gen.BreakGlassHost{Id: h.ID, Name: h.Name}
	}
	return out
}

func outcomeJSON(s string) *gen.BreakGlassOutcome {
	if s == "" {
		return nil
	}
	out := gen.BreakGlassOutcome(s)
	return &out
}

func useJSON(u hosts.Use) gen.BreakGlassUse {
	return gen.BreakGlassUse{Id: u.ID, Login: u.Login, Sudo: u.Sudo, Labels: selectorJSON(u.Selector), Reason: u.Reason, StartsAt: u.StartsAt,
		ExpiresAt: u.ExpiresAt, EndedAt: optTime(u.EndedAt), Hosts: glassHosts(u.Hosts), HiddenHosts: u.Hidden,
		Outcome: outcomeJSON(u.Outcome), CompletedAt: optTime(u.CompletedAt)}
}

// ReviewsJSON are break-glass reviews as the API lists them.
func ReviewsJSON(list []hosts.Review) []gen.BreakGlassReview {
	out := make([]gen.BreakGlassReview, len(list))
	for i, r := range list {
		out[i] = reviewJSON(r)
	}
	return out
}

func reviewJSON(r hosts.Review) gen.BreakGlassReview {
	out := gen.BreakGlassReview{Id: r.ID, UserId: r.UserID, Username: r.Username, Login: r.Login, Sudo: r.Sudo, Labels: selectorJSON(r.Selector),
		Reason: r.Reason, StartsAt: r.StartsAt, ExpiresAt: r.ExpiresAt, EndedAt: optTime(r.EndedAt), TokenName: optional(r.TokenName),
		Hosts: glassHosts(r.Hosts), Outcome: outcomeJSON(r.Outcome), CompletedAt: optTime(r.CompletedAt),
		Notes: optional(r.Notes), ReviewerId: optional(r.ReviewerID), ReviewerName: optional(r.ReviewerName)}
	if r.Outcome != "" {
		own := r.ReviewerID == r.UserID
		out.OwnReview = &own
	}
	return out
}

// sessionsJSON are sessions of a review.
func sessionsJSON(list []hosts.ReviewSession) []gen.BreakGlassSession {
	sessions := make([]gen.BreakGlassSession, len(list))
	for i, s := range list {
		sessions[i] = gen.BreakGlassSession{Id: s.ID, HostId: s.HostID, Login: s.Login, Kind: s.Kind, Command: optional(s.Command),
			RecordingId: optional(s.RecordingID), Transfer: optional(s.Transfer), StartedAt: s.StartedAt, EndedAt: optTime(s.EndedAt)}
		if s.CommandBytes > 0 {
			sessions[i].CommandBytes = &s.CommandBytes
		}
		sessions[i].RemoteForward = recordingapi.RemoteForwardJSON(s.ForwardAnswer, s.ForwardPort)
		if s.EnvVars > 0 {
			sessions[i].EnvVars = &s.EnvVars
		}
		if !s.EndedAt.IsZero() {
			sessions[i].BytesIn, sessions[i].BytesOut = &s.BytesIn, &s.BytesOut
		}
	}
	return sessions
}

// oneReview is a single review, with its sessions and the admins lost.
func oneReview(r hosts.Review) gen.BreakGlassReview {
	out, sessions := reviewJSON(r), sessionsJSON(r.Sessions)
	lost := make([]gen.BreakGlassAdminLost, len(r.AdminsLost))
	for i, a := range r.AdminsLost {
		lost[i] = gen.BreakGlassAdminLost{At: a.At, How: gen.BreakGlassAdminLostHow(a.How), UserId: a.UserID, Username: a.Username,
			ById: optional(a.ByID), ByName: a.ByName}
	}
	out.Sessions, out.SessionCount, out.OpenSessions, out.AdminsLost = &sessions, &r.SessionCount, &r.OpenSessions, &lost
	out.SessionsNotShown = &gen.BreakGlassSessionCounts{Sessions: r.NotShown.Sessions, FileTransfers: r.NotShown.Transfers, Forwards: r.NotShown.Forwards}
	out.SessionsNextCursor = optional(r.NextSessions)
	return out
}

func (a *api) listGlass(w http.ResponseWriter, r *http.Request) {
	a.withCaller(w, r, func(c hosts.Caller) error {
		out := gen.BreakGlassUseList{Items: []gen.BreakGlassUse{}}
		if !auth.FromContext(r.Context()).ServerLimited() {
			list, err := a.svc.BreakGlassUses(r.Context(), c)
			if err != nil {
				return err
			}
			for _, u := range list {
				out.Items = append(out.Items, useJSON(u))
			}
		}
		server.WriteJSON(w, http.StatusOK, out)
		return nil
	})
}

func (a *api) breakGlass(w http.ResponseWriter, r *http.Request) {
	n, ok := newRequest(w, r)
	if !ok {
		return
	}
	a.withCaller(w, r, func(c hosts.Caller) error {
		u, err := a.svc.BreakGlass(r.Context(), c, n, auth.FromContext(r.Context()).TokenID)
		if err == nil {
			server.WriteJSON(w, http.StatusCreated, useJSON(u))
		}
		return err
	})
}

func (a *api) checkGlass(w http.ResponseWriter, r *http.Request) {
	n, ok := newRequest(w, r)
	if !ok {
		return
	}
	a.withCaller(w, r, func(c hosts.Caller) error {
		hs, err := a.svc.CheckBreakGlass(r.Context(), c, n)
		if err != nil {
			return err
		}
		audit.Skip(r.Context())
		out := gen.BreakGlassCheck{Hosts: make([]gen.BreakGlassCheckHost, len(hs))}
		for i, h := range hs {
			out.Hosts[i] = gen.BreakGlassCheckHost{Id: h.ID, Name: h.Name, HaveAlready: h.Has}
		}
		server.WriteJSON(w, http.StatusOK, out)
		return nil
	})
}

func (a *api) listReviews(w http.ResponseWriter, r *http.Request) {
	state := r.URL.Query().Get("state")
	if state != "" && state != "open" && state != "completed" {
		server.WriteError(w, http.StatusBadRequest, "bad_request", "The state must be open or completed.")
		return
	}
	list, total, err := a.svc.Reviews(r.Context(), state != "completed")
	if err != nil {
		a.writeErr(w, r, err)
		return
	}
	server.WriteJSON(w, http.StatusOK, gen.BreakGlassReviewList{Items: ReviewsJSON(list), Total: total})
}

func (a *api) getReview(w http.ResponseWriter, r *http.Request) {
	v, err := a.svc.Review(r.Context(), chi.URLParam(r, "id"))
	if err != nil {
		a.writeErr(w, r, err)
		return
	}
	server.WriteJSON(w, http.StatusOK, oneReview(v))
}

func (a *api) listReviewSessions(w http.ResponseWriter, r *http.Request) {
	q, limit := r.URL.Query(), 50
	if v := q.Get("limit"); v != "" {
		// What isn't a number is 0, which is refused.
		limit, _ = strconv.Atoi(v)
	}
	list, next, err := a.svc.ReviewSessions(r.Context(), chi.URLParam(r, "id"), q.Get("cursor"), limit)
	if err != nil {
		a.writeErr(w, r, err)
		return
	}
	server.WriteJSON(w, http.StatusOK, gen.BreakGlassSessionPage{Items: sessionsJSON(list), NextCursor: optional(next)})
}

func (a *api) completeReview(w http.ResponseWriter, r *http.Request) {
	var body gen.BreakGlassReviewComplete
	if !server.DecodeJSON(w, r, MaxBody, &body) {
		return
	}
	notes := ""
	if body.Notes != nil {
		notes = *body.Notes
	}
	a.withCaller(w, r, func(c hosts.Caller) error {
		v, err := a.svc.CompleteReview(r.Context(), c, chi.URLParam(r, "id"), string(body.Outcome), notes)
		if err == nil {
			server.WriteJSON(w, http.StatusOK, oneReview(v))
		}
		return err
	})
}
