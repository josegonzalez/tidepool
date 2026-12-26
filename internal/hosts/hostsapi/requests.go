package hostsapi

import (
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/hosts"
	"github.com/josegonzalez/tidepool/internal/permissions"
	"github.com/josegonzalez/tidepool/internal/server"
)

// refuseOthersToken refuses an API token that someone else made for the
// user: an admin who made one could otherwise ask, approve, break glass or
// review in the user's name (§7.35.6, §7.35.7).
func refuseOthersToken(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if auth.FromContext(r.Context()).ByOthersToken() {
			server.WriteError(w, http.StatusForbidden, "forbidden", "An API token that someone else made for you can't request access, decide on it, break glass or review it; use one you made yourself.")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func requestJSON(q hosts.Request) gen.AccessRequest {
	out := gen.AccessRequest{Id: q.ID, UserId: q.UserID, Username: q.Username, Login: q.Login, Sudo: q.Sudo, Labels: selectorJSON(q.Selector),
		Reason: q.Reason, DurationSeconds: int64(q.Duration / time.Second), State: gen.AccessRequestState(q.State), CreatedAt: q.CreatedAt,
		ExpiresAt: q.ExpiresAt, DecidedAt: optTime(q.DecidedAt), GrantId: optional(q.GrantID), HiddenHosts: q.Hidden, CanDecide: q.CanDecide,
		Hosts: make([]gen.AccessRequestHost, len(q.Hosts)), Decisions: make([]gen.AccessRequestDecision, len(q.Decisions))}
	for i, h := range q.Hosts {
		out.Hosts[i] = gen.AccessRequestHost{Id: h.Host.ID, Name: h.Host.Name, ProfileName: h.Host.ProfileName, Labels: h.Host.LabelMap(),
			Approvals: h.Has, ApprovalsRequired: h.Needs, Lapsed: optional(h.Lapsed), CanDecide: h.CanDecide}
	}
	for i, d := range q.Decisions {
		out.Decisions[i] = gen.AccessRequestDecision{UserId: d.UserID, Username: d.Username, Decision: gen.AccessRequestDecisionDecision(d.Decision),
			Reason: optional(d.Reason), At: d.At, Counts: d.Counts}
	}
	return out
}

func selectorJSON(l permissions.Labels) *gen.Labels {
	if l == nil {
		return nil
	}
	out := gen.Labels(l)
	return &out
}

func (a *api) listRequests(w http.ResponseWriter, r *http.Request) {
	a.withCaller(w, r, func(c hosts.Caller) error {
		out := gen.AccessRequestList{Items: []gen.AccessRequest{}}
		if !auth.FromContext(r.Context()).ServerLimited() {
			list, err := a.svc.Requests(r.Context(), c)
			if err != nil {
				return err
			}
			for _, q := range list {
				out.Items = append(out.Items, requestJSON(q))
			}
		}
		server.WriteJSON(w, http.StatusOK, out)
		return nil
	})
}

func (a *api) getRequest(w http.ResponseWriter, r *http.Request) {
	a.answerRequest(w, r, http.StatusOK, func(c hosts.Caller) (hosts.Request, error) {
		if auth.FromContext(r.Context()).ServerLimited() {
			return hosts.Request{}, hosts.ErrNotFound
		}
		return a.svc.AccessRequest(r.Context(), c, chi.URLParam(r, "id"))
	})
}

func (a *api) answerRequest(w http.ResponseWriter, r *http.Request, status int, fn func(hosts.Caller) (hosts.Request, error)) {
	a.withCaller(w, r, func(c hosts.Caller) error {
		q, err := fn(c)
		if err == nil {
			server.WriteJSON(w, status, requestJSON(q))
		}
		return err
	})
}

// newRequest reads what the body asks for, answering one that can't be
// read.
func newRequest(w http.ResponseWriter, r *http.Request) (hosts.NewRequest, bool) {
	var body gen.AccessRequestCreate
	if !server.DecodeJSON(w, r, MaxBody, &body) {
		return hosts.NewRequest{}, false
	}
	// Capped far above any profile's maximum, so that it can't overflow.
	secs := min(max(body.DurationSeconds, 0), 1<<32)
	n := hosts.NewRequest{Login: body.Login, Reason: body.Reason, Duration: time.Duration(secs) * time.Second}
	if body.Host != nil {
		n.Host = *body.Host
	}
	if body.Labels != nil {
		n.Labels = *body.Labels
	}
	if body.HostIds != nil {
		n.HostIDs = *body.HostIds
	}
	if body.Sudo != nil {
		n.Sudo = *body.Sudo
	}
	return n, true
}

func (a *api) request(w http.ResponseWriter, r *http.Request) {
	n, ok := newRequest(w, r)
	if !ok {
		return
	}
	a.answerRequest(w, r, http.StatusCreated, func(c hosts.Caller) (hosts.Request, error) {
		return a.svc.RequestAccess(r.Context(), c, n)
	})
}

func (a *api) approve(w http.ResponseWriter, r *http.Request) { a.decide(w, r, hosts.DecisionApprove) }

func (a *api) deny(w http.ResponseWriter, r *http.Request) { a.decide(w, r, hosts.DecisionDeny) }

func (a *api) decide(w http.ResponseWriter, r *http.Request, decision string) {
	var body gen.AccessDecision
	if !server.DecodeJSON(w, r, MaxBody, &body) {
		return
	}
	reason := ""
	if body.Reason != nil {
		reason = *body.Reason
	}
	var shown []string
	if body.HostIds != nil {
		shown = append([]string{}, *body.HostIds...)
	}
	a.answerRequest(w, r, http.StatusOK, func(c hosts.Caller) (hosts.Request, error) {
		return a.svc.Decide(r.Context(), c, chi.URLParam(r, "id"), decision, reason, shown)
	})
}

func (a *api) cancel(w http.ResponseWriter, r *http.Request) {
	a.answerRequest(w, r, http.StatusOK, func(c hosts.Caller) (hosts.Request, error) {
		return a.svc.CancelRequest(r.Context(), c, chi.URLParam(r, "id"))
	})
}

func (a *api) listGrants(w http.ResponseWriter, r *http.Request) {
	a.withCaller(w, r, func(c hosts.Caller) error {
		out := gen.AccessGrantList{Items: []gen.AccessGrant{}}
		if !auth.FromContext(r.Context()).ServerLimited() {
			list, err := a.svc.Grants(r.Context(), c)
			if err != nil {
				return err
			}
			for _, g := range list {
				j := gen.AccessGrant{Id: g.ID, UserId: g.UserID, Username: g.Username, Login: g.Login, Sudo: g.Sudo, Labels: selectorJSON(g.Selector),
					Source: gen.AccessGrantSource(g.Source), RequestId: optional(g.RequestID), StartsAt: g.StartsAt, ExpiresAt: g.ExpiresAt,
					Hosts: make([]gen.AccessGrantHost, len(g.Hosts))}
				for i, h := range g.Hosts {
					j.Hosts[i] = gen.AccessGrantHost{Id: h.ID, Name: h.Name, EndsAt: h.EndsAt}
				}
				out.Items = append(out.Items, j)
			}
		}
		server.WriteJSON(w, http.StatusOK, out)
		return nil
	})
}

func (a *api) revokeGrant(w http.ResponseWriter, r *http.Request) {
	a.withCaller(w, r, func(c hosts.Caller) error {
		_, err := a.svc.RevokeGrant(r.Context(), c, chi.URLParam(r, "id"))
		if err == nil {
			w.WriteHeader(http.StatusNoContent)
		}
		return err
	})
}
