package hostsapi

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/enroll"
	"github.com/josegonzalez/tidepool/internal/hosts"
	"github.com/josegonzalez/tidepool/internal/permissions"
	"github.com/josegonzalez/tidepool/internal/server"
)

// mountHosts adds the hosts, labels and host join token routes. Admin-only
// actions are checked by the service, so an enroller's refusal and an
// admin route's share one answer.
func (a *api) mountHosts(r chi.Router) {
	r = r.With(refuseLimited)
	r.Get("/api/hosts", a.listHosts)
	r.Post("/api/hosts", a.register)
	r.Get("/api/hosts/{id}", a.getHost)
	r.Patch("/api/hosts/{id}/labels", a.setLabels)
	r.Post("/api/hosts/{id}/deregister", a.deregister)
	r.With(auth.RequireAdmin).Patch("/api/admin/hosts/{id}", a.updateHost)
	r.Post("/api/host-join-tokens", a.createToken)
	r.Delete("/api/host-join-tokens/{id}", a.revokeToken)
	r.With(auth.RequireAdmin).Get("/api/admin/host-join-tokens", a.listTokens)
	r.Get("/api/host-profiles", a.enrollable)
}

// refuseLimited refuses changes with a token limited to certain servers
// (§7.26.3); its reads find nothing, as caller gives it no permissions.
func refuseLimited(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if auth.FromContext(r.Context()).ServerLimited() && r.Method != http.MethodGet && r.Method != http.MethodHead {
			server.WriteError(w, http.StatusForbidden, "forbidden", "An API token limited to certain servers can't act on registered hosts.")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// caller is who asks, with their effective permissions. An admin's read
// or vm_control token acts with the admin's own permission sets
// (§7.26.3), and a token limited to certain servers with none.
func (a *api) caller(r *http.Request) (hosts.Caller, error) {
	p := auth.FromContext(r.Context())
	c := hosts.Caller{UserID: p.User.ID, Admin: p.ActsAsAdmin()}
	if c.Admin || p.ServerLimited() {
		return c, nil
	}
	var err error
	c.Perms, err = a.perms(r.Context(), p.User.ID)
	return c, err
}

// withCaller runs fn with the caller, answering an error fn returns.
func (a *api) withCaller(w http.ResponseWriter, r *http.Request, fn func(hosts.Caller) error) {
	c, err := a.caller(r)
	if err == nil {
		err = fn(c)
	}
	if err != nil {
		a.writeErr(w, r, err)
	}
}

func optTime(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	return &t
}

// HostJSON is a host in the API's form. Only an admin gets what keeps its
// sshd from the SSH CA's keys, and the file a Match block names, which
// quote the host's settings.
func HostJSON(h hosts.Host, admin bool) gen.Host {
	out := gen.Host{Id: h.ID, Name: h.Name, ProfileId: h.ProfileID, ProfileName: h.ProfileName, Mode: gen.HostMode(h.Mode),
		State: gen.HostState(h.State), AgentLastSeenAt: optTime(h.AgentLastSeenAt), AgentVersion: optional(h.AgentVersion),
		EnrolledBy: optional(h.EnrolledBy), EnrolledByName: optional(h.EnrolledByName), EnrolledAt: h.EnrolledAt,
		UpdatedAt: h.UpdatedAt, DeregisteredAt: optTime(h.DeregisteredAt), Labels: make([]gen.HostLabel, len(h.Labels))}
	if h.Mode == hosts.ModeAgentless {
		out.Address, out.Port = &h.Address, &h.Port
	}
	if h.Trust != "" {
		trust := gen.HostCaTrust(h.Trust)
		out.CaTrust, out.CaTrustChangedAt = &trust, optTime(h.TrustChangedAt)
		// The agent doesn't say whether there is such a block when sshd
		// doesn't follow the keys.
		if block := h.TrustMatchCA != ""; h.Trust == hosts.TrustOK {
			out.CaTrustMatchBlock = &block
		}
		if admin {
			out.CaTrustError, out.CaTrustMatchFile = optional(h.TrustError), optional(h.TrustMatchCA)
		}
	}
	for i, l := range h.Labels {
		out.Labels[i] = gen.HostLabel{Key: l.Key, Value: l.Value, Source: gen.HostLabelSource(l.Source)}
	}
	return out
}

func (a *api) listHosts(w http.ResponseWriter, r *http.Request) {
	a.withCaller(w, r, func(c hosts.Caller) error {
		hs, err := a.svc.Hosts(r.Context(), c)
		if err != nil {
			return err
		}
		out := gen.HostList{Items: make([]gen.Host, len(hs))}
		for i, h := range hs {
			out.Items[i] = HostJSON(h, c.Admin)
		}
		server.WriteJSON(w, http.StatusOK, out)
		return nil
	})
}

func (a *api) getHost(w http.ResponseWriter, r *http.Request) {
	a.withCaller(w, r, func(c hosts.Caller) error {
		h, err := a.svc.Host(r.Context(), c, chi.URLParam(r, "id"))
		if err == nil {
			server.WriteJSON(w, http.StatusOK, HostJSON(h, c.Admin))
		}
		return err
	})
}

func labelMap(l *gen.HostLabels) map[string]string {
	if l == nil {
		return nil
	}
	return *l
}

func (a *api) register(w http.ResponseWriter, r *http.Request) {
	var body gen.HostRegister
	if !server.DecodeJSON(w, r, MaxBody, &body) {
		return
	}
	a.withCaller(w, r, func(c hosts.Caller) error {
		n := hosts.NewHost{Name: body.Name, Address: body.Address, Profile: body.Profile, Labels: labelMap(body.Labels)}
		if body.Port != nil {
			n.Port = *body.Port
		}
		if body.HostKey != nil {
			n.HostKey = *body.HostKey
		}
		reg, err := a.svc.Register(r.Context(), c, n)
		if err != nil {
			return err
		}
		server.WriteJSON(w, http.StatusCreated, gen.HostRegistered{Host: HostJSON(reg.Host, c.Admin), HostKeyFingerprint: optional(reg.Fingerprint)})
		return nil
	})
}

func (a *api) setLabels(w http.ResponseWriter, r *http.Request) {
	var body gen.HostLabelsChange
	if !server.DecodeJSON(w, r, MaxBody, &body) {
		return
	}
	a.withCaller(w, r, func(c hosts.Caller) error {
		ch := hosts.LabelChange{Set: labelMap(body.Set)}
		if body.Remove != nil {
			ch.Remove = *body.Remove
		}
		h, err := a.svc.SetLabels(r.Context(), c, chi.URLParam(r, "id"), ch)
		if err == nil {
			server.WriteJSON(w, http.StatusOK, HostJSON(h, c.Admin))
		}
		return err
	})
}

func (a *api) updateHost(w http.ResponseWriter, r *http.Request) {
	var body gen.HostUpdate
	if !server.DecodeJSON(w, r, MaxBody, &body) {
		return
	}
	a.withCaller(w, r, func(c hosts.Caller) error {
		h, err := a.svc.Update(r.Context(), c, chi.URLParam(r, "id"),
			hosts.HostChange{Profile: body.Profile, Address: body.Address, Port: body.Port})
		if err == nil {
			server.WriteJSON(w, http.StatusOK, HostJSON(h, c.Admin))
		}
		return err
	})
}

func (a *api) deregister(w http.ResponseWriter, r *http.Request) {
	a.withCaller(w, r, func(c hosts.Caller) error {
		d, err := a.svc.Deregister(r.Context(), c, chi.URLParam(r, "id"))
		if err != nil {
			return err
		}
		server.WriteJSON(w, http.StatusOK, gen.HostDeregistered{Host: HostJSON(d.Host, c.Admin), JoinTokensRevoked: d.Tokens, AgentCertsRevoked: d.Certs})
		return nil
	})
}

func (a *api) createToken(w http.ResponseWriter, r *http.Request) {
	var body gen.HostJoinTokenCreate
	if !server.DecodeJSON(w, r, MaxBody, &body) {
		return
	}
	a.withCaller(w, r, func(c hosts.Caller) error {
		n := hosts.NewJoinToken{Labels: labelMap(body.Labels)}
		if body.Profile != nil {
			n.Profile = *body.Profile
		}
		if body.HostId != nil {
			n.HostID = *body.HostId
		}
		if body.Name != nil {
			n.Name = *body.Name
		}
		t, err := a.svc.CreateJoinToken(r.Context(), c, n)
		if err != nil {
			return err
		}
		server.WriteJSON(w, http.StatusCreated, gen.HostJoinToken{Id: t.ID, Token: t.Value, ProfileId: t.ProfileID,
			ProfileName: t.ProfileName, Labels: t.Labels, HostId: optional(t.TargetID), Name: optional(t.HostName), ExpiresAt: t.ExpiresAt,
			AgentUrl: a.agentURL(), Ca: string(a.caPEM())})
		return nil
	})
}

func (a *api) revokeToken(w http.ResponseWriter, r *http.Request) {
	a.withCaller(w, r, func(c hosts.Caller) error {
		err := a.svc.RevokeJoinToken(r.Context(), c, chi.URLParam(r, "id"))
		if err == nil {
			w.WriteHeader(http.StatusNoContent)
		}
		return err
	})
}

// listTokens answers GET /api/admin/host-join-tokens.
func (a *api) listTokens(w http.ResponseWriter, r *http.Request) {
	a.withCaller(w, r, func(c hosts.Caller) error {
		ts, err := a.svc.JoinTokens(r.Context(), c)
		if err != nil {
			return err
		}
		out := gen.HostJoinTokenList{Items: make([]gen.HostJoinTokenInfo, len(ts))}
		for i, t := range ts {
			out.Items[i] = gen.HostJoinTokenInfo{Id: t.ID, ProfileId: t.ProfileID, ProfileName: t.ProfileName, Labels: t.Labels,
				HostId: optional(t.TargetID), Name: optional(t.HostName), CreatedBy: t.CreatedBy, CreatedByName: optional(t.CreatedByName),
				CreatedAt: t.CreatedAt, ExpiresAt: t.ExpiresAt}
		}
		server.WriteJSON(w, http.StatusOK, out)
		return nil
	})
}

func (a *api) enrollable(w http.ResponseWriter, r *http.Request) {
	a.withCaller(w, r, func(c hosts.Caller) error {
		ps, err := a.svc.EnrollableProfiles(r.Context(), c)
		if err != nil {
			return err
		}
		out := gen.HostProfileSummaryList{Items: make([]gen.HostProfileSummary, len(ps))}
		for i, p := range ps {
			out.Items[i] = gen.HostProfileSummary{Id: p.ID, Name: p.Name, Description: optional(p.Settings.Description)}
		}
		server.WriteJSON(w, http.StatusOK, out)
		return nil
	})
}

// noPerms is the permissions lookup without Options.Permissions: none.
func noPerms(context.Context, string) (permissions.Permissions, error) {
	return permissions.Permissions{}, nil
}

// hostErrors are the hosts' own errors' answers.
var hostErrors = []struct {
	err     error
	status  int
	code    string
	message string
}{
	{hosts.ErrForbidden, http.StatusForbidden, "forbidden", "You may not do that to this host or token."},
	{hosts.ErrDeregistered, http.StatusConflict, "deregistered", "The host is deregistered."},
	{enroll.ErrTooManyTokens, http.StatusConflict, "too_many_tokens", "You have 100 host join tokens that can still be used, the most allowed; revoke one or wait for one to expire."},
	{hosts.ErrMode, http.StatusConflict, "agent_host", "Only an agentless host has an address and port."},
}

func writeHostErr(w http.ResponseWriter, err error) bool {
	for _, e := range hostErrors {
		if errors.Is(err, e.err) {
			server.WriteError(w, e.status, e.code, e.message)
			return true
		}
	}
	return false
}
