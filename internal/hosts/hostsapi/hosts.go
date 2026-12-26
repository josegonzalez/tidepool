package hostsapi

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/enroll"
	"github.com/josegonzalez/tidepool/internal/hostkeys"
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
	r.With(refuseOthersToken).Post("/api/hosts/{id}/direct-certificates", a.directCertificate)
	r.With(auth.RequireAdmin).Patch("/api/admin/hosts/{id}", a.updateHost)
	r.With(auth.RequireAdmin).Post("/api/admin/hosts/{id}/confirm-gateway-only", a.confirmEnforcement)
	r.Post("/api/host-join-tokens", a.createToken)
	r.Delete("/api/host-join-tokens/{id}", a.revokeToken)
	r.With(auth.RequireAdmin).Get("/api/admin/host-join-tokens", a.listTokens)
	r.Get("/api/host-profiles", a.enrollable)
	a.mountHostKeys(r)
	r.Get("/api/access-requests", a.listRequests)
	r.With(refuseOthersToken).Post("/api/access-requests", a.request)
	r.Get("/api/access-requests/{id}", a.getRequest)
	r.With(refuseOthersToken).Post("/api/access-requests/{id}/approve", a.approve)
	r.With(refuseOthersToken).Post("/api/access-requests/{id}/deny", a.deny)
	r.Post("/api/access-requests/{id}/cancel", a.cancel)
	r.Get("/api/access-grants", a.listGrants)
	r.Delete("/api/access-grants/{id}", a.revokeGrant)
	r.Get("/api/breakglass", a.listGlass)
	r.With(refuseOthersToken).Post("/api/breakglass", a.breakGlass)
	r.With(refuseOthersToken).Post("/api/breakglass/check", a.checkGlass)
	r.With(auth.RequireAdmin).Get("/api/admin/breakglass-reviews", a.listReviews)
	r.With(auth.RequireAdmin).Get("/api/admin/breakglass-reviews/{id}", a.getReview)
	r.With(auth.RequireAdmin).Get("/api/admin/breakglass-reviews/{id}/sessions", a.listReviewSessions)
	r.With(auth.RequireAdmin, refuseOthersToken).Post("/api/admin/breakglass-reviews/{id}", a.completeReview)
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

func (a *api) caller(r *http.Request) (hosts.Caller, error) {
	return Caller(r.Context(), auth.FromContext(r.Context()), a.perms)
}

// Caller is the principal as who asks for hosts, with their effective
// permissions. An admin's read or vm_control token acts with the admin's
// own permission sets (§7.26.3), and a token limited to certain servers
// with none.
func Caller(ctx context.Context, p *auth.Principal, perms func(ctx context.Context, userID string) (permissions.Permissions, error)) (hosts.Caller, error) {
	c := hosts.Caller{UserID: p.User.ID, Admin: p.ActsAsAdmin()}
	if c.Admin || p.ServerLimited() {
		return c, nil
	}
	var err error
	c.Perms, err = perms(ctx, p.User.ID)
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
// sshd from the SSH CA's keys, the file a Match block names, and what may
// keep the gateway out, which
// quote the host's settings, and the agent's words for what is wrong with
// how it is enforced (e, nil for a host that is gone).
func HostJSON(h hosts.Host, e *hosts.Enforcement, admin bool) gen.Host {
	out := gen.Host{Id: h.ID, Name: h.Name, ProfileId: h.ProfileID, ProfileName: h.ProfileName, Mode: gen.HostMode(h.Mode),
		State: gen.HostState(h.State), AgentLastSeenAt: optTime(h.AgentLastSeenAt), AgentVersion: optional(h.AgentVersion),
		EnrolledBy: optional(h.EnrolledBy), EnrolledByName: optional(h.EnrolledByName), EnrolledAt: h.EnrolledAt,
		UpdatedAt: h.UpdatedAt, DeregisteredAt: optTime(h.DeregisteredAt), Labels: make([]gen.HostLabel, len(h.Labels))}
	if h.Mode == hosts.ModeAgentless {
		out.Address, out.Port = &h.Address, &h.Port
	}
	names := gen.HostCertificateNames(h.CertNames)
	out.CertificateNames = &names
	if h.State == hosts.StateActive {
		out.Health = &gen.HostHealth{State: gen.HostHealthState(h.Health), ChangedAt: optTime(h.HealthChangedAt)}
		if admin {
			out.Health.Error = optional(h.HealthError)
		}
		lines := hosts.PrincipalsLines(h.ID)
		out.PrincipalsLines = &lines
		if h.Mode == hosts.ModeAgent {
			out.CertificateNamesApplied = &h.NamesApplied
			if admin {
				out.CertificateNamesError = optional(h.NamesError)
			}
		}
	}
	if cl := h.Cleanup; cl.State != "" {
		out.Cleanup = &gen.HostCleanup{State: gen.HostCleanupState(cl.State), RemoveHomes: cl.RemoveHomes,
			Removed: append([]string{}, cl.Removed...), Left: append([]string{}, cl.Left...), ReportedAt: optTime(cl.At)}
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
			out.CaTrustError, out.CaTrustMatchFile, out.SshdWarning = optional(h.TrustError), optional(h.TrustMatchCA), optional(h.SSHDWarning)
		}
	}
	if e != nil {
		out.Enforcement = &gen.HostEnforcement{InForce: e.InForce, Closed: e.Closed, Stale: e.Stale, ChangedAt: optTime(e.ChangedAt),
			ReportedAt: optTime(e.ReportedAt), HostKeysAccepted: e.KeysAccepted, ConfirmedAt: optTime(e.ConfirmedAt), ConfirmedByName: optional(e.ConfirmedBy)}
		if e.Policy != "" {
			p := gen.HostEnforcementPolicy(e.Policy)
			out.Enforcement.Policy = &p
		}
		out.Direct = directJSON(h, e.Direct, admin)
		if e.Problem != "" {
			p := gen.HostEnforcementProblem(e.Problem)
			out.Enforcement.Problem = &p
		}
		if admin {
			out.Enforcement.Error = optional(e.Error)
		}
	}
	if h.KeyState != "" {
		state := gen.HostHostKeyState(h.KeyState)
		out.HostKeyState = &state
	}
	for i, l := range h.Labels {
		out.Labels[i] = gen.HostLabel{Key: l.Key, Value: l.Value, Source: gen.HostLabelSource(l.Source)}
	}
	return out
}

// hostsJSON is HostJSON for live hosts, with how each is enforced and the
// caller's logins there.
func (a *api) hostsJSON(ctx context.Context, c hosts.Caller, hs ...hosts.Host) ([]gen.Host, error) {
	es, err := a.svc.Enforcements(ctx, hs)
	if err != nil {
		return nil, err
	}
	ls, err := a.svc.CallerLogins(ctx, c, hs)
	if err != nil {
		return nil, err
	}
	out := make([]gen.Host, len(hs))
	for i, h := range hs {
		out[i] = HostJSON(h, &es[i], c.Admin)
		if h.State != hosts.StateActive {
			accounts, err := a.svc.AccountsLeft(ctx, h)
			if err != nil {
				return nil, err
			}
			if len(accounts) > 0 {
				out[i].Cleanup.Accounts = &accounts
			}
			continue
		}
		out[i].Access = &gen.HostAccess{Logins: loginsJSON(ls[i].Logins), AnyLogin: ls[i].Any,
			CanRequest: loginsJSON(ls[i].Requests), CanRequestAny: ls[i].AnyRequest,
			CanBreakGlass: ls[i].BreakGlass}
	}
	return out, nil
}

func loginsJSON(ls []hosts.CallerLogin) []gen.HostAccessLogin {
	out := make([]gen.HostAccessLogin, len(ls))
	for i, l := range ls {
		out[i] = gen.HostAccessLogin{Login: l.Login, Own: l.Own, Sudo: l.Sudo, EndsAt: optTime(l.EndsAt)}
	}
	return out
}

// writeHost answers with one live host.
func (a *api) writeHost(w http.ResponseWriter, r *http.Request, c hosts.Caller, h hosts.Host) error {
	out, err := a.hostsJSON(r.Context(), c, h)
	if err == nil {
		server.WriteJSON(w, http.StatusOK, out[0])
	}
	return err
}

func (a *api) listHosts(w http.ResponseWriter, r *http.Request) {
	a.withCaller(w, r, func(c hosts.Caller) error {
		hs, err := a.svc.Hosts(r.Context(), c)
		if err != nil {
			return err
		}
		items, err := a.hostsJSON(r.Context(), c, hs...)
		if err == nil {
			server.WriteJSON(w, http.StatusOK, gen.HostList{Items: items})
		}
		return err
	})
}

func (a *api) getHost(w http.ResponseWriter, r *http.Request) {
	a.withCaller(w, r, func(c hosts.Caller) error {
		h, err := a.svc.Host(r.Context(), c, chi.URLParam(r, "id"))
		if err != nil {
			return err
		}
		return a.writeHost(w, r, c, h)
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
		if body.HostKeySharing != nil {
			n.HostKeySharing = *body.HostKeySharing
		}
		if body.CertificateNames != nil {
			n.CertNames = string(*body.CertificateNames)
		}
		reg, err := a.svc.Register(r.Context(), c, n)
		if err != nil {
			return err
		}
		out, err := a.hostsJSON(r.Context(), c, reg.Host)
		if err != nil {
			return err
		}
		server.WriteJSON(w, http.StatusCreated, gen.HostRegistered{Host: out[0], HostKeyFingerprint: optional(reg.Fingerprint)})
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
		if err != nil {
			return err
		}
		return a.writeHost(w, r, c, h)
	})
}

func (a *api) updateHost(w http.ResponseWriter, r *http.Request) {
	var body gen.HostUpdate
	if !server.DecodeJSON(w, r, MaxBody, &body) {
		return
	}
	a.withCaller(w, r, func(c hosts.Caller) error {
		h, err := a.svc.Update(r.Context(), c, chi.URLParam(r, "id"),
			hosts.HostChange{Profile: body.Profile, Address: body.Address, Port: body.Port, CertNames: (*string)(body.CertificateNames),
				DirectAddress: body.DirectAddress, DirectPort: body.DirectPort})
		if err != nil {
			return err
		}
		return a.writeHost(w, r, c, h)
	})
}

func (a *api) confirmEnforcement(w http.ResponseWriter, r *http.Request) {
	var body gen.HostKeyAccept
	if !server.DecodeJSON(w, r, MaxBody, &body) {
		return
	}
	a.withCaller(w, r, func(c hosts.Caller) error {
		h, err := a.svc.ConfirmEnforcement(r.Context(), c, chi.URLParam(r, "id"), confirmOf(body))
		if err != nil {
			return err
		}
		return a.writeHost(w, r, c, h)
	})
}

func (a *api) deregister(w http.ResponseWriter, r *http.Request) {
	var o hosts.DeregisterOptions
	for _, q := range []struct {
		name string
		to   *bool
	}{{"force", &o.Force}, {"other_hosts", &o.OtherHosts}, {"remove_homes", &o.RemoveHomes}} {
		v := r.URL.Query().Get(q.name)
		if v == "" {
			continue
		}
		var err error
		if *q.to, err = strconv.ParseBool(v); err != nil {
			server.WriteJSON(w, http.StatusBadRequest, gen.Error{Error: gen.ErrorBody{Code: "bad_request",
				Message: "The " + q.name + " is not valid: must be true or false.", Details: &map[string]any{"field": q.name}}})
			return
		}
	}
	a.withCaller(w, r, func(c hosts.Caller) error {
		d, err := a.svc.Deregister(r.Context(), c, chi.URLParam(r, "id"), o)
		if se, ok := errors.AsType[*hosts.SharedError](err); ok {
			msg := strings.TrimPrefix(se.Error(), "the ")
			server.WriteError(w, http.StatusConflict, "host_shared", "The "+msg+". Nothing was changed.")
			return nil
		}
		if err != nil {
			return err
		}
		out := gen.HostDeregistered{Host: HostJSON(d.Host, nil, c.Admin), JoinTokensRevoked: d.Tokens, AgentCertsRevoked: d.Certs}
		if d.Mode == hosts.ModeAgentless {
			lines := append([]string{"TrustedUserCAKeys"}, hosts.PrincipalsLines(d.ID)...)
			out.ManualLines = &lines
		}
		if d.Shared != nil {
			names := append([]string{}, d.Shared.Names...)
			out.OtherHosts, out.MoreOtherHosts = &names, &d.Shared.More
		}
		server.WriteJSON(w, http.StatusOK, out)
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
		n.Confirm = body.ConfirmGatewayOnly != nil && *body.ConfirmGatewayOnly
		t, err := a.svc.CreateJoinToken(r.Context(), c, n)
		if err != nil {
			return err
		}
		server.WriteJSON(w, http.StatusCreated, gen.HostJoinToken{Id: t.ID, Token: t.Value, ProfileId: t.ProfileID,
			ProfileName: t.ProfileName, Labels: t.Labels, HostId: optional(t.TargetID), Name: optional(t.HostName), ConfirmGatewayOnly: t.ConfirmEnforcement, ExpiresAt: t.ExpiresAt,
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
				HostId: optional(t.TargetID), Name: optional(t.HostName), ConfirmGatewayOnly: t.ConfirmEnforcement, CreatedBy: t.CreatedBy, CreatedByName: optional(t.CreatedByName),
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
	{hosts.ErrRemoveHomes, http.StatusForbidden, "forbidden", "Only admins can have the homes of a host's accounts removed."},
	{hosts.ErrEnforced, http.StatusConflict, "host_enforced", "The gateway is the only way in to this host, or is about to be, so nobody could log in once it is deregistered. Move it to a profile with direct_allowed first and wait until its own ways in are open, or use force for a host that is gone."},
	{hosts.ErrForceConnected, http.StatusForbidden, "forbidden", "The host's agent is connected, or was within the last 90 seconds, so only an admin can force this. Have the host moved to a profile with direct_allowed instead."},
	{hosts.ErrConfirmAdmin, http.StatusForbidden, "forbidden", "Only an admin can create a join token that confirms in advance that the gateway becomes the only way in to a host."},
	{hosts.ErrNoAgent, http.StatusConflict, "agentless_host", "The host has no agent, so nothing is enforced on it and it takes no direct logins."},
	{enroll.ErrTooManyTokens, http.StatusConflict, "too_many_tokens", "You have 100 host join tokens that can still be used, the most allowed; revoke one or wait for one to expire."},
	{hosts.ErrAgentKeys, http.StatusConflict, "agent_host", "The host's agent reports its keys; accept or dismiss those instead."},
	{hostkeys.ErrNotFound, http.StatusNotFound, "not_found", "No such object."},
	{hostkeys.ErrState, http.StatusConflict, "conflict", "The key isn't waiting for a decision: it was accepted, dismissed or reported since."},
	{hosts.ErrCantRequest, http.StatusForbidden, "cant_request", "You may not ask for that login there: no permission set of yours names it for a host you can see, or the host's profile doesn't allow it."},
	{hosts.ErrOwnRequest, http.StatusForbidden, "own_request", "Nobody decides on their own access request."},
	{hosts.ErrTooManyRequests, http.StatusConflict, "too_many_requests", "You have 10 access requests waiting, the most allowed; cancel one or wait for a decision."},
	{hosts.ErrSameRequest, http.StatusConflict, "same_request", "You have the same access request waiting already."},
	{hosts.ErrRequestOver, http.StatusConflict, "request_over", "The access request was already decided or cancelled, or it expired."},
	{hosts.ErrRequestChanged, http.StatusConflict, "request_changed", "You may approve for none of the hosts you named any more; read the request again."},
	{hosts.ErrCantBreakGlass, http.StatusForbidden, "cant_break_glass", "You may not break glass for that login there: the host's profile has to allow it, and you need the break_glass permission and a login that you could request on a host you can see."},
	{hosts.ErrHaveAccess, http.StatusConflict, "already_have_access", "You have that access already, without breaking glass; connect as usual."},
	{hosts.ErrReviewDone, http.StatusConflict, "review_completed", "The review was completed already."},
	{hosts.ErrGrantRuns, http.StatusConflict, "grant_runs", "The grant still runs; end it first, or review it once it is over."},
	{hosts.ErrOwnReview, http.StatusForbidden, "own_review", "Another admin has to review this, since it was you who broke the glass."},
	{hosts.ErrGrantOver, http.StatusConflict, "grant_over", "The grant has already ended."},
	{hosts.ErrNamesApplied, http.StatusConflict, "names_applied", "The host's agent has its sshd take only certificates that name the host already. " +
		"With `host` it would refuse every login if the agent ever has to take that setting out."},
	{hosts.ErrDirectLogin, http.StatusForbidden, "login_not_allowed", "You may not log in to this host directly as that, at least not now."},
	{hosts.ErrDirectGlass, http.StatusConflict, "breakglass_login", "You have that login by break-glass access, which goes through the gateway and is always recorded."},
	{hosts.ErrDirectKey, http.StatusForbidden, "unknown_key", "That isn't one of your registered SSH keys; add it first."},
	{hosts.ErrDirectLimit, http.StatusConflict, "too_many_direct_logins", "Too many direct logins are in use on this host, 32 of yours or 256 of everybody's; each ends an hour after its last certificate."},
	{hosts.ErrDirectAgent, http.StatusBadGateway, "host_unanswered", "The host's agent didn't put the login in place. Try again, or connect through the gateway."},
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
