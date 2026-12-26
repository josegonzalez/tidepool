// Package enrollapi serves the agent listener's enrollment endpoints
// (PRD §13.12): POST /agent/join and POST /agent/enroll, which take a
// server's and a host's join token, and POST /agent/renew, which takes the agent's client certificate. Their access
// rules are in internal/auth's route policy, checked by auth.AgentGate
// with the Authenticator here. Refused join tokens count against the
// client's address, as refused invite tokens do, and renewals count
// against the agent's identity.
package enrollapi

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/josegonzalez/tidepool/internal/agentlimit"
	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/enroll"
	"github.com/josegonzalez/tidepool/internal/pki"
	"github.com/josegonzalez/tidepool/internal/server"
)

const (
	// maxBody bounds a request body: a token and a certificate request.
	maxBody = 16 << 10
	// maxEnrollBody bounds a host's, which also names the accounts made on
	// it, at most maxAccounts.
	maxEnrollBody = 256 << 10
	maxAccounts   = 2000
	// RenewBurst and RenewEvery bound an agent's renewals, by the
	// identity its certificate names: 3 at once, then one more each
	// hour (§7.4.4). The agent renews every 12 hours, and a few retries
	// after failures the server answered fit in the burst.
	RenewBurst = 3
	RenewEvery = time.Hour
)

// Options configures the routes.
type Options struct {
	Service *enroll.Service
	Logger  *slog.Logger
	Clock   clock.Clock
}

type agentKey struct{}

// AgentFrom returns the agent the request's certificate names, set by
// Authenticator.
func AgentFrom(ctx context.Context) (enroll.Agent, bool) {
	a, ok := ctx.Value(agentKey{}).(enroll.Agent)
	return a, ok
}

// Authenticator checks an agent's certificate with the service, for
// auth.AgentGate, and puts the agent in the request's context and as
// its audit actor.
func Authenticator(svc *enroll.Service) auth.AgentAuthenticator {
	return func(r *http.Request, c *x509.Certificate) (*http.Request, error) {
		a, err := svc.Authenticate(r.Context(), c)
		if errors.Is(err, enroll.ErrCertInvalid) {
			return nil, auth.ErrAgentRefused
		}
		if err != nil {
			return nil, err
		}
		ctx := context.WithValue(r.Context(), agentKey{}, a)
		ctx = audit.WithActor(ctx, audit.Actor{Kind: audit.KindAgent, ID: a.Identity.ID, Name: a.Identity.String()})
		return r.WithContext(ctx), nil
	}
}

// Mount returns the function that adds the routes, for
// server.Options.MountAgent.
func Mount(o Options) func(chi.Router) {
	a := &api{svc: o.Service, log: o.Logger, clock: o.Clock, limit: auth.NewClientLimiter(),
		renews: agentlimit.New(RenewBurst, RenewEvery, agentlimit.MaxAgents)}
	if a.log == nil {
		a.log = slog.Default()
	}
	if a.clock == nil {
		a.clock = clock.New()
	}
	return func(r chi.Router) {
		r.Post("/agent/join", a.join)
		r.Post("/agent/enroll", a.enroll)
		r.Post("/agent/renew", a.renew)
		r.Post("/agent/deregistered", a.deregistered)
	}
}

type api struct {
	svc   *enroll.Service
	log   *slog.Logger
	clock clock.Clock
	limit *auth.ClientLimiter
	// renews is each agent's renewal budget.
	renews *agentlimit.Limits
}

// clientKey is the limiter key of the request's peer: the agent
// listener has no proxy in front.
func clientKey(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	return auth.ClientKey(host)
}

// rateLimited answers a client that has had too many join tokens
// refused.
func rateLimited(w http.ResponseWriter, r *http.Request, wait time.Duration) {
	audit.Annotate(r.Context(), "join_token.use", audit.Target{Type: "join_token"}, map[string]any{"reason": "rate_limited"})
	w.Header().Set("Retry-After", strconv.Itoa(int(wait.Round(time.Second)/time.Second)))
	server.WriteError(w, http.StatusTooManyRequests, "rate_limited", "Too many join tokens from this address were refused; try again later.")
}

func (a *api) join(w http.ResponseWriter, r *http.Request) {
	key := clientKey(r)
	if wait := a.limit.Wait(key, a.clock.Now()); wait > 0 {
		rateLimited(w, r, wait)
		return
	}
	var body gen.AgentJoinRequest
	if !server.DecodeJSON(w, r, maxBody, &body) {
		return
	}
	csr, ok := parseCSR(w, body.Csr)
	if !ok {
		return
	}
	e, err := a.svc.Join(r.Context(), body.Token, csr)
	a.joined(w, r, key, e, err, "This join token is for a host; hosts enroll with `tidepool agent enroll`.")
}

func (a *api) enroll(w http.ResponseWriter, r *http.Request) {
	key := clientKey(r)
	if wait := a.limit.Wait(key, a.clock.Now()); wait > 0 {
		rateLimited(w, r, wait)
		return
	}
	var body gen.AgentEnrollRequest
	if !server.DecodeJSON(w, r, maxEnrollBody, &body) {
		return
	}
	made := deref(body.Accounts)
	if len(made) > maxAccounts {
		server.WriteError(w, http.StatusBadRequest, "bad_request", "accounts: at most "+strconv.Itoa(maxAccounts))
		return
	}
	accounts := make([]enroll.MadeAccount, len(made))
	for i, a := range made {
		accounts[i] = enroll.MadeAccount{Login: a.Login, UID: a.Uid}
	}
	csr, ok := parseCSR(w, body.Csr)
	if !ok {
		return
	}
	e, err := a.svc.Enroll(r.Context(), body.Token, csr, enroll.HostFacts{Name: body.Name, OS: body.Os, Arch: body.Arch, Hostname: body.Hostname,
		HostID: deref(body.HostId), Accounts: accounts})
	a.joined(w, r, key, e, err, "This join token is for a server; servers join with `tidepool agent`.")
}

// joined answers an exchange of a join token: with the certificate, or
// why it was refused, counting a token that isn't valid against key.
func (a *api) joined(w http.ResponseWriter, r *http.Request, key string, e enroll.Enrollment, err error, wrongKind string) {
	switch {
	case errors.Is(err, enroll.ErrTokenInvalid):
		a.limit.Fail(key, a.clock.Now())
		server.WriteError(w, http.StatusUnauthorized, "invalid_token", "The join token is unknown, used, revoked or expired.")
	case errors.Is(err, enroll.ErrTokenKind):
		server.WriteError(w, http.StatusConflict, "token_kind", wrongKind)
	case errors.Is(err, enroll.ErrHostName):
		server.WriteError(w, http.StatusBadRequest, "invalid_name",
			"A host's name is 1-64 letters, digits, ., _ and -, starting with a letter or digit, and isn't shaped like an id (26 of a-z and 2-7); enroll with another --name.")
	case errors.Is(err, enroll.ErrHostNameTaken):
		server.WriteError(w, http.StatusConflict, "name_taken", "Another host has that name; enroll with another --name.")
	case errors.Is(err, enroll.ErrTokenNameTaken):
		server.WriteError(w, http.StatusConflict, "token_name_taken", "Another host has the name this join token gives the host.")
	case errors.Is(err, enroll.ErrEnrolled):
		server.WriteError(w, http.StatusConflict, "already_enrolled", "This machine is enrolled as another host than the one the join token is for.")
	case err != nil:
		a.fail(w, r, err)
	default:
		a.limit.Success(key)
		c := certificate(e.Identity, e.Cert, e.CAPEM)
		if e.HostName != "" {
			c.Agent.Name = &e.HostName
		}
		server.WriteJSON(w, http.StatusOK, c)
	}
}

func (a *api) renew(w http.ResponseWriter, r *http.Request) {
	// AgentGate's authenticator always sets the agent on this route.
	agent, _ := AgentFrom(r.Context())
	// An agent renewing faster than it may is refused before its body is
	// read and before anything is written, its audit entry included, so
	// a renewal loop writes nothing.
	if ok, wait := a.renews.Take(agent.Identity, a.clock.Now()); !ok {
		audit.Skip(r.Context())
		a.log.Info("enroll: refused, the agent renews faster than it may", slog.String("agent", agent.Identity.String()),
			slog.String("serial", agent.Serial), slog.String("retry_after", wait.String()))
		w.Header().Set("Retry-After", strconv.Itoa(int(wait/time.Second)))
		server.WriteError(w, http.StatusTooManyRequests, "renew_rate_limited",
			"The agent renews its certificate more often than it may; try again after Retry-After.")
		return
	}
	var body gen.AgentRenewRequest
	if !server.DecodeJSON(w, r, maxBody, &body) {
		return
	}
	csr, ok := parseCSR(w, body.Csr)
	if !ok {
		return
	}
	c, err := a.svc.Renew(r.Context(), agent, csr)
	switch {
	case errors.Is(err, enroll.ErrCertInvalid):
		server.WriteError(w, http.StatusUnauthorized, "invalid_certificate", "The certificate was revoked; join again with a new join token.")
	case errors.Is(err, enroll.ErrNotNewest):
		server.WriteError(w, http.StatusConflict, "not_newest", "Only the agent's newest certificate can renew.")
	case errors.Is(err, enroll.ErrTooSoon):
		w.Header().Set("Retry-After", "60")
		server.WriteError(w, http.StatusTooManyRequests, "renew_too_soon", "The certificate was issued less than a minute ago.")
	case err != nil:
		a.fail(w, r, err)
	default:
		server.WriteJSON(w, http.StatusOK, certificate(agent.Identity, c, a.svc.CAPEM()))
	}
}

func deref[T any](p *T) (v T) {
	if p != nil {
		v = *p
	}
	return v
}

func parseCSR(w http.ResponseWriter, s string) (*x509.CertificateRequest, bool) {
	csr, err := pki.ParseCSR([]byte(s))
	if err != nil {
		server.WriteError(w, http.StatusBadRequest, "invalid_csr", err.Error())
		return nil, false
	}
	return csr, true
}

func (a *api) fail(w http.ResponseWriter, r *http.Request, err error) {
	a.log.Error("enroll: a request failed", slog.String("error", err.Error()),
		slog.String("request_id", server.RequestID(r.Context())))
	server.WriteError(w, http.StatusInternalServerError, "internal_error", "The server failed; the request ID names it in the server log.")
}

func certificate(id pki.Identity, c pki.AgentCert, ca []byte) gen.AgentCertificate {
	return gen.AgentCertificate{
		Agent:       gen.AgentIdentity{Kind: gen.AgentIdentityKind(id.Kind), Id: id.ID},
		Serial:      c.Serial,
		Certificate: string(c.PEM),
		Ca:          string(ca),
		NotBefore:   c.NotBefore,
		NotAfter:    c.NotAfter,
		RenewAfter:  c.NotAfter.Add(-pki.AgentCertLifetime / 2),
	}
}

// maxCleanupBody bounds what the agent of a deregistered host says.
const maxCleanupBody = 256 << 10

// deregistered tells the agent of a host whether the host is deregistered,
// and takes what the agent undid there.
func (a *api) deregistered(w http.ResponseWriter, r *http.Request) {
	key := clientKey(r)
	if wait := a.limit.Wait(key, a.clock.Now()); wait > 0 {
		audit.Skip(r.Context())
		w.Header().Set("Retry-After", strconv.Itoa(int(wait.Round(time.Second)/time.Second)))
		server.WriteError(w, http.StatusTooManyRequests, "rate_limited", "Too many requests from this address were refused; try again later.")
		return
	}
	// What the agent undid is audited with the host.
	audit.Skip(r.Context())
	var body gen.AgentDeregisteredRequest
	if !server.DecodeJSON(w, r, maxCleanupBody, &body) {
		return
	}
	report := deref(body.Report)
	var did *enroll.Cleanup
	if report != "" && json.Unmarshal([]byte(report), &did) != nil {
		server.WriteError(w, http.StatusBadRequest, "bad_request", "report: not valid")
		return
	}
	var host string
	var removeHomes, gone bool
	b, _ := pem.Decode([]byte(body.Certificate))
	err := enroll.ErrCertInvalid
	if b != nil {
		if c, perr := x509.ParseCertificate(b.Bytes); perr == nil {
			host, removeHomes, gone, err = a.svc.Deregistered(r.Context(), enroll.DeregisteredRequest{Cert: c, At: body.SignedAt,
				Report: report, Did: did, Signature: body.Signature})
		}
	}
	if errors.Is(err, enroll.ErrCertInvalid) {
		a.limit.Fail(key, a.clock.Now())
		err = nil
	}
	switch {
	case errors.Is(err, enroll.ErrStale):
		server.WriteError(w, http.StatusConflict, "clock_skew", "The request was signed at another time than the control server's; check the clock.")
	case err != nil:
		a.fail(w, r, err)
	case !gone:
		// The same for a live host, an unknown one and a stranger.
		server.WriteError(w, http.StatusUnauthorized, "not_deregistered", "The certificate isn't that of a deregistered host.")
	default:
		server.WriteJSON(w, http.StatusOK, gen.AgentDeregistered{HostId: host, RemoveHomes: removeHomes})
	}
}
