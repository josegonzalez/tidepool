// Package oidcapi serves the OIDC issuer's endpoints (PRD §7.19.3,
// §13.12): the discovery document and the JWKS on the main listener,
// open to anyone since secret stores fetch them without credentials,
// and POST /agent/identity-token on the agent listener, where a
// server's agent gets an identity token with its client certificate.
// The agent names a secret store and the token's audience is that
// store's, so an agent can't ask for a token any other party would
// take. Their access rules are in internal/auth's route policy.
package oidcapi

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strconv"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/go-chi/chi/v5"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/enroll/enrollapi"
	"github.com/josegonzalez/tidepool/internal/oidc"
	"github.com/josegonzalez/tidepool/internal/pki"
	"github.com/josegonzalez/tidepool/internal/secrets"
	"github.com/josegonzalez/tidepool/internal/server"
)

const (
	// CacheControl is the discovery document's and the JWKS's: a secret
	// store may keep them an hour, so a new key must be published at
	// least that long before it signs (#127).
	CacheControl = "public, max-age=3600"
	// maxBody bounds the identity-token request: a store's name.
	maxBody = 4 << 10
	// maxStoreName is the longest store name a request takes.
	maxStoreName = 128
	// RateLimit is how many tokens an agent may get in RateWindow.
	RateLimit  = 30
	RateWindow = time.Minute
	// limiterCap bounds the agents the limiter tracks at once.
	limiterCap = 10000
)

// Errors a lookup returns for what it refuses.
var (
	// ErrUnknownServer is for a server that doesn't exist or may not
	// have a token, such as one being terminated or whose owner is
	// disabled.
	ErrUnknownServer = errors.New("oidcapi: no such server")
	// ErrUnknownStore is for a store that doesn't exist or that the
	// server doesn't use; the agent isn't told which.
	ErrUnknownStore = errors.New("oidcapi: no such secret store")
)

// Server is the server a token is for.
type Server struct {
	// ID is the server's id, from the agent's certificate.
	ID string
	// User is the owner's username.
	User string
	// Template is the name of the server's template.
	Template string
}

// Lookup returns the server with the id, or ErrUnknownServer.
type Lookup func(ctx context.Context, id string) (Server, error)

// StoreAudience returns the audience of the secret store with the name
// (§7.19.2) for the server, which Lookup returned, or ErrUnknownStore
// when there is no such store or the server doesn't use it.
type StoreAudience func(ctx context.Context, srv Server, name string) (string, error)

// Options configures the routes.
type Options struct {
	Issuer *oidc.Issuer
	// Lookup finds the server an agent's certificate names (tidepool
	// server sets it from internal/vms). Nil knows none, so every agent
	// is answered 404 unknown_server.
	Lookup Lookup
	// Stores names each secret store's audience. Until secret stores
	// arrive (#68), nil knows none, so every request is answered 404
	// unknown_store.
	Stores StoreAudience
	// Sessions logs in to stores with stored credentials for servers'
	// agents (§7.19.4). Nil knows none, so every request is answered 404
	// unknown_store.
	Sessions StoreSession
	// Recorder writes each session's audit entry before it is handed
	// out; none is written when nil.
	Recorder *audit.Recorder
	Logger   *slog.Logger
	Clock    clock.Clock
}

type api struct {
	iss      *oidc.Issuer
	lookup   Lookup
	stores   StoreAudience
	sessions StoreSession
	rec      *audit.Recorder
	log      *slog.Logger
	clock    clock.Clock
	limit    *limiter
}

func newAPI(o Options) *api {
	a := &api{iss: o.Issuer, lookup: o.Lookup, stores: o.Stores, sessions: o.Sessions, rec: o.Recorder, log: o.Logger, clock: o.Clock}
	if a.log == nil {
		a.log = slog.Default()
	}
	if a.clock == nil {
		a.clock = clock.New()
	}
	if a.lookup == nil {
		a.lookup = func(context.Context, string) (Server, error) { return Server{}, ErrUnknownServer }
	}
	if a.stores == nil {
		a.stores = func(context.Context, Server, string) (string, error) { return "", ErrUnknownStore }
	}
	if a.sessions == nil {
		a.sessions = func(context.Context, Server, string) (secrets.StoreSession, error) {
			return secrets.StoreSession{}, ErrUnknownStore
		}
	}
	a.limit = &limiter{m: map[string]*window{}}
	return a
}

// Mount returns the function that adds the discovery document and the
// JWKS to the main router, for server.Options.Mount.
func Mount(o Options) func(chi.Router) {
	a := newAPI(o)
	return func(r chi.Router) {
		r.Get(oidc.DiscoveryPath, a.discovery)
		r.Get(oidc.JWKSPath, a.jwks)
	}
}

// MountAgent returns the function that adds POST /agent/identity-token
// and POST /agent/store-session to the agent listener's router.
func MountAgent(o Options) func(chi.Router) {
	a := newAPI(o)
	return func(r chi.Router) {
		r.Post("/agent/identity-token", a.identityToken)
		r.Post("/agent/store-session", a.storeSession)
	}
}

// noIssuer answers the documents when public_url is empty: there is no
// issuer until it is set.
func noIssuer(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	server.WriteError(w, http.StatusNotFound, "not_found", "Tidepool is not an OIDC issuer until server.public_url is set.")
}

func (a *api) discovery(w http.ResponseWriter, _ *http.Request) {
	d, err := a.iss.Discovery()
	if err != nil {
		noIssuer(w)
		return
	}
	w.Header().Set("Cache-Control", CacheControl)
	server.WriteJSON(w, http.StatusOK, gen.OIDCDiscovery{
		Issuer:                           d.Issuer,
		JwksUri:                          d.JWKSURI,
		ResponseTypesSupported:           d.ResponseTypesSupported,
		SubjectTypesSupported:            d.SubjectTypesSupported,
		IdTokenSigningAlgValuesSupported: d.IDTokenSigningAlgValuesSupported,
		ClaimsSupported:                  d.ClaimsSupported,
	})
}

func (a *api) jwks(w http.ResponseWriter, _ *http.Request) {
	if _, err := a.iss.URL(); err != nil {
		noIssuer(w)
		return
	}
	set := a.iss.JWKS()
	out := gen.JWKS{Keys: make([]gen.JWK, 0, len(set.Keys))}
	for _, k := range set.Keys {
		out.Keys = append(out.Keys, gen.JWK{Kty: gen.JWKKty(k.Kty), Use: gen.JWKUse(k.Use), Alg: gen.JWKAlg(k.Alg),
			Kid: k.Kid, N: k.N, E: k.E})
	}
	w.Header().Set("Cache-Control", CacheControl)
	server.WriteJSON(w, http.StatusOK, out)
}

func (a *api) identityToken(w http.ResponseWriter, r *http.Request) {
	// AgentGate's authenticator always sets the agent on this route.
	agent, _ := enrollapi.AgentFrom(r.Context())
	id := agent.Identity
	target := audit.Target{Type: id.Kind, ID: id.ID}
	audit.Annotate(r.Context(), oidc.IssueAction, target, nil)
	w.Header().Set("Cache-Control", "no-store")
	if id.Kind != pki.KindVM {
		server.WriteError(w, http.StatusForbidden, "not_a_server", "Identity tokens are issued to servers' agents only.")
		return
	}
	var body gen.AgentIdentityTokenRequest
	if !server.DecodeJSON(w, r, maxBody, &body) {
		return
	}
	if n := utf8.RuneCountInString(body.Store); n == 0 || n > maxStoreName {
		server.WriteError(w, http.StatusBadRequest, "bad_request", "Name a secret store, in at most "+strconv.Itoa(maxStoreName)+" characters.")
		return
	}
	audit.Annotate(r.Context(), "", audit.Target{}, map[string]any{"store": body.Store})
	// The server is found first, so every store it can't use, whether
	// or not it exists, gets the same answer.
	srv, err := a.lookup(r.Context(), id.ID)
	if errors.Is(err, ErrUnknownServer) {
		server.WriteError(w, http.StatusNotFound, "unknown_server", "No server that may get a token has this agent's id.")
		return
	}
	if err != nil {
		a.fail(w, r, err)
		return
	}
	srv.ID = id.ID
	audience, err := a.stores(r.Context(), srv, body.Store)
	if errors.Is(err, ErrUnknownStore) {
		server.WriteError(w, http.StatusNotFound, "unknown_store", "No secret store this server uses has this name.")
		return
	}
	if err != nil {
		a.fail(w, r, err)
		return
	}
	// Only tokens about to be issued count, so refused requests can't
	// use up an agent's allowance.
	if wait := a.limit.take(id.ID, a.clock.Now()); wait > 0 {
		audit.Annotate(r.Context(), "", audit.Target{}, map[string]any{"reason": "rate_limited"})
		w.Header().Set("Retry-After", strconv.Itoa(int((wait+time.Second-1)/time.Second)))
		server.WriteError(w, http.StatusTooManyRequests, "rate_limited", "This agent got too many identity tokens; try again later.")
		return
	}
	tok, err := a.iss.Issue(r.Context(), oidc.Request{Subject: id.String(), Audience: audience, Target: target,
		Details: map[string]any{"store": body.Store},
		Claims: map[string]string{oidc.ClaimUser: srv.User, oidc.ClaimTemplate: srv.Template, oidc.ClaimVM: id.ID,
			oidc.ClaimStore: body.Store},
		SessionTags: map[string]string{oidc.ClaimUser: srv.User, oidc.ClaimTemplate: srv.Template}})
	if errors.Is(err, oidc.ErrNoIssuer) {
		server.WriteError(w, http.StatusServiceUnavailable, "issuer_unset",
			"server.public_url is not set, so no secret store could verify a token.")
		return
	}
	if err != nil {
		a.fail(w, r, err)
		return
	}
	server.WriteJSON(w, http.StatusOK, gen.AgentIdentityToken{Token: tok.Value, ExpiresAt: tok.ExpiresAt})
}

func (a *api) fail(w http.ResponseWriter, r *http.Request, err error) {
	a.log.Error("oidc: a request failed", slog.String("error", err.Error()),
		slog.String("request_id", server.RequestID(r.Context())))
	server.WriteError(w, http.StatusInternalServerError, "internal_error", "The server failed; the request ID names it in the server log.")
}

// limiter allows each agent RateLimit tokens in each RateWindow.
type limiter struct {
	mu sync.Mutex
	m  map[string]*window
}

type window struct {
	start time.Time
	n     int
}

// take counts a token for the agent, or returns how long until it may
// have another.
func (l *limiter) take(agent string, now time.Time) time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()
	w, ok := l.m[agent]
	if !ok || now.Sub(w.start) >= RateWindow {
		if !ok && len(l.m) >= limiterCap {
			l.prune(now)
		}
		w = &window{start: now}
		l.m[agent] = w
	}
	if w.n >= RateLimit {
		return w.start.Add(RateWindow).Sub(now)
	}
	w.n++
	return 0
}

// prune drops the windows that ended. Agents are bounded by the
// certificates Tidepool issued, so the map can't grow without them.
func (l *limiter) prune(now time.Time) {
	for k, w := range l.m {
		if now.Sub(w.start) >= RateWindow {
			delete(l.m, k)
		}
	}
}
