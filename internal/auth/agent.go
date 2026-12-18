package auth

import (
	"crypto/x509"
	"errors"
	"log/slog"
	"net/http"

	"github.com/josegonzalez/tidepool/internal/server"
)

// ErrAgentRefused is what an AgentAuthenticator returns for a
// certificate it doesn't accept; any other error is a server failure.
var ErrAgentRefused = errors.New("auth: the agent's certificate is refused")

// AgentAuthenticator checks the client certificate the agent listener
// verified against the TLS CA, and returns the request carrying the
// agent it names, or ErrAgentRefused.
type AgentAuthenticator func(r *http.Request, cert *x509.Certificate) (*http.Request, error)

// AgentGate is the gate of every request to the agent listener (for
// server.Options.AgentMiddleware), as Middleware is the main router's:
// each route needs a rule, and only JoinToken and Agent rules are
// served there. A JoinToken route goes on to its handler, which checks
// the token; an Agent route needs a verified client certificate that
// authn accepts, and is answered 401 otherwise; once accepted, its
// connection joins the agent listener's verified pool
// (server.PromoteAgentConn), or the request is answered 429 when the
// agent holds its share of connections. A path no route matches
// is answered 404 or 405 by the router.
func (s *Service) AgentGate(authn AgentAuthenticator) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			route := s.route(r)
			rule, ruled := s.rules[route]
			switch {
			case route == "":
			case !ruled || !rule.agentRule():
				s.noRule(w, r, route)
				return
			case rule.Agent:
				if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 {
					server.WriteError(w, http.StatusUnauthorized, "certificate_required", "Present the agent's client certificate.")
					return
				}
				ar, err := authn(r, r.TLS.VerifiedChains[0][0])
				if err == nil {
					r = ar
				}
				if errors.Is(err, ErrAgentRefused) {
					server.WriteError(w, http.StatusUnauthorized, "invalid_certificate",
						"The certificate is revoked, expired or unknown; join again with a new join token.")
					return
				}
				if err != nil {
					s.logger.Error("auth: checking an agent's certificate failed", slog.String("error", err.Error()),
						slog.String("request_id", server.RequestID(r.Context())))
					server.WriteError(w, http.StatusInternalServerError, "internal_error", "The server failed; the request ID names it in the server log.")
					return
				}
				// Only now, with the certificate accepted, does the
				// connection leave the unverified budget.
				if !server.PromoteAgentConn(r.Context(), r.TLS.VerifiedChains[0][0].Subject.CommonName) {
					server.WriteError(w, http.StatusTooManyRequests, "too_many_connections",
						"This agent, or its address, holds as many connections as it may; close one first.")
					return
				}
			}
			next.ServeHTTP(w, r)
		})
	}
}
