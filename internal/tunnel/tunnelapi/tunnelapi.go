// Package tunnelapi serves GET /agent/tunnel (PRD §7.6.2, §13.12) on the
// agent listener, with the agent the enrollment service authenticated.
// Its access rule (an Agent rule) is in internal/auth's route policy,
// checked by auth.AgentGate with enrollapi.Authenticator.
package tunnelapi

import (
	"context"
	"crypto/x509"
	"log/slog"
	"net/http"

	"github.com/go-chi/chi/v5"

	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/enroll"
	"github.com/josegonzalez/tidepool/internal/enroll/enrollapi"
	"github.com/josegonzalez/tidepool/internal/pki"
	"github.com/josegonzalez/tidepool/internal/tunnel"
)

// Options configures the route.
type Options struct {
	Service *enroll.Service
	Hub     *tunnel.Hub
	// Messages handles the agents' control messages by type.
	Messages map[string]tunnel.MessageType
	// Version is the control server's version (§7.6.4).
	Version string
	// Recorder audits tunnels from unexpected addresses and failed
	// upgrades.
	Recorder *audit.Recorder
	// Opened is told about each tunnel once the agent has said hello.
	Opened func(ctx context.Context, agent pki.Identity, h tunnel.Hello)
	Logger *slog.Logger
}

// Mount returns the function that adds the route, for
// server.Options.MountAgentStreams.
func Mount(o Options) func(chi.Router) {
	h := tunnel.Handler(tunnel.HandlerOptions{
		Hub: o.Hub,
		Agent: func(r *http.Request) (pki.Identity, string, bool) {
			a, ok := enrollapi.AgentFrom(r.Context())
			return a.Identity, a.Serial, ok
		},
		Check: func(ctx context.Context, c *x509.Certificate) error {
			_, err := o.Service.Authenticate(ctx, c)
			return err
		},
		IssuedFrom: o.Service.IssuedTo,
		Messages:   o.Messages,
		Recorder:   o.Recorder,
		Version:    o.Version,
		Opened:     o.Opened,
		Logger:     o.Logger,
	})
	return func(r chi.Router) { r.Method(http.MethodGet, "/agent/tunnel", h) }
}
