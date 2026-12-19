// Package gatewayapi serves where the SSH gateway listens (PRD §7.11.2,
// §13.2): GET /api/gateway, for `tidepool ssh-config`.
package gatewayapi

import (
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/go-chi/chi/v5"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/server"
)

// Options configures the route.
type Options struct {
	// Config returns the configuration in effect, for
	// gateway.advertise_addr and server.public_url. Required.
	Config func() *config.Config
	// Port is the port the gateway listens on. Required.
	Port func() int
}

// Mount returns the function that adds the route to a router, for
// server.Options.Mount. It relies on auth.Service.Middleware for
// sign-in.
func Mount(o Options) func(chi.Router) {
	return func(r chi.Router) {
		r.Get("/api/gateway", func(w http.ResponseWriter, r *http.Request) {
			server.WriteJSON(w, http.StatusOK, gateway(o.Config(), r.Host, o.Port))
		})
	}
}

// gateway is where users reach the gateway: gateway.advertise_addr, or
// else public_url's host on the port the gateway listens on.
func gateway(cfg *config.Config, requestHost string, listenPort func() int) gen.Gateway {
	if h, p, err := net.SplitHostPort(cfg.Gateway.AdvertiseAddr); err == nil {
		// Validated: the port is a number from 1 to 65535.
		n, _ := strconv.Atoi(p)
		return gen.Gateway{Host: h, Port: n}
	}
	return gen.Gateway{Host: host(cfg.Server.PublicURL, requestHost), Port: listenPort()}
}

// host is the host users reach the gateway at: public_url's, or the
// request's when public_url names none, without an IPv6 address's
// brackets.
func host(publicURL, requestHost string) string {
	if u, err := url.Parse(publicURL); err == nil && u.Hostname() != "" {
		return u.Hostname()
	}
	if h, _, err := net.SplitHostPort(requestHost); err == nil {
		return h
	}
	return strings.TrimSuffix(strings.TrimPrefix(requestHost, "["), "]")
}
