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
			gw, status := gateway(o.Config(), r.Host, o.Port)
			switch status {
			case http.StatusBadRequest:
				server.WriteError(w, status, "bad_request",
					"The request's host can't name the gateway; set server.public_url or gateway.advertise_addr.")
			case http.StatusInternalServerError:
				server.WriteError(w, status, "internal_error",
					"server.public_url's host can't name the gateway in an ssh_config; set gateway.advertise_addr.")
			default:
				server.WriteJSON(w, http.StatusOK, gw)
			}
		})
	}
}

// gateway is where users reach the gateway: gateway.advertise_addr, or
// else public_url's host, or the request's when public_url names none,
// on the port the gateway listens on. The host is written into users'
// ssh_config, so it must be a hostname or an IP address
// (config.ValidHost): a public_url host that isn't fails the request
// with 500, and a request host that isn't with 400.
func gateway(cfg *config.Config, requestHost string, listenPort func() int) (gen.Gateway, int) {
	if h, p, err := net.SplitHostPort(cfg.Gateway.AdvertiseAddr); err == nil {
		// Validated: a valid host, and a port from 1 to 65535.
		n, _ := strconv.Atoi(p)
		return gen.Gateway{Host: h, Port: n}, http.StatusOK
	}
	if u, err := url.Parse(cfg.Server.PublicURL); err == nil && u.Hostname() != "" {
		if !config.ValidHost(u.Hostname()) {
			return gen.Gateway{}, http.StatusInternalServerError
		}
		return gen.Gateway{Host: u.Hostname(), Port: listenPort()}, http.StatusOK
	}
	h := strings.TrimSuffix(strings.TrimPrefix(requestHost, "["), "]")
	if host, _, err := net.SplitHostPort(requestHost); err == nil {
		h = host
	}
	if !config.ValidHost(h) {
		return gen.Gateway{}, http.StatusBadRequest
	}
	return gen.Gateway{Host: h, Port: listenPort()}, http.StatusOK
}
