// Package providersapi serves providers to admins (PRD §7.3, §13.8):
// GET /api/admin/providers and /api/admin/providers/{name}, each
// provider with its health (§7.3.4). Providers are declared in the
// configuration file, so the routes only read; a provider's environment,
// where its credentials are, is never shown.
package providersapi

import (
	"errors"
	"net/http"

	"github.com/go-chi/chi/v5"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/providers"
	"github.com/josegonzalez/tidepool/internal/server"
)

// Options configures the routes.
type Options struct {
	// Service is providers. Required.
	Service *providers.Service
}

// Mount returns the function that adds the routes to a router, for
// server.Options.Mount. The routes rely on auth.Service.Middleware for
// sign-in.
func Mount(o Options) func(chi.Router) {
	return func(r chi.Router) {
		r.Group(func(r chi.Router) {
			r.Use(auth.RequireAdmin)
			r.Get("/api/admin/providers", func(w http.ResponseWriter, _ *http.Request) {
				list := o.Service.List()
				out := gen.ProviderList{Items: make([]gen.Provider, len(list))}
				for i, in := range list {
					out.Items[i] = toAPI(in)
				}
				server.WriteJSON(w, http.StatusOK, out)
			})
			r.Get("/api/admin/providers/{name}", func(w http.ResponseWriter, r *http.Request) {
				in, err := o.Service.Get(chi.URLParam(r, "name"))
				if errors.Is(err, providers.ErrUnknownProvider) {
					server.WriteError(w, http.StatusNotFound, "not_found", "No such object.")
					return
				}
				server.WriteJSON(w, http.StatusOK, toAPI(in))
			})
		})
	}
}

func toAPI(in providers.Info) gen.Provider {
	out := gen.Provider{
		Name:             in.Name,
		Type:             gen.ProviderType(in.Type),
		Source:           gen.ProviderSource(in.Source),
		Health:           gen.ProviderHealth(in.Health),
		Script:           gen.ProviderScript{Path: in.Script.Path, Timeout: config.FormatDuration(in.Script.Timeout.Std())},
		UnsupportedModes: make([]string, len(in.Unsupported)),
	}
	if !in.HealthSince.IsZero() {
		since := in.HealthSince
		out.HealthSince = &since
	}
	if in.LastError != "" {
		msg := in.LastError
		out.LastError = &msg
	}
	for i, m := range in.Unsupported {
		out.UnsupportedModes[i] = string(m)
	}
	return out
}
