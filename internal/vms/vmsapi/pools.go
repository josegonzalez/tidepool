package vmsapi

import (
	"errors"
	"math"
	"net/http"

	"github.com/go-chi/chi/v5"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/server"
	"github.com/josegonzalez/tidepool/internal/vms"
)

// MountPools returns the function that adds the warm pools' admin routes
// (PRD §7.5, §13.8) to a router: GET /api/admin/pools and GET
// /api/admin/pools/{template}/servers, for admins only.
func MountPools(svc *vms.Service) func(chi.Router) {
	return func(r chi.Router) {
		r.Group(func(r chi.Router) {
			r.Use(auth.RequireAdmin)
			r.Get("/api/admin/pools", func(w http.ResponseWriter, r *http.Request) {
				ov, err := svc.Pools(r.Context())
				if err != nil {
					writeErr(w, err)
					return
				}
				server.WriteJSON(w, http.StatusOK, PoolListJSON(ov))
			})
			r.Get("/api/admin/pools/{template}/servers", func(w http.ResponseWriter, r *http.Request) {
				list, err := svc.PoolServers(r.Context(), chi.URLParam(r, "template"))
				if errors.Is(err, vms.ErrNotFound) {
					server.WriteError(w, http.StatusNotFound, "not_found", "No such template.")
					return
				}
				if err != nil {
					writeErr(w, err)
					return
				}
				out := gen.PoolServerList{Items: make([]gen.VM, len(list))}
				for i, v := range list {
					out.Items[i] = VMJSON(v)
				}
				server.WriteJSON(w, http.StatusOK, out)
			})
		})
	}
}

func cents2(f float64) float64 { return math.Round(f*100) / 100 }

// PoolListJSON is the pools and the budget as the API shows them.
func PoolListJSON(ov vms.PoolsOverview) gen.PoolList {
	out := gen.PoolList{Items: make([]gen.Pool, len(ov.Pools)), SpendCents: cents2(ov.SpendCents), SpendKnown: ov.SpendKnown,
		Exhausted: ov.Exhausted}
	if ov.HasBudget {
		b := ov.BudgetCents
		out.BudgetCents = &b
	}
	for i, p := range ov.Pools {
		j := gen.Pool{TemplateId: p.TemplateID, Template: p.TemplateName, TemplateVersion: p.Version, Mode: gen.PoolMode(p.Mode),
			Region: p.Region, TimeZone: p.TimeZone, Target: p.Target, Peak: p.Peak, MaxAge: config.FormatDuration(p.MaxAge),
			Ready: p.Ready, Booting: p.Booting, Failures: p.Failures, Failing: p.Failing, LastError: optional(p.LastError),
			Problem:    optional(p.Problem),
			SpendCents: cents2(p.SpendCents)}
		if !p.Oldest.IsZero() {
			t := p.Oldest
			j.OldestReadyAt = &t
		}
		if !p.FailedAt.IsZero() {
			t := p.FailedAt
			j.FailedAt = &t
		}
		out.Items[i] = j
	}
	return out
}
