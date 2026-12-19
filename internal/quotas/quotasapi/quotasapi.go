// Package quotasapi serves quotas (PRD §7.21, §13.8): a user's own
// quotas and use under /api/me/quotas, and for admins the defaults, the
// settings for users and groups, every user's use and each template's
// cost under /api/admin/quotas. Request bodies are JSON (415 otherwise)
// and capped in size; the service records every write in the audit log.
package quotasapi

import (
	"errors"
	"math"
	"net/http"

	"github.com/go-chi/chi/v5"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/quotas"
	"github.com/josegonzalez/tidepool/internal/server"
)

// MaxBody caps the request bodies.
const MaxBody = 4 << 10

// Options configures the routes.
type Options struct {
	// Service is quotas. Required.
	Service *quotas.Service
}

type api struct{ svc *quotas.Service }

// Mount returns the function that adds the routes to a router, for
// server.Options.Mount. The routes rely on auth.Service.Middleware for
// sign-in.
func Mount(o Options) func(chi.Router) {
	a := &api{svc: o.Service}
	return func(r chi.Router) {
		r.Get("/api/me/quotas", a.mine)
		r.Group(func(r chi.Router) {
			r.Use(auth.RequireAdmin)
			r.Get("/api/admin/quotas", a.overview)
			r.Put("/api/admin/quotas/{kind}/{id}/{quota}", a.set)
			r.Delete("/api/admin/quotas/{kind}/{id}/{quota}", a.unset)
		})
	}
}

// writeErr answers err with its status and code.
func writeErr(w http.ResponseWriter, err error) {
	if ie, ok := errors.AsType[*quotas.InvalidError](err); ok {
		server.WriteJSON(w, http.StatusBadRequest, gen.Error{Error: gen.ErrorBody{Code: "bad_request",
			Message: "The " + ie.Field + " is not valid: " + ie.Problem + ".", Details: &map[string]any{"field": ie.Field}}})
		return
	}
	if errors.Is(err, quotas.ErrNotFound) {
		server.WriteError(w, http.StatusNotFound, "not_found", "No such object.")
		return
	}
	server.WriteError(w, http.StatusInternalServerError, "internal_error", "The server failed; the request ID names it in the server log.")
}

// round2 rounds f to 2 decimals.
func round2(f float64) float64 { return math.Round(f*100) / 100 }

// QuotaJSON is a quota in effect as the API shows it, with its use when
// withUse is set.
func QuotaJSON(q quotas.Quota, u quotas.Usage, withUse bool) gen.QuotaInEffect {
	out := gen.QuotaInEffect{Quota: gen.QuotaName(q.Name), Limit: q.LimitText(), Unlimited: q.IsUnlimited(),
		Source: gen.QuotaInEffectSource(q.Source), Enforced: q.Name.Enforced()}
	if q.Action != "" {
		a := gen.QuotaAction(q.Action)
		out.Action = &a
	}
	if q.Group != "" {
		out.Group = &q.Group
	}
	if withUse {
		used := round2(u.Of(q.Name))
		out.Used = &used
	}
	return out
}

// StatusJSON is a user's quotas and use as the API shows them.
func StatusJSON(st quotas.Status) gen.QuotaStatus {
	out := gen.QuotaStatus{UserId: st.UserID, Username: st.Username, Period: st.Period, WarnAt: st.WarnAt,
		Quotas: make([]gen.QuotaInEffect, len(st.Quotas)), CostCents: round2(st.Usage.CostCents), CostKnown: st.Usage.CostKnown}
	for i, q := range st.Quotas {
		out.Quotas[i] = QuotaJSON(q, st.Usage, true)
	}
	return out
}

// OverrideJSON is a setting as the API shows it.
func OverrideJSON(o quotas.Override) gen.QuotaOverride {
	out := gen.QuotaOverride{SubjectKind: gen.QuotaOverrideSubjectKind(o.SubjectKind), SubjectId: o.SubjectID,
		Subject: o.SubjectName, Quota: gen.QuotaName(o.Quota), Limit: quotas.FormatLimit(o.Quota, o.Limit),
		Unlimited: o.Limit == quotas.Unlimited, UpdatedAt: o.UpdatedAt}
	if o.Action != "" {
		a := gen.QuotaAction(o.Action)
		out.Action = &a
	}
	return out
}

func (a *api) mine(w http.ResponseWriter, r *http.Request) {
	p := auth.FromContext(r.Context())
	st, err := a.svc.Status(r.Context(), p.User.ID)
	if err != nil {
		writeErr(w, err)
		return
	}
	server.WriteJSON(w, http.StatusOK, StatusJSON(st))
}

func (a *api) overview(w http.ResponseWriter, r *http.Request) {
	ov, err := a.svc.Overview(r.Context())
	if err != nil {
		writeErr(w, err)
		return
	}
	out := gen.QuotaOverview{Period: ov.Period, WarnAt: ov.WarnAt, Defaults: make([]gen.QuotaInEffect, len(ov.Defaults)),
		Overrides: make([]gen.QuotaOverride, len(ov.Overrides)), Users: make([]gen.QuotaStatus, len(ov.Users)),
		Templates: make([]gen.TemplateCost, len(ov.Templates))}
	for i, q := range ov.Defaults {
		out.Defaults[i] = QuotaJSON(q, quotas.Usage{}, false)
	}
	for i, o := range ov.Overrides {
		out.Overrides[i] = OverrideJSON(o)
	}
	for i, st := range ov.Users {
		out.Users[i] = StatusJSON(st)
	}
	for i, t := range ov.Templates {
		out.Templates[i] = gen.TemplateCost{TemplateId: t.TemplateID, Template: t.TemplateName, Hours: round2(t.Hours),
			CostCents: round2(t.CostCents), CostKnown: t.CostKnown}
	}
	server.WriteJSON(w, http.StatusOK, out)
}

// subject returns the route's user or group id, resolving a name.
func (a *api) subject(r *http.Request) (string, string, error) {
	kind := chi.URLParam(r, "kind")
	if kind != quotas.SubjectUser && kind != quotas.SubjectGroup {
		return "", "", &quotas.InvalidError{Field: "kind", Problem: "must be user or group"}
	}
	id, _, err := a.svc.ResolveSubject(r.Context(), kind, chi.URLParam(r, "id"))
	return kind, id, err
}

func (a *api) set(w http.ResponseWriter, r *http.Request) {
	var body gen.QuotaSettingInput
	if !server.DecodeJSON(w, r, MaxBody, &body) {
		return
	}
	kind, id, err := a.subject(r)
	if err != nil {
		writeErr(w, err)
		return
	}
	action := ""
	if body.Action != nil {
		action = string(*body.Action)
	}
	o, err := a.svc.Set(r.Context(), kind, id, quotas.Name(chi.URLParam(r, "quota")), body.Limit, action)
	if err != nil {
		writeErr(w, err)
		return
	}
	server.WriteJSON(w, http.StatusOK, OverrideJSON(o))
}

func (a *api) unset(w http.ResponseWriter, r *http.Request) {
	kind, id, err := a.subject(r)
	if err != nil {
		writeErr(w, err)
		return
	}
	if err := a.svc.Unset(r.Context(), kind, id, quotas.Name(chi.URLParam(r, "quota"))); err != nil {
		writeErr(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
