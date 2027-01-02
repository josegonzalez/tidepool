// Package reconcileapi serves the needs attention list to admins (PRD
// §7.1.4, §7.34.3, §13.8) under /api/admin/needs-attention: the drift
// reconciliation found, each provider's last check, reconciling now,
// and the actions that resolve an item (adopt, destroy, remove and
// relink). Request bodies are JSON (415 otherwise) and capped in size;
// every write is recorded in the audit log by the services.
package reconcileapi

import (
	"errors"
	"net/http"

	"github.com/go-chi/chi/v5"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/hostkeys"
	"github.com/josegonzalez/tidepool/internal/hostkeys/hostkeysapi"
	"github.com/josegonzalez/tidepool/internal/hosts"
	"github.com/josegonzalez/tidepool/internal/hosts/hostsapi"
	"github.com/josegonzalez/tidepool/internal/jobs"
	"github.com/josegonzalez/tidepool/internal/reconcile"
	"github.com/josegonzalez/tidepool/internal/server"
	"github.com/josegonzalez/tidepool/internal/vms"
	"github.com/josegonzalez/tidepool/internal/vms/vmsapi"
)

// MaxBody caps the request bodies.
const MaxBody = 16 << 10

// Options configures the routes.
type Options struct {
	// Service is reconciliation. Required.
	Service *reconcile.Service
	// HostKeys lists the SSH host keys that wait for a decision
	// (§7.11.7). Required.
	HostKeys *hostkeys.Service
	// Hosts lists the break-glass grants that wait for a review
	// (§7.35.7). Required.
	Hosts *hosts.Service
}

type api struct {
	svc   *reconcile.Service
	keys  *hostkeys.Service
	hosts *hosts.Service
}

// Mount returns the function that adds the routes to a router, for
// server.Options.Mount. The routes rely on auth.Service.Middleware for
// sign-in.
func Mount(o Options) func(chi.Router) {
	a := &api{svc: o.Service, keys: o.HostKeys, hosts: o.Hosts}
	return func(r chi.Router) {
		r.Group(func(r chi.Router) {
			r.Use(auth.RequireAdmin)
			r.Get("/api/admin/needs-attention", a.list)
			r.Post("/api/admin/needs-attention/check", a.check)
			r.Post("/api/admin/needs-attention/{id}/adopt", a.adopt)
			r.Post("/api/admin/needs-attention/{id}/destroy", a.destroy)
			r.Post("/api/admin/needs-attention/{id}/remove", a.remove)
			r.Post("/api/admin/needs-attention/{id}/relink", a.relink)
			r.Post("/api/admin/needs-attention/jobs/{id}/retry", a.retry)
		})
	}
}

// writeErr answers err with its status and code.
func writeErr(w http.ResponseWriter, err error) {
	if ie, ok := errors.AsType[*vms.InvalidError](err); ok {
		server.WriteJSON(w, http.StatusBadRequest, gen.Error{Error: gen.ErrorBody{Code: "bad_request",
			Message: "The " + ie.Field + " is not valid: " + ie.Problem + ".", Details: &map[string]any{"field": ie.Field}}})
		return
	}
	switch {
	case errors.Is(err, reconcile.ErrNotFound), errors.Is(err, vms.ErrNotFound):
		server.WriteError(w, http.StatusNotFound, "not_found", "No such object.")
	case errors.Is(err, reconcile.ErrNotStuck):
		server.WriteError(w, http.StatusConflict, "conflict", "The job isn't a stuck cleanup, or is running.")
	case errors.Is(err, reconcile.ErrKind):
		server.WriteError(w, http.StatusConflict, "conflict", "That action doesn't resolve this kind of item.")
	case errors.Is(err, reconcile.ErrBusy):
		server.WriteError(w, http.StatusConflict, "conflict", "The instance is being destroyed.")
	case errors.Is(err, reconcile.ErrNoInstance):
		server.WriteError(w, http.StatusConflict, "conflict", "The instance has no id to destroy it by; it leaves the list once the provider lists it with one.")
	case errors.Is(err, reconcile.ErrProviderGone):
		server.WriteError(w, http.StatusConflict, "conflict", "The instance's provider was deleted, so Tidepool can't destroy it. Look for it at the provider.")
	case errors.Is(err, reconcile.ErrRecorded):
		server.WriteError(w, http.StatusConflict, "conflict", "A server records the instance now.")
	case errors.Is(err, vms.ErrLabelled):
		server.WriteError(w, http.StatusConflict, "conflict", "The instance is labelled for another server that isn't terminated.")
	case errors.Is(err, vms.ErrJobRunning):
		server.WriteError(w, http.StatusConflict, "conflict", "A job is running for the server; try again once it is done.")
	case errors.Is(err, vms.ErrState):
		server.WriteError(w, http.StatusConflict, "conflict", "The server or instance has changed since the check; reconcile again.")
	case errors.Is(err, vms.ErrNameTaken):
		server.WriteError(w, http.StatusConflict, "name_taken", "The owner already has a server with that name.")
	default:
		server.WriteError(w, http.StatusInternalServerError, "internal_error", "The server failed; the request ID names it in the server log.")
	}
}

func optional(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// ItemJSON is an item as the API shows it.
func ItemJSON(it reconcile.Item) gen.NeedsAttentionItem {
	out := gen.NeedsAttentionItem{Id: it.ID, Kind: gen.NeedsAttentionKind(it.Kind), ProviderId: it.ProviderID,
		Provider: it.ProviderName, InstanceId: it.InstanceID, Labels: it.Labels, VmId: optional(it.VMID),
		FirstSeenAt: it.FirstSeen, LastSeenAt: it.LastSeen}
	if it.InstanceState != "" {
		st := gen.NeedsAttentionItemInstanceState(it.InstanceState)
		out.InstanceState = &st
	}
	if it.VM != nil {
		v := vmsapi.VMJSON(*it.VM)
		out.Vm = &v
	}
	if it.Destroy != nil {
		out.Destroy = &gen.NeedsAttentionDestroy{JobId: it.Destroy.ID, State: gen.NeedsAttentionDestroyState(it.Destroy.State),
			Error: optional(it.Destroy.Error)}
	}
	return out
}

func (a *api) list(w http.ResponseWriter, r *http.Request) {
	items, checks, err := a.svc.List(r.Context())
	if err != nil {
		writeErr(w, err)
		return
	}
	total, err := a.svc.Count(r.Context())
	if err != nil {
		writeErr(w, err)
		return
	}
	out := gen.NeedsAttentionList{Items: make([]gen.NeedsAttentionItem, len(items)), Total: total,
		Checks: make([]gen.NeedsAttentionCheck, len(checks))}
	for i, it := range items {
		out.Items[i] = ItemJSON(it)
	}
	for i, c := range checks {
		out.Checks[i] = gen.NeedsAttentionCheck{ProviderId: c.ProviderID, Provider: c.ProviderName, CheckedAt: c.CheckedAt,
			Error: optional(c.Error), Unsupported: c.Unsupported}
	}
	waiting, keysTotal, err := a.keys.Attention(r.Context())
	if err != nil {
		writeErr(w, err)
		return
	}
	out.HostKeys, out.HostKeysTotal = []gen.NeedsAttentionHostKey{}, keysTotal
	for _, w := range waiting {
		out.HostKeys = append(out.HostKeys, hostkeysapi.WaitingJSON(w)...)
	}
	reviews, reviewsTotal, err := a.hosts.Reviews(r.Context(), true)
	if err != nil {
		writeErr(w, err)
		return
	}
	out.BreakglassReviews, out.BreakglassReviewsTotal = hostsapi.ReviewsJSON(reviews), reviewsTotal
	stuck, err := a.svc.StuckJobs(r.Context())
	if err != nil {
		writeErr(w, err)
		return
	}
	out.StuckJobs = make([]gen.NeedsAttentionStuckJob, len(stuck))
	for i, sj := range stuck {
		out.StuckJobs[i] = StuckJSON(sj)
	}
	out.DegradedProviders = append([]string{}, a.svc.DegradedProviders()...)
	exhausted, failing, err := a.svc.PoolProblems(r.Context())
	if err != nil {
		writeErr(w, err)
		return
	}
	out.PoolBudgetExhausted = exhausted
	out.FailingPools = vmsapi.PoolListJSON(vms.PoolsOverview{Pools: failing}).Items
	held, err := a.svc.HeldServers(r.Context())
	if err != nil {
		writeErr(w, err)
		return
	}
	out.HeldServers = make([]gen.NeedsAttentionHeldServer, len(held))
	for i, h := range held {
		out.HeldServers[i] = gen.NeedsAttentionHeldServer{Vm: vmsapi.VMJSON(h.VM), Reason: gen.NeedsAttentionHeldServerReason(h.Reason),
			HeldSince: h.Since}
	}
	failingSecrets, err := a.svc.FailingSecrets(r.Context())
	if err != nil {
		writeErr(w, err)
		return
	}
	out.FailingSecrets = make([]gen.NeedsAttentionFailingSecrets, len(failingSecrets))
	for i, v := range failingSecrets {
		out.FailingSecrets[i] = gen.NeedsAttentionFailingSecrets{Vm: vmsapi.VMJSON(v), Refresh: vmsapi.SecretsHealthJSON(v.Secrets)}
	}
	server.WriteJSON(w, http.StatusOK, out)
}

func (a *api) check(w http.ResponseWriter, r *http.Request) {
	job, err := a.svc.CheckNow(r.Context())
	if err != nil {
		writeErr(w, err)
		return
	}
	server.WriteJSON(w, http.StatusAccepted, gen.JobAccepted{JobId: job.ID})
}

// StuckJSON is a stuck cleanup job as the API shows it.
func StuckJSON(sj reconcile.StuckJob) gen.NeedsAttentionStuckJob {
	j := sj.Job
	out := gen.NeedsAttentionStuckJob{Id: j.ID, Kind: j.Kind, State: gen.NeedsAttentionStuckJobState(j.State), Attempts: j.Attempts,
		Error: optional(j.Error), HeldBy: optional(j.HeldBy), CreatedAt: j.CreatedAt, VmId: optional(j.VMID),
		InstanceId: optional(sj.InstanceID), Provider: optional(sj.ProviderName)}
	if j.State == jobs.StatePending {
		out.NextRunAt = &j.RunAt
	}
	if !j.StuckAt.IsZero() {
		out.StuckAt = &j.StuckAt
	}
	if sj.VM != nil {
		v := vmsapi.VMJSON(*sj.VM)
		out.Vm = &v
	}
	return out
}

func (a *api) retry(w http.ResponseWriter, r *http.Request) {
	if err := a.svc.RetryStuck(r.Context(), chi.URLParam(r, "id")); err != nil {
		writeErr(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *api) adopt(w http.ResponseWriter, r *http.Request) {
	var body gen.NeedsAttentionAdopt
	if !server.DecodeJSON(w, r, MaxBody, &body) {
		return
	}
	in := reconcile.AdoptInput{Owner: body.Owner, Template: body.Template, Name: body.Name}
	if body.Region != nil {
		in.Region = *body.Region
	}
	v, err := a.svc.Adopt(r.Context(), chi.URLParam(r, "id"), in)
	if err != nil {
		writeErr(w, err)
		return
	}
	server.WriteJSON(w, http.StatusCreated, vmsapi.VMJSON(v))
}

func (a *api) destroy(w http.ResponseWriter, r *http.Request) {
	job, err := a.svc.Destroy(r.Context(), chi.URLParam(r, "id"))
	if err != nil {
		writeErr(w, err)
		return
	}
	server.WriteJSON(w, http.StatusAccepted, gen.JobAccepted{JobId: job.ID})
}

func (a *api) remove(w http.ResponseWriter, r *http.Request) {
	v, err := a.svc.Remove(r.Context(), chi.URLParam(r, "id"))
	if err != nil {
		writeErr(w, err)
		return
	}
	server.WriteJSON(w, http.StatusOK, vmsapi.VMJSON(v))
}

func (a *api) relink(w http.ResponseWriter, r *http.Request) {
	var body gen.NeedsAttentionRelink
	if !server.DecodeJSON(w, r, MaxBody, &body) {
		return
	}
	v, err := a.svc.Relink(r.Context(), chi.URLParam(r, "id"), body.InstanceId)
	if err != nil {
		writeErr(w, err)
		return
	}
	server.WriteJSON(w, http.StatusOK, vmsapi.VMJSON(v))
}
