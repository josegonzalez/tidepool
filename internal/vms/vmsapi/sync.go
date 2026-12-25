package vmsapi

import (
	"errors"
	"log/slog"
	"net/http"
	"strconv"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/josegonzalez/tidepool/internal/agentlimit"
	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/enroll"
	"github.com/josegonzalez/tidepool/internal/enroll/enrollapi"
	"github.com/josegonzalez/tidepool/internal/homesync"
	"github.com/josegonzalez/tidepool/internal/pki"
	"github.com/josegonzalez/tidepool/internal/quotas"
	"github.com/josegonzalez/tidepool/internal/server"
	"github.com/josegonzalez/tidepool/internal/vms"
)

// The sync routes' rate, per server (PRD §7.9.5): a burst of syncBurst
// requests and one more each syncEvery. A push of many new files asks
// for a batch of MaxSyncBatch URLs at a time. A presign of listing pages
// only counts against a lighter limit of its own, listBurst and one
// more each listEvery, so a large home's listing doesn't use up the
// rest; the agent waits and retries a 429.
const (
	syncBurst = 120
	syncEvery = 250 * time.Millisecond
	listBurst = 600
	listEvery = 50 * time.Millisecond
	// maxSyncBody bounds a sync request's body: a presign batch.
	maxSyncBody = 64 << 10
)

// SyncOptions configures the sync home routes.
type SyncOptions struct {
	// Service is servers. Required.
	Service *vms.Service
	Clock   clock.Clock
	Logger  *slog.Logger
	// Burst and ListBurst replace syncBurst and listBurst when set, for
	// tests.
	Burst, ListBurst int
}

type syncAPI struct {
	svc   *vms.Service
	clk   clock.Clock
	log   *slog.Logger
	limit *agentlimit.Limits
	lists *agentlimit.Limits
}

// MountSync returns the function that adds the sync home routes to the
// agent listener's router, for server.Options.MountAgent: GET
// /agent/sync, POST /agent/sync/lease, POST /agent/sync/presign and POST
// /agent/sync/report. Their access rules (Agent rules) are in
// internal/auth's route policy, checked by auth.AgentGate.
func MountSync(o SyncOptions) func(chi.Router) {
	burst, lists := syncBurst, listBurst
	if o.Burst > 0 {
		burst = o.Burst
	}
	if o.ListBurst > 0 {
		lists = o.ListBurst
	}
	a := &syncAPI{svc: o.Service, clk: o.Clock, log: o.Logger, limit: agentlimit.New(burst, syncEvery, agentlimit.MaxAgents),
		lists: agentlimit.New(lists, listEvery, agentlimit.MaxAgents)}
	if a.clk == nil {
		a.clk = clock.New()
	}
	if a.log == nil {
		a.log = slog.Default()
	}
	return func(r chi.Router) {
		r.Get("/agent/sync", a.push)
		r.Post("/agent/sync/lease", a.lease)
		r.Post("/agent/sync/presign", a.presign)
		r.Post("/agent/sync/report", a.report)
	}
}

// server is the server whose agent made the request, once it passed the
// rate limit; false when it answered.
func (a *syncAPI) server(w http.ResponseWriter, r *http.Request) (pki.Identity, bool) {
	id, ok := a.identity(w, r)
	return id, ok && a.take(w, a.limit, id)
}

// identity is the server whose agent made the request; false when it
// answered.
func (a *syncAPI) identity(w http.ResponseWriter, r *http.Request) (pki.Identity, bool) {
	w.Header().Set("Cache-Control", "no-store")
	agent, _ := enrollapi.AgentFrom(r.Context())
	if agent.Identity.Kind != pki.KindVM {
		server.WriteError(w, http.StatusForbidden, "not_a_server", "Only servers' agents sync homes.")
		return pki.Identity{}, false
	}
	return agent.Identity, true
}

// replacedAgent answers an agent whose certificate was revoked since its
// request began.
const replacedAgent = "The certificate was revoked: the server has another agent now."

// serialOf is the serial of the certificate the request came with.
func serialOf(r *http.Request) string {
	agent, _ := enrollapi.AgentFrom(r.Context())
	return agent.Serial
}

// take takes a request from limit for id; false when it answered 429.
func (a *syncAPI) take(w http.ResponseWriter, limit *agentlimit.Limits, id pki.Identity) bool {
	if ok, wait := limit.Take(id, a.clk.Now()); !ok {
		w.Header().Set("Retry-After", strconv.Itoa(int((wait+time.Second-1)/time.Second)))
		server.WriteError(w, http.StatusTooManyRequests, "rate_limited", "The agent is syncing too fast.")
		return false
	}
	return true
}

// push answers what a final push needs, for an agent without a plan.
func (a *syncAPI) push(w http.ResponseWriter, r *http.Request) {
	id, ok := a.server(w, r)
	if !ok {
		return
	}
	p, err := a.svc.SyncPushOf(r.Context(), id.ID)
	if err != nil {
		a.writeErr(w, id, err)
		return
	}
	server.WriteJSON(w, http.StatusOK, gen.AgentSyncPush{Uid: p.UID, Gid: p.GID, Sync: syncPlanJSON(p.SyncPlan)})
}

func (a *syncAPI) lease(w http.ResponseWriter, r *http.Request) {
	id, ok := a.server(w, r)
	if !ok {
		return
	}
	var in gen.AgentSyncLeaseRequest
	if !server.DecodeJSON(w, r, maxSyncBody, &in) {
		return
	}
	l, err := a.svc.SyncLeaseOf(r.Context(), id.ID, serialOf(r), in.Take)
	if err != nil {
		a.writeErr(w, id, err)
		return
	}
	server.WriteJSON(w, http.StatusOK, gen.AgentSyncLease{Role: gen.AgentSyncLeaseRole(l.Role), Unpushed: l.Unpushed, Ready: l.Ready})
}

func (a *syncAPI) presign(w http.ResponseWriter, r *http.Request) {
	id, ok := a.identity(w, r)
	if !ok {
		return
	}
	var in gen.AgentSyncPresignRequest
	if !server.DecodeJSON(w, r, maxSyncBody, &in) {
		return
	}
	limit := a.lists
	ops := make([]homesync.Op, len(in.Ops))
	for i, op := range in.Ops {
		ops[i] = homesync.Op{Op: string(op.Op), Key: op.Key, Size: -1, After: deref(op.After)}
		if op.Size != nil {
			ops[i].Size = *op.Size
		}
		if op.HomeBytes != nil {
			ops[i].HomeBytes = *op.HomeBytes
		}
		if op.Op != gen.AgentSyncOpOpLIST {
			limit = a.limit
		}
	}
	if !a.take(w, limit, id) {
		return
	}
	signed, err := a.svc.PresignSync(r.Context(), id.ID, serialOf(r), ops)
	if err != nil {
		a.writeErr(w, id, err)
		return
	}
	out := gen.AgentSyncPresign{Urls: make([]gen.AgentSyncSigned, len(signed))}
	for i, s := range signed {
		out.Urls[i] = gen.AgentSyncSigned{Method: s.Method, Url: s.URL}
		if len(s.Headers) > 0 {
			h := s.Headers
			out.Urls[i].Headers = &h
		}
	}
	server.WriteJSON(w, http.StatusOK, out)
}

func (a *syncAPI) report(w http.ResponseWriter, r *http.Request) {
	id, ok := a.server(w, r)
	if !ok {
		return
	}
	var in gen.AgentSyncReport
	if !server.DecodeJSON(w, r, maxSyncBody, &in) {
		return
	}
	rep := vms.SyncReport{Kind: string(in.Kind), OK: in.Ok, Error: deref(in.Error), Serial: serialOf(r)}
	if in.New != nil {
		rep.Result.New = *in.New
	}
	if in.Files != nil {
		rep.Result.Files = *in.Files
	}
	if in.Bytes != nil {
		rep.Result.Bytes = *in.Bytes
	}
	if in.Warnings != nil {
		rep.Warnings = *in.Warnings
	}
	if err := a.svc.ReportSync(r.Context(), id.ID, rep); err != nil {
		a.writeErr(w, id, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// writeErr answers a sync request's error.
func (a *syncAPI) writeErr(w http.ResponseWriter, id pki.Identity, err error) {
	if le, ok := errors.AsType[*vms.SyncLimitError](err); ok {
		server.WriteError(w, http.StatusConflict, "sync_limit", "Over the sync home's limit: "+le.Message+".")
		return
	}
	if ue, ok := errors.AsType[*vms.SyncUnmeasuredError](err); ok {
		// Not a limit the push is over: the agent waits and asks again.
		w.Header().Set("Retry-After", strconv.Itoa(int((ue.RetryAfter+time.Second-1)/time.Second)))
		server.WriteError(w, http.StatusTooManyRequests, "sync_unmeasured", "The sync home is waiting to be measured: "+ue.Message()+".")
		return
	}
	switch {
	case errors.Is(err, enroll.ErrCertInvalid):
		server.WriteError(w, http.StatusUnauthorized, "invalid_certificate", replacedAgent)
	case errors.Is(err, vms.ErrNotSync):
		server.WriteError(w, http.StatusConflict, "not_sync", "The server's home isn't a sync home.")
	case errors.Is(err, vms.ErrNotLeaseHolder):
		server.WriteError(w, http.StatusConflict, "not_lease_holder",
			"The server doesn't hold the sync home's write lease, or its restore hasn't finished; it doesn't push.")
	case errors.Is(err, vms.ErrNoObjectStorage):
		server.WriteError(w, http.StatusConflict, "no_object_storage", "The control server has no object storage configured.")
	case isInvalid(err), writeQuotaErr(err):
		writeErr(w, err)
	default:
		if !errors.Is(err, vms.ErrNotFound) && !errors.Is(err, vms.ErrState) {
			a.log.Error("vms: a sync request failed", slog.String("vm", id.ID), slog.String("error", err.Error()))
		}
		writeErr(w, err)
	}
}

func isInvalid(err error) bool {
	_, ok := errors.AsType[*vms.InvalidError](err)
	return ok
}

func writeQuotaErr(err error) bool {
	_, ok := errors.AsType[*quotas.ExceededError](err)
	return ok
}

// optionalTime is t, or nil for the zero time.
func optionalTime(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	return &t
}

// SyncJSON is a server's sync state as the API shows it.
func SyncJSON(st vms.SyncStatus) gen.VMSync {
	role := gen.VMSyncRoleNone
	if st.Role != "" {
		role = gen.VMSyncRole(st.Role)
	}
	return gen.VMSync{Role: role, HolderId: optional(st.HolderID), HolderName: optional(st.HolderName),
		LeaseSince: optionalTime(st.LeaseSince), Unpushed: st.Unpushed, RestoredAt: optionalTime(st.RestoredAt),
		PushedAt: optionalTime(st.PushedAt), HomePushedAt: optionalTime(st.HomePushedAt), HomePushedBy: optional(st.HomePushedBy),
		Bytes: st.Bytes, Size: HumanSize(st.Bytes), Error: optional(st.Error), Attention: optional(st.Attention),
		SnapshotBytes: &st.SnapshotBytes, Copy: optional(st.Copy), CopyOf: optional(st.CopyOf)}
}

// HumanSize is n bytes to one decimal in the largest unit it fills, as
// "1.5G", or whole bytes below 1K.
func HumanSize(n int64) string { return config.HumanSize(n) }
