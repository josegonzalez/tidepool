package vmsapi

import (
	"context"
	"net/http"
	"time"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/permissions"
	"github.com/josegonzalez/tidepool/internal/server"
	"github.com/josegonzalez/tidepool/internal/vms"
)

// Pausing (§7.8) and extending (§7.7.2): PUT and DELETE
// /api/vms/{id}/pause and POST /api/vms/{id}/extend, and the timers and
// pause a server's JSON shows.

// TimersJSON is a server's timers as the API shows them.
func TimersJSON(t vms.Timers) (gen.VMTimers, *gen.VMPause) {
	out := gen.VMTimers{IdleAction: gen.VMTimersIdleAction(t.IdleAction), LifetimeAction: gen.VMTimersLifetimeAction(t.LifetimeAction),
		Offline: t.Offline}
	if !t.IdleAt.IsZero() {
		out.IdleAt = &t.IdleAt
	}
	if !t.LifetimeAt.IsZero() {
		out.LifetimeAt = &t.LifetimeAt
	}
	if t.LifetimeExtension > 0 {
		d := config.FormatDuration(t.LifetimeExtension)
		out.LifetimeExtended = &d
	}
	if t.Pause == nil {
		return out, nil
	}
	p := t.Pause
	return out, &gen.VMPause{SetById: p.SetBy, SetBy: p.SetByName, HoldsLifetime: p.HoldsLifetime, Override: p.Override,
		CreatedAt: p.CreatedAt, ExpiresAt: p.ExpiresAt}
}

// withTimers adds the servers' timers and pauses to their JSON; a server
// without timers, terminated or whose template is gone, has neither.
func withTimers(ctx context.Context, svc *vms.Service, vs []vms.VM) ([]gen.VM, error) {
	ts, err := svc.TimersOfAll(ctx, vs)
	if err != nil {
		return nil, err
	}
	out := make([]gen.VM, len(vs))
	for i, v := range vs {
		out[i] = VMJSON(v)
		if ts[i] == (vms.Timers{}) {
			continue
		}
		t, p := TimersJSON(ts[i])
		out[i].Timers, out[i].Pause, out[i].Warning = &t, p, WarningJSON(ts[i].Warning)
	}
	return out, nil
}

// WarningJSON is a server's pending warning as the API shows it, nil for
// none.
func WarningJSON(w *vms.Warning) *gen.VMWarning {
	if w == nil {
		return nil
	}
	out := &gen.VMWarning{Reason: gen.VMWarningReason(w.Reason), At: w.At, WarnedAt: w.WarnedAt}
	if w.Action != "" {
		a := gen.VMWarningAction(w.Action)
		out.Action = &a
	}
	return out
}

// DetailJSON is a server as GET /api/vms/{id} shows it: with its timers
// and its pause, and for its owner and admins its volumes, home and
// sync. Those stay the owner's (§7.17.1): a user the server is shared
// with gets none of them.
func DetailJSON(ctx context.Context, svc *vms.Service, v vms.VM) (gen.VM, error) {
	out, err := withTimers(ctx, svc, []vms.VM{v})
	if err != nil {
		return gen.VM{}, err
	}
	if p := auth.FromContext(ctx); p != nil && !Sees(p, v) {
		return out[0], nil
	}
	if err := withVolumes(ctx, svc, &out[0]); err != nil {
		return gen.VM{}, err
	}
	return out[0], nil
}

// parseDuration reads a duration field of a request, which must be above
// 0 when given.
func parseDuration(field string, s *string) (time.Duration, error) {
	if s == nil {
		return 0, nil
	}
	d, err := config.ParseDuration(*s)
	if err != nil || d <= 0 {
		return 0, &vms.InvalidError{Field: field, Problem: "must be a duration above 0, such as 2h"}
	}
	return d, nil
}

// timerAction answers a pause or an extension with the server and the
// override it made, if any.
func (a *api) timerAction(w http.ResponseWriter, r *http.Request, v vms.VM, ov *vms.Override) {
	out, err := DetailJSON(r.Context(), a.svc, v)
	if err != nil {
		writeErr(w, err)
		return
	}
	res := gen.VMTimerAction{Vm: out, Override: ov != nil}
	if ov != nil {
		limit := ov.Limit()
		res.Limit = &limit
	}
	server.WriteJSON(w, http.StatusOK, res)
}

func (a *api) pause(w http.ResponseWriter, r *http.Request) {
	v, _, err := a.allowed(r, permissions.ServerPause)
	if err != nil {
		writeErr(w, err)
		return
	}
	var body gen.VMPauseRequest
	if r.ContentLength != 0 || r.Header.Get("Content-Type") != "" {
		if !server.DecodeJSON(w, r, MaxBody, &body) {
			return
		}
	}
	p := auth.FromContext(r.Context())
	req := vms.PauseRequest{By: p.User.ID, Admin: p.ActsAsAdmin()}
	if body.ExpiresAt != nil && body.Duration != nil {
		writeErr(w, &vms.InvalidError{Field: "duration", Problem: "can't be given with expires_at"})
		return
	}
	if body.ExpiresAt != nil {
		req.ExpiresAt = *body.ExpiresAt
	}
	if req.Duration, err = parseDuration("duration", body.Duration); err != nil {
		writeErr(w, err)
		return
	}
	v, ov, err := a.svc.Pause(r.Context(), v.ID, req)
	if err != nil {
		writeErr(w, err)
		return
	}
	a.timerAction(w, r, v, ov)
}

func (a *api) unpause(w http.ResponseWriter, r *http.Request) {
	v, _, err := a.allowed(r, permissions.ServerPause)
	if err != nil {
		writeErr(w, err)
		return
	}
	if v, err = a.svc.Unpause(r.Context(), v.ID, auth.FromContext(r.Context()).User.ID); err != nil {
		writeErr(w, err)
		return
	}
	out, err := DetailJSON(r.Context(), a.svc, v)
	if err != nil {
		writeErr(w, err)
		return
	}
	server.WriteJSON(w, http.StatusOK, out)
}

func (a *api) extend(w http.ResponseWriter, r *http.Request) {
	v, err := a.visible(r)
	if err != nil {
		writeErr(w, err)
		return
	}
	var body gen.VMExtendRequest
	if !server.DecodeJSON(w, r, MaxBody, &body) {
		return
	}
	d, err := parseDuration("duration", &body.Duration)
	if err != nil {
		writeErr(w, err)
		return
	}
	p := auth.FromContext(r.Context())
	v, ov, err := a.svc.Extend(r.Context(), v.ID, vms.ExtendRequest{Duration: d, By: p.User.ID, Admin: p.ActsAsAdmin()})
	if err != nil {
		writeErr(w, err)
		return
	}
	a.timerAction(w, r, v, ov)
}
