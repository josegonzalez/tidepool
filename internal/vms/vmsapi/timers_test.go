package vmsapi_test

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/vms"
	"github.com/josegonzalez/tidepool/internal/vms/vmsapi"
)

// running makes a running server for bob and returns its id.
func (h *harness) running() string {
	h.t.Helper()
	id := h.create("bob", `{"template":"go-dev"}`).Vm.Id
	h.RunAll()
	if err := h.Bootstrap(id); err != nil {
		h.t.Fatal(err)
	}
	return id
}

func TestPauseAndResume(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	id := h.running()
	got := h.get("bob", id)
	if got.Timers == nil || got.Timers.IdleAt == nil || got.Timers.LifetimeAt == nil || got.Pause != nil ||
		got.Timers.IdleAction != "stop" || got.Timers.LifetimeAction != "terminate" {
		t.Fatalf("timers = %+v, pause = %+v", got.Timers, got.Pause)
	}
	idle := *got.Timers.IdleAt
	var out gen.VMTimerAction
	h.expect("bob", http.MethodPut, "/api/vms/"+id+"/pause", `{"duration":"2h"}`, http.StatusOK).JSON(t, &out)
	p := out.Vm.Pause
	if out.Override || out.Limit != nil || p == nil || p.SetBy != "bob" || !p.HoldsLifetime ||
		!p.ExpiresAt.Equal(h.Clock.Now().Add(2*time.Hour)) || !out.Vm.Timers.IdleAt.Equal(idle.Add(2*time.Hour)) {
		t.Fatalf("paused = %+v, pause %+v", out, p)
	}
	// The list shows the pause too.
	var page gen.VMPage
	h.expect("bob", http.MethodGet, "/api/vms", "", http.StatusOK).JSON(t, &page)
	if len(page.Items) != 1 || page.Items[0].Pause == nil || page.Items[0].Timers == nil {
		t.Fatalf("list = %+v", page.Items)
	}
	until := h.Clock.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	h.expect("bob", http.MethodPut, "/api/vms/"+id+"/pause", `{"expires_at":"`+until+`"}`, http.StatusOK).JSON(t, &out)
	if !out.Vm.Pause.ExpiresAt.Equal(h.Clock.Now().Add(time.Hour)) {
		t.Errorf("expires at %s", out.Vm.Pause.ExpiresAt)
	}
	var v gen.VM
	h.expect("bob", http.MethodDelete, "/api/vms/"+id+"/pause", "", http.StatusOK).JSON(t, &v)
	if v.Pause != nil || !v.Timers.IdleAt.Equal(idle) {
		t.Errorf("resumed = %+v, idle at %s, want %s", v.Pause, v.Timers.IdleAt, idle)
	}
	if c := code(t, h.expect("bob", http.MethodDelete, "/api/vms/"+id+"/pause", "", http.StatusConflict)); c != "not_paused" {
		t.Errorf("code = %s", c)
	}
	// No body pauses for the template's longest pause.
	h.expect("bob", http.MethodPut, "/api/vms/"+id+"/pause", "", http.StatusOK).JSON(t, &out)
	if !out.Vm.Pause.ExpiresAt.Equal(h.Clock.Now().Add(24 * time.Hour)) {
		t.Errorf("expires at %s, want a day from now", out.Vm.Pause.ExpiresAt)
	}
	// Another developer's server is missing.
	h.expect("bob", http.MethodPut, "/api/vms/nope/pause", "", http.StatusNotFound)
	h.expect("bob", http.MethodDelete, "/api/vms/nope/pause", "", http.StatusNotFound)
	h.expect("bob", http.MethodPost, "/api/vms/nope/extend", `{"duration":"1h"}`, http.StatusNotFound)
}

func TestPauseRefusals(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	id := h.running()
	for _, body := range []string{`{"duration":"25h"}`, `{"duration":"0s"}`, `{"duration":"soon"}`,
		`{"duration":"1h","expires_at":"2030-01-01T00:00:00Z"}`, `{"expires_at":"2020-01-01T00:00:00Z"}`} {
		if c := code(t, h.expect("bob", http.MethodPut, "/api/vms/"+id+"/pause", body, http.StatusBadRequest)); c != "bad_request" {
			t.Errorf("%s: code = %s", body, c)
		}
	}
	h.expect("bob", http.MethodPut, "/api/vms/"+id+"/pause", `{"bogus":1}`, http.StatusBadRequest)
	// An admin passes the longest pause, as an override.
	var out gen.VMTimerAction
	h.expect("ada", http.MethodPut, "/api/vms/"+id+"/pause", `{"duration":"2d"}`, http.StatusOK).JSON(t, &out)
	if !out.Override || out.Limit == nil || *out.Limit != "pause.max=1d" || !out.Vm.Pause.Override {
		t.Errorf("admin pause = %+v", out)
	}
	h.CreateTemplate("locked", `{"provider": "fake", "image": "img", "size": "small", "regions": ["local"],
		"pause": {"allowed": false}, "extend": {"allowed": false}}`)
	locked := h.create("bob", `{"template":"locked"}`).Vm.Id
	if c := code(t, h.expect("bob", http.MethodPut, "/api/vms/"+locked+"/pause", "", http.StatusConflict)); c != "pause_not_allowed" {
		t.Errorf("code = %s", c)
	}
	if c := code(t, h.expect("bob", http.MethodPost, "/api/vms/"+locked+"/extend", `{"duration":"1h"}`, http.StatusConflict)); c != "no_lifetime" {
		t.Errorf("code = %s", c)
	}
	h.RunAll()
	if err := h.Bootstrap(locked); err != nil {
		t.Fatal(err)
	}
	if c := code(t, h.expect("bob", http.MethodPost, "/api/vms/"+locked+"/extend", `{"duration":"1h"}`, http.StatusConflict)); c != "extend_not_allowed" {
		t.Errorf("code = %s", c)
	}
	h.expect("bob", http.MethodDelete, "/api/vms/"+locked, "", http.StatusAccepted)
	if c := code(t, h.expect("bob", http.MethodPut, "/api/vms/"+locked+"/pause", "", http.StatusConflict)); c != "conflict" {
		t.Errorf("code = %s", c)
	}
}

func TestExtendAPI(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	id := h.running()
	life := *h.get("bob", id).Timers.LifetimeAt
	var out gen.VMTimerAction
	h.expect("bob", http.MethodPost, "/api/vms/"+id+"/extend", `{"duration":"3h"}`, http.StatusOK).JSON(t, &out)
	if out.Override || !out.Vm.Timers.LifetimeAt.Equal(life.Add(3*time.Hour)) || out.Vm.Timers.LifetimeExtended == nil ||
		*out.Vm.Timers.LifetimeExtended != "3h" {
		t.Fatalf("extended = %+v", out.Vm.Timers)
	}
	for _, body := range []string{`{"duration":"22h"}`, `{}`, `{"duration":"0s"}`} {
		if c := code(t, h.expect("bob", http.MethodPost, "/api/vms/"+id+"/extend", body, http.StatusBadRequest)); c != "bad_request" {
			t.Errorf("%s: code = %s", body, c)
		}
	}
	h.expect("ada", http.MethodPost, "/api/vms/"+id+"/extend", `{"duration":"22h"}`, http.StatusOK).JSON(t, &out)
	if !out.Override || *out.Limit != "extend.max_total=1d" {
		t.Errorf("admin extend = %+v", out)
	}
}

func TestCreateWithPause(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	out := h.create("bob", `{"template":"go-dev","pause":"3h"}`)
	if out.Vm.Pause == nil || !out.Vm.Pause.ExpiresAt.Equal(h.Clock.Now().Add(3*time.Hour)) {
		t.Fatalf("created %+v", out.Vm.Pause)
	}
	for _, body := range []string{`{"template":"go-dev","pause":"2d"}`, `{"template":"go-dev","pause":"never"}`} {
		var e gen.Error
		h.expect("bob", http.MethodPost, "/api/vms", body, http.StatusBadRequest).JSON(t, &e)
		if e.Error.Details == nil || (*e.Error.Details)["field"] != "pause" {
			t.Errorf("%s: %+v", body, e)
		}
	}
	// An admin's create may pause past the longest pause.
	if out := h.create("ada", `{"template":"go-dev","pause":"2d"}`); out.Vm.Pause == nil || !out.Vm.Pause.Override {
		t.Errorf("admin create = %+v", out.Vm.Pause)
	}
}

func TestTimersJSONOffline(t *testing.T) {
	t.Parallel()
	tm, p := vmsapi.TimersJSON(vms.Timers{IdleAction: "stop", LifetimeAction: "stop", Offline: true})
	if !tm.Offline || tm.IdleAt != nil || tm.LifetimeAt != nil || tm.LifetimeExtended != nil || p != nil {
		t.Errorf("timers = %+v, %+v", tm, p)
	}
}

func TestTimersOfTerminatedWithoutTemplate(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	id := h.running()
	h.expect("bob", http.MethodPut, "/api/vms/"+id+"/pause", `{"duration":"2h"}`, http.StatusOK)
	h.expect("bob", http.MethodDelete, "/api/vms/"+id, "", http.StatusAccepted)
	h.RunAll()
	if err := h.Templates.Delete(h.Ctx, h.Template.ID); err != nil {
		t.Fatal(err)
	}
	if got := h.get("bob", id); got.State != "terminated" || got.Timers != nil || got.Pause != nil {
		t.Fatalf("terminated server = %+v", got)
	}
	var page gen.VMPage
	h.expect("bob", http.MethodGet, "/api/vms?state=terminated", "", http.StatusOK).JSON(t, &page)
	if len(page.Items) != 1 || page.Items[0].Timers != nil {
		t.Fatalf("list = %+v", page.Items)
	}
}

// TestWarningJSON: a server's pending warning (§7.22) is in its JSON and
// on its stream.
func TestWarningJSON(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	id := h.running()
	if got := h.get("bob", id); got.Warning != nil {
		t.Fatalf("a warning before any was sent: %+v", got.Warning)
	}
	next, end := h.openStream("bob", "/api/vms/"+id+"/stream", "")
	// 15 minutes before the idle action, its first warning goes out.
	h.Clock.Advance(45 * time.Minute)
	if err := h.Service.Heartbeat(t.Context(), id, vms.Heartbeat{}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := h.Service.CheckTimers(t.Context()); err != nil {
		t.Fatal(err)
	}
	evs := next(func(ev sseEvent) bool { return ev.typ == vms.StreamWarning })
	ev := evs[len(evs)-1]
	h.v.CheckSchema(t, "VMWarningEvent", []byte(ev.data))
	var we gen.VMWarningEvent
	if err := json.Unmarshal([]byte(ev.data), &we); err != nil {
		t.Fatal(err)
	}
	at := h.Clock.Now().Add(15 * time.Minute)
	if we.Warning == nil || we.Warning.Reason != gen.VMWarningReasonIdle || !we.Warning.At.Equal(at) {
		t.Fatalf("event = %+v", we.Warning)
	}
	end()
	got := h.get("bob", id)
	w := got.Warning
	if w == nil || w.Reason != gen.VMWarningReasonIdle || w.Action == nil || *w.Action != gen.VMWarningActionStop ||
		!w.At.Equal(at) || !w.WarnedAt.Equal(h.Clock.Now()) || !got.Timers.IdleAt.Equal(at) {
		t.Fatalf("warning = %+v, timers = %+v", w, got.Timers)
	}
	if pw := vmsapi.WarningJSON(&vms.Warning{Reason: vms.ReasonPause, At: at}); pw.Action != nil || pw.Reason != gen.VMWarningReasonPause {
		t.Errorf("pause warning = %+v", pw)
	}
}
