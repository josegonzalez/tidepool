package vmsapi_test

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/events"
	"github.com/josegonzalez/tidepool/internal/vms"
)

// sseEvent is one event read from a stream.
type sseEvent struct {
	id, typ, data string
}

// openStream opens target as user on a real server, resuming after
// last, and returns a func that reads events until stop says so, and one that
// ends the stream by closing the hub, then checks the whole response
// against the spec.
func (h *harness) openStream(user, target, last string) (next func(stop func(sseEvent) bool) []sseEvent, end func()) {
	h.t.Helper()
	srv := httptest.NewServer(h.h)
	h.t.Cleanup(srv.Close)
	req, _ := http.NewRequestWithContext(h.t.Context(), http.MethodGet, srv.URL+target, nil)
	req.Header.Set("X-Test-User", user)
	if last != "" {
		req.Header.Set("Last-Event-ID", last)
	}
	resp, err := srv.Client().Do(req)
	if err != nil {
		h.t.Fatal(err)
	}
	h.t.Cleanup(func() { _ = resp.Body.Close() })
	if resp.StatusCode != http.StatusOK {
		h.t.Fatalf("GET %s = %d", target, resp.StatusCode)
	}
	r := bufio.NewReader(resp.Body)
	var body strings.Builder
	// Up to the open comment, so the stream is subscribed before the
	// caller acts.
	for !strings.HasSuffix(body.String(), ": open\n") {
		line, err := r.ReadString('\n')
		if err != nil {
			h.t.Fatal(err)
		}
		body.WriteString(line)
	}
	next = func(stop func(sseEvent) bool) []sseEvent {
		h.t.Helper()
		var out []sseEvent
		ev := sseEvent{}
		for len(out) == 0 || !stop(out[len(out)-1]) {
			line, err := r.ReadString('\n')
			if err != nil {
				h.t.Fatalf("reading the stream after %q: %v", body.String(), err)
			}
			body.WriteString(line)
			switch {
			case strings.HasPrefix(line, "id: "):
				ev.id = strings.TrimSpace(strings.TrimPrefix(line, "id: "))
			case strings.HasPrefix(line, "event: "):
				ev.typ = strings.TrimSpace(strings.TrimPrefix(line, "event: "))
			case strings.HasPrefix(line, "data: "):
				ev.data = strings.TrimSpace(strings.TrimPrefix(line, "data: "))
			case line == "\n" && ev.typ != "":
				out = append(out, ev)
				ev = sseEvent{}
			}
		}
		return out
	}
	end = func() {
		h.t.Helper()
		h.Service.Hub().Close()
		rest, _ := io.ReadAll(r)
		body.Write(rest)
		h.v.Check(h.t, req, resp.StatusCode, resp.Header, []byte(body.String()))
	}
	return next, end
}

func TestStreamCarriesStateAndProgress(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	created := h.create("bob", `{"name":"brave-otter"}`)
	id := created.Vm.Id
	h.create("bob", `{"name":"other"}`)
	next, end := h.openStream("bob", "/api/vms/"+id+"/stream", "")
	h.RunAll()
	p, err := h.Service.Plan(t.Context(), id, h.AgentSerial(id))
	if err != nil {
		t.Fatal(err)
	}
	if err := h.Service.ReportStep(t.Context(), id, vms.StepReport{Run: p.Run, Step: vms.StepSSHD, Status: vms.StatusSucceeded}); err != nil {
		t.Fatal(err)
	}
	if err := h.Bootstrap(id); err != nil {
		t.Fatal(err)
	}
	// provisioning: its line and the server, then the instance's line,
	// bootstrapping, the bootstrap's lines and running; the other
	// server's events don't come.
	evs := next(func(ev sseEvent) bool {
		return ev.typ == vms.StreamState && strings.Contains(ev.data, `"state":"running"`)
	})
	var states, lines []string
	for _, ev := range evs {
		switch ev.typ {
		case vms.StreamState:
			h.v.CheckSchema(t, "VM", []byte(ev.data))
			var v gen.VM
			if err := json.Unmarshal([]byte(ev.data), &v); err != nil {
				t.Fatal(err)
			}
			if v.Id != id {
				t.Errorf("a state of %s", v.Id)
			}
			states = append(states, string(v.State))
		case vms.StreamProgress:
			h.v.CheckSchema(t, "VMEvent", []byte(ev.data))
			var e gen.VMEvent
			if err := json.Unmarshal([]byte(ev.data), &e); err != nil {
				t.Fatal(err)
			}
			lines = append(lines, e.Detail)
		default:
			t.Errorf("event %+v", ev)
		}
	}
	if strings.Join(states, ",") != "provisioning,bootstrapping,running" {
		t.Errorf("states = %v", states)
	}
	var stored gen.VMEventList
	h.expect("bob", http.MethodGet, "/api/vms/"+id+"/events", "", http.StatusOK).JSON(t, &stored)
	var want []string
	for _, e := range stored.Items[1:] {
		want = append(want, e.Detail)
	}
	if strings.Join(lines, "|") != strings.Join(want, "|") {
		t.Errorf("lines = %q, stored %q", lines, want)
	}
	end()
}

func TestStreamCarriesSessionChanges(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	id := h.create("bob", `{"name":"brave-otter"}`).Vm.Id
	other := h.create("bob", `{"name":"other"}`).Vm.Id
	next, end := h.openStream("bob", "/api/vms/"+id+"/stream", "")
	// Another server's change doesn't come, nor anything else on the hub
	// that isn't the server's.
	h.Service.SessionsChanged(other)
	h.Service.Hub().Publish(vms.StreamSessions, "not a sessions event")
	h.Service.SessionsChanged(id)
	evs := next(func(ev sseEvent) bool { return ev.typ == vms.StreamSessions })
	if len(evs) != 1 || evs[0].data != "{}" {
		t.Errorf("events %+v", evs)
	}
	end()
}

func TestStreamResumes(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	id := h.create("bob", `{"name":"brave-otter"}`).Vm.Id
	cursor := h.Service.Hub().Cursor()
	h.RunAll()
	// Resuming after the cursor replays what came since.
	next, end := h.openStream("bob", "/api/vms/"+id+"/stream", cursor)
	evs := next(func(sseEvent) bool { return true })
	if evs[0].typ != vms.StreamProgress || !strings.Contains(evs[0].data, "provisioning") {
		t.Errorf("first replayed = %+v", evs[0])
	}
	end()
}

func TestStreamReset(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	id := h.create("bob", `{"name":"brave-otter"}`).Vm.Id
	srv := httptest.NewServer(h.h)
	defer srv.Close()
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL+"/api/vms/"+id+"/stream", nil)
	req.Header.Set("X-Test-User", "bob")
	req.Header.Set("Last-Event-ID", "OLD00000-5")
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	r := bufio.NewReader(resp.Body)
	var body strings.Builder
	for !strings.Contains(body.String(), "data: {}\n\n") {
		line, err := r.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		body.WriteString(line)
	}
	if !strings.Contains(body.String(), "event: "+events.ResetEvent+"\n") {
		t.Errorf("stream = %q", body.String())
	}
	h.Service.Hub().Close()
	rest, _ := io.ReadAll(r)
	body.Write(rest)
	h.v.Check(t, req, resp.StatusCode, resp.Header, []byte(body.String()))
}

func TestStreamAccess(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	adas := h.create("ada", `{"name":"adas"}`).Vm.Id
	bobs := h.create("bob", `{"name":"bobs"}`).Vm.Id
	for _, tc := range []struct {
		name    string
		user    string
		id      string
		headers []string
	}{
		{"another user's", "bob", adas, nil},
		{"unknown", "ada", "nope", nil},
		{"a token for other servers", "bob", bobs, []string{"X-Test-Servers", adas}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resp := h.expect(tc.user, http.MethodGet, "/api/vms/"+tc.id+"/stream", "", http.StatusNotFound, tc.headers...)
			if code(t, resp) != "not_found" {
				t.Errorf("code = %s", code(t, resp))
			}
		})
	}
	// An admin sees everyone's, and HEAD gets the headers alone.
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodHead, "/api/vms/"+bobs+"/stream", nil)
	req.Header.Set("X-Test-User", "ada")
	h.h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "text/event-stream" || rec.Body.Len() != 0 {
		t.Errorf("HEAD = %d %q", rec.Code, rec.Body)
	}
}

func TestStreamLimits(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	id := h.create("bob", `{"name":"brave-otter"}`).Vm.Id
	// The caller's streams count with their others on the hub: fill
	// bob's share, and the next is refused.
	srv := httptest.NewServer(h.h)
	defer srv.Close()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	for range events.DefaultMaxStreamsPerKey {
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/api/vms/"+id+"/stream", nil)
		req.Header.Set("X-Test-User", "bob")
		resp, err := srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("stream = %d", resp.StatusCode)
		}
	}
	resp := h.expect("bob", http.MethodGet, "/api/vms/"+id+"/stream", "", http.StatusTooManyRequests)
	if code(t, resp) != events.CodeTooManyStreams || resp.Header.Get("Retry-After") == "" {
		t.Errorf("over the cap = %s", resp.Body)
	}
	// A server shutting down refuses streams.
	h.Service.Hub().Close()
	resp = h.expect("ada", http.MethodGet, "/api/vms/"+id+"/stream", "", http.StatusServiceUnavailable)
	if code(t, resp) != events.CodeUnavailable {
		t.Errorf("shutting down = %s", resp.Body)
	}
}
