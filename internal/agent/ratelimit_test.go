package agent

import (
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/server"
	"github.com/josegonzalez/tidepool/internal/tunnel"
)

// TestAPIRetryAfterBounded caps a huge Retry-After on the agent's API
// answers as on its tunnel's, rather than overflowing.
func TestAPIRetryAfterBounded(t *testing.T) {
	t.Parallel()
	err := responseError(&http.Response{StatusCode: http.StatusTooManyRequests, Header: http.Header{"Retry-After": {"99999"}}}, nil)
	var ae *APIError
	if !errors.As(err, &ae) || ae.RetryAfter != tunnel.MaxRetryAfter {
		t.Errorf("responseError = %v", err)
	}
}

// closeAndWait closes the agent's tunnel last, waits for the agent to
// log the wait it takes, want, and to sleep on its clock, then moves the
// clock exactly that wait and returns the tunnel it opens next. The
// clock moves no further, so the hub's open limit gets no more time than
// the agent's backoff gives it.
func (e *env) closeAndWait(t *testing.T, last *tunnel.Tunnel, want string, seen int) *tunnel.Tunnel {
	t.Helper()
	d, err := time.ParseDuration(want)
	if err != nil {
		t.Fatal(err)
	}
	_ = last.Close()
	eventually(t, "a wait of "+want, func() bool { return strings.Count(e.agentLg.String(), `"wait":"`+want+`"`) > seen })
	// Only the agent's sleep is left on the clock once the tunnel is gone.
	eventually(t, "the agent to sleep", func() bool { _, ok := e.hub.Get(vm1); return !ok && e.clock.Waiters() == 1 })
	e.clock.Advance(d)
	var next *tunnel.Tunnel
	eventually(t, "the tunnel to reopen", func() bool {
		tn, ok := e.hub.Get(vm1)
		if ok && tn != last {
			next = tn
		}
		return next != nil
	})
	return next
}

// TestHealthyReconnectsNotRefused has the control server close the
// agent's tunnel each time it opens, the worst a flapping network does,
// with each of the agent's waits as short as its jitter allows: its
// backoff stays within the hub's limit of tunnel opens, so it is never
// refused.
func TestHealthyReconnectsNotRefused(t *testing.T) {
	t.Parallel()
	e := newEnv(t, server.AgentLimits{})
	e.newToken(t)
	run(t, e.newAgent(t, t.TempDir()))
	var last *tunnel.Tunnel
	eventually(t, "a tunnel", func() bool {
		var ok bool
		last, ok = e.hub.Get(vm1)
		return ok
	})
	seen := map[string]int{}
	for _, want := range []string{"500ms", "1s", "2s", "4s", "8s", "16s", "30s", "30s"} {
		last = e.closeAndWait(t, last, want, seen[want])
		seen[want]++
	}
	if strings.Contains(e.agentLg.String(), "tunnel_rate_limited") {
		t.Errorf("a healthy agent was refused:\n%s", e.agentLg.String())
	}
}

// TestRefusedTunnelWaitsRetryAfter limits the agent to one tunnel a
// minute: its reconnect is refused before its hello, and it waits the
// Retry-After rather than its shorter backoff.
func TestRefusedTunnelWaitsRetryAfter(t *testing.T) {
	t.Parallel()
	e := newEnvWith(t, server.AgentLimits{}, tunnel.RegistryOptions{OpenBurst: 1, OpenEvery: time.Minute})
	e.newToken(t)
	run(t, e.newAgent(t, t.TempDir()))
	var last *tunnel.Tunnel
	eventually(t, "a tunnel", func() bool {
		var ok bool
		last, ok = e.hub.Get(vm1)
		return ok
	})
	_ = last.Close()
	eventually(t, "a wait of 500ms", func() bool { return strings.Contains(e.agentLg.String(), `"wait":"500ms"`) })
	eventually(t, "the agent to sleep", func() bool { _, ok := e.hub.Get(vm1); return !ok && e.clock.Waiters() == 1 })
	e.clock.Advance(500 * time.Millisecond)
	// 59.5 seconds are left, rounded up.
	eventually(t, "a refusal", func() bool {
		lg := e.agentLg.String()
		return strings.Contains(lg, "429 tunnel_rate_limited: The agent opens tunnels faster than it may") &&
			strings.Contains(lg, `"wait":"1m0s"`)
	})
	if !strings.Contains(e.logs.String(), "the agent opens tunnels faster than it may") {
		t.Errorf("the server didn't log the refusal:\n%s", e.logs.String())
	}
	eventually(t, "the agent to sleep", func() bool { return e.clock.Waiters() == 1 })
	e.clock.Advance(time.Minute)
	eventually(t, "the tunnel to reopen", func() bool { tn, ok := e.hub.Get(vm1); return ok && tn != last })
}
