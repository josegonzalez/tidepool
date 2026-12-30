package commands

import (
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/tunnel"
)

func TestEnforcementText(t *testing.T) {
	t.Parallel()
	const only, direct = gen.HostEnforcementPolicyGatewayOnly, gen.HostEnforcementPolicyDirectAllowed
	for _, tc := range []struct {
		policy  gen.HostEnforcementPolicy
		inForce bool
		problem gen.HostEnforcementProblem
		err     string
		want    []string
	}{
		{only, true, "", "", []string{"only through the gateway"}},
		{only, true, gen.HostEnforcementProblemCaNotTrusted, "", []string{"which may not get in now", "doesn't follow the SSH CA"}},
		{only, false, gen.HostEnforcementProblemNoHostKey, "", []string{"isn't enforced yet", "aren't recorded", "no pinned host key"}},
		{only, false, gen.HostEnforcementProblemNoHostKey, "wasn't reloaded", []string{"no pinned host key", "its agent said: wasn't reloaded"}},
		{only, true, gen.HostEnforcementProblemUnconfirmed, "no answer", []string{"stays closed until", "its agent said: no answer"}},
		{only, false, gen.HostEnforcementProblemFailed, "sshd still has x", []string{"isn't enforced yet", ": sshd still has x"}},
		{"", false, gen.HostEnforcementProblemProfileProblems, "", []string{"isn't enforced yet", "its profile has problems"}},
		{direct, false, "", "", []string{"doesn't record logins", "besides the gateway"}},
		{direct, false, gen.HostEnforcementProblemFailed, "", []string{"doesn't record logins", "its agent couldn't"}},
		{direct, true, gen.HostEnforcementProblemWaiting, "", []string{"only through the gateway, though", "hasn't changed it yet"}},
	} {
		e := gen.HostEnforcement{InForce: tc.inForce}
		if tc.policy != "" {
			e.Policy = &tc.policy
		}
		if tc.problem != "" {
			e.Problem = &tc.problem
		}
		if tc.err != "" {
			e.Error = &tc.err
		}
		got := hostText(gen.Host{Enforcement: &e})
		for _, w := range tc.want {
			if !strings.Contains(got, w) {
				t.Errorf("%+v = %q, want %q", tc, got, w)
			}
		}
	}
	how := gen.HostProfileSpecEnforcementDirectAllowed
	if got := hostSettingsText(gen.HostProfileSettings{Enforcement: &how}, nil); !strings.Contains(got, "doesn't record logins with the host's own keys") ||
		!strings.Contains(got, avoidable) || strings.Contains(got, "gateway_only") {
		t.Errorf("a profile with direct_allowed = %q", got)
	}
	all, no := gen.HostProfileSpecRecordingOutputInput, false
	if got := hostSettingsText(gen.HostProfileSettings{Enforcement: &how, Recording: &all, StandingAccess: &no}, nil); !strings.Contains(got,
		"This profile's recording is output_input and standing_access is off. If you count on complete recordings, set enforcement to gateway_only.") {
		t.Errorf("one that asks for complete recordings = %q", got)
	}
}

// What an agent said is shown with when it said so, and what is missing.
func TestEnforcementTextOfAgents(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	only, direct := gen.HostEnforcementPolicyGatewayOnly, gen.HostEnforcementPolicyDirectAllowed
	unconfirmed, waiting, by := gen.HostEnforcementProblemUnconfirmed, gen.HostEnforcementProblemWaiting, "ada"
	for _, tc := range []struct {
		e     gen.HostEnforcement
		short string
		want  []string
	}{
		{gen.HostEnforcement{Policy: &only, Problem: &unconfirmed}, "direct, waiting for confirmation",
			[]string{"isn't enforced yet", "hosts confirm-gateway-only", "backups, deploys, Ansible and git over SSH", "hasn't said yet"}},
		{gen.HostEnforcement{Policy: &only, Problem: &unconfirmed, InForce: true, Closed: true, ReportedAt: &at}, "gateway only, waiting for confirmation",
			[]string{"it stays closed until", "as its agent said at 2026-12-25T12:00:00Z)"}},
		{gen.HostEnforcement{Policy: &only, InForce: true, Closed: true, ReportedAt: &at, Stale: true, ConfirmedAt: &at, ConfirmedByName: &by}, "gateway only (stale)",
			[]string{"connections made before that stay open", "isn't connected", "Confirmed:    2026-12-25T12:00:00Z by ada; no admin has accepted its SSH host keys"}},
		{gen.HostEnforcement{Policy: &only, Problem: &waiting, Closed: true, ReportedAt: &at}, "direct, waiting", []string{"not known to be in force"}},
		{gen.HostEnforcement{Policy: &direct, Problem: &waiting, Closed: true, ReportedAt: &at}, "direct, waiting", []string{"aren't open again yet"}},
	} {
		h := gen.Host{Mode: gen.HostModeAgent, Enforcement: &tc.e}
		got := hostText(h)
		for _, w := range tc.want {
			if !strings.Contains(got, w) {
				t.Errorf("%+v = %q, want %q", tc.e, got, w)
			}
		}
		if got := loginsText(h); got != tc.short {
			t.Errorf("in a list %q, want %q", got, tc.short)
		}
	}
	// Another host's report locks nobody out of one that isn't to be closed.
	open := gen.Host{Mode: gen.HostModeAgent, Enforcement: &gen.HostEnforcement{Policy: &direct, ConfirmedAt: &at}}
	if got := hostText(open); !strings.Contains(got, "Confirmed:") || strings.Contains(got, "no admin has accepted") {
		t.Errorf("a host with direct_allowed = %q", got)
	}
	if got := loginsText(gen.Host{}); got != "" {
		t.Errorf("a host that is gone = %q", got)
	}
}

// Without tunnels there is nobody to tell.
func TestHostRefresherWithoutTunnels(t *testing.T) {
	t.Parallel()
	hostRefresher(t.Context(), tunnel.NewTunnelHub(tunnel.RegistryOptions{}), clock.New(), slog.New(slog.DiscardHandler))("")
}
