package agent

import (
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/pki"
	"github.com/josegonzalez/tidepool/internal/server"
)

// failRenewalWrites has the control server fail each renewal after the
// renewal limit took its token, as a database that fails does: the
// insert of the new certificate is refused, and nothing is written.
func (e *env) failRenewalWrites(t *testing.T, fail bool) {
	t.Helper()
	q := `DROP TRIGGER fail_renewal`
	if fail {
		q = `CREATE TRIGGER fail_renewal BEFORE INSERT ON agent_certs BEGIN SELECT RAISE(ABORT, 'injected'); END`
	}
	if _, err := e.st.DB().ExecContext(t.Context(), q); err != nil {
		t.Fatal(err)
	}
}

// TestHealthyRenewalsNotRefused runs an agent through four renewals,
// one each half a certificate lifetime (§7.4.4), each failing twice on
// the server before it succeeds, with the agent's retries as soon as
// its backoff allows: the renewal limit never refuses it.
func TestHealthyRenewalsNotRefused(t *testing.T) {
	t.Parallel()
	e := newEnv(t, server.AgentLimits{})
	e.newToken(t)
	run(t, e.newAgent(t, t.TempDir()))
	serial := e.tunnelSerial(t, "")
	for i := range 4 {
		e.failRenewalWrites(t, true)
		// The hub's expiry timer, and the agent's renewal and stable
		// timers.
		if err := e.clock.BlockUntil(t.Context(), 3); err != nil {
			t.Fatal(err)
		}
		e.clock.Advance(pki.AgentCertLifetime / 2)
		e.advanceUntil(t, "two failed renewals", 100*time.Millisecond, func() bool {
			return strings.Count(e.agentLg.String(), "renewing the certificate failed") >= 2*(i+1)
		})
		e.failRenewalWrites(t, false)
		next := ""
		e.advanceUntil(t, "a renewal", 100*time.Millisecond, func() bool {
			tn, ok := e.hub.Get(vm1)
			if ok && tn.Serial != serial {
				next = tn.Serial
			}
			return next != ""
		})
		serial = next
	}
	if n := strings.Count(e.audited(t), "agent_cert.renew success"); n != 4 {
		t.Errorf("%d renewals, want 4", n)
	}
	if strings.Contains(e.agentLg.String(), "renew_rate_limited") {
		t.Errorf("a healthy agent was refused:\n%s", e.agentLg.String())
	}
}

// TestRefusedRenewalWaitsRetryAfter fails the agent's renewals on the
// server until the renewal limit refuses one: the agent keeps its
// certificate and tunnel, waits the Retry-After rather than its shorter
// backoff, and renews once the wait is over.
func TestRefusedRenewalWaitsRetryAfter(t *testing.T) {
	t.Parallel()
	e := newEnv(t, server.AgentLimits{})
	e.newToken(t)
	run(t, e.newAgent(t, t.TempDir()))
	first := e.tunnelSerial(t, "")
	tn, _ := e.hub.Get(vm1)
	e.failRenewalWrites(t, true)
	if err := e.clock.BlockUntil(t.Context(), 3); err != nil {
		t.Fatal(err)
	}
	e.clock.Advance(pki.AgentCertLifetime / 2)
	// Three failures take the burst; the fourth try is refused with
	// nearly an hour to wait.
	e.advanceUntil(t, "a refused renewal", 100*time.Millisecond, func() bool {
		return strings.Contains(e.agentLg.String(), "429 renew_rate_limited")
	})
	if n := strings.Count(e.agentLg.String(), "renewing the certificate failed"); n != 4 {
		t.Errorf("%d failed renewals, want 4", n)
	}
	if !strings.Contains(e.agentLg.String(), `"wait":"59m5`) {
		t.Errorf("the agent didn't wait the Retry-After:\n%s", e.agentLg.String())
	}
	if !strings.Contains(e.logs.String(), "the agent renews faster than it may") {
		t.Errorf("the server didn't log the refusal:\n%s", e.logs.String())
	}
	if now, _ := e.hub.Get(vm1); now != tn {
		t.Error("a refused renewal closed the tunnel")
	}
	e.failRenewalWrites(t, false)
	refused := e.clock.Now()
	tries := len(e.renewedAt())
	e.clock.Advance(59 * time.Minute)
	e.advanceUntil(t, "a renewal", time.Second, func() bool {
		tn, ok := e.hub.Get(vm1)
		return ok && tn.Serial != first
	})
	// The next try came only once the wait was over: the refusal was seen
	// at most a step of 100ms after it, so 59m56s is the least it waited.
	at := e.renewedAt()
	if len(at) != tries+1 {
		t.Fatalf("%d renewals after the refusal, want 1", len(at)-tries)
	}
	if waited := at[tries].Sub(refused); waited < 59*time.Minute+56*time.Second {
		t.Errorf("the agent tried again %s after the refusal", waited)
	}
}
