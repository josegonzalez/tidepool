package agent

import (
	"encoding/json"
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
	// The server answers the time until the agent's next renewal in
	// whole seconds, rounded down. The agent waits the longer of that
	// and its backoff, which is at most its Max, a minute.
	limit, err := time.ParseDuration(logField(e.logs.String(), "the agent renews faster than it may", "retry_after"))
	if err != nil {
		t.Fatalf("the server didn't log the refusal's wait (%v):\n%s", err, e.logs.String())
	}
	retryAfter := limit.Truncate(time.Second)
	if retryAfter <= time.Minute {
		t.Fatalf("Retry-After %s isn't past the backoff", retryAfter)
	}
	if wait := logField(e.agentLg.String(), "429 renew_rate_limited", "wait"); wait != retryAfter.String() {
		t.Errorf("the agent waited %s, not the Retry-After %s", wait, retryAfter)
	}
	if now, _ := e.hub.Get(vm1); now != tn {
		t.Error("a refused renewal closed the tunnel")
	}
	e.failRenewalWrites(t, false)
	tries := len(e.renewedAt())
	e.clock.Advance(59 * time.Minute)
	e.advanceUntil(t, "a renewal", time.Second, func() bool {
		tn, ok := e.hub.Get(vm1)
		return ok && tn.Serial != first
	})
	// The agent read the refusal no earlier than the server got the
	// refused request, so the next try came at least Retry-After after
	// that request. The test's clock may have moved on before it saw the
	// refusal, so it is no bound.
	at := e.renewedAt()
	if len(at) != tries+1 {
		t.Fatalf("%d renewals after the refusal, want 1", len(at)-tries)
	}
	if waited := at[tries].Sub(at[tries-1]); waited < retryAfter {
		t.Errorf("the agent tried again %s after the refused request, before its Retry-After %s", waited, retryAfter)
	}
}

// logField returns field of the last JSON log line whose message
// contains msg, or "".
func logField(logs, msg, field string) string {
	value := ""
	for line := range strings.Lines(logs) {
		var l map[string]any
		if json.Unmarshal([]byte(line), &l) != nil {
			continue
		}
		if m, _ := l["msg"].(string); !strings.Contains(m, msg) {
			// The agent's refusal is named in its error, not its message.
			if errText, _ := l["error"].(string); !strings.Contains(errText, msg) {
				continue
			}
		}
		if v, ok := l[field].(string); ok {
			value = v
		}
	}
	return value
}
