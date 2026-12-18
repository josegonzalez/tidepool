package enroll_test

import (
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/enroll"
	"github.com/josegonzalez/tidepool/internal/pki"
)

// TestHasValidCert checks an agent has a valid certificate only until it
// is within the margin of expiring, or revoked.
func TestHasValidCert(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	id := pki.Identity{Kind: pki.KindVM, ID: "vm1"}
	valid := func(margin time.Duration, want bool) {
		t.Helper()
		if got, err := e.svc.HasValidCert(t.Context(), id, margin); err != nil || got != want {
			t.Errorf("HasValidCert(%s) = %v, %v; want %v", margin, got, err, want)
		}
	}
	valid(0, false)
	e.join(t, "vm1")
	valid(0, true)
	e.clock.Advance(pki.AgentCertLifetime - 10*time.Minute)
	valid(0, true)
	valid(enroll.TokenTTL, false)
	e.clock.Advance(10 * time.Minute)
	valid(0, false)

	e.join(t, "vm1")
	valid(enroll.TokenTTL, true)
	if _, err := e.svc.RevokeAgent(e.ctx, id, enroll.ReasonTerminated); err != nil {
		t.Fatal(err)
	}
	valid(0, false)
}
