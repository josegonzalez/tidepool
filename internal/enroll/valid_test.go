package enroll_test

import (
	"testing"

	"github.com/josegonzalez/tidepool/internal/enroll"
	"github.com/josegonzalez/tidepool/internal/pki"
)

// TestHasValidCert checks an agent has a valid certificate only until it
// expires or is revoked.
func TestHasValidCert(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	id := pki.Identity{Kind: pki.KindVM, ID: "vm1"}
	valid := func(want bool) {
		t.Helper()
		if got, err := e.svc.HasValidCert(t.Context(), id); err != nil || got != want {
			t.Errorf("HasValidCert = %v, %v; want %v", got, err, want)
		}
	}
	valid(false)
	e.join(t, "vm1")
	valid(true)
	e.clock.Advance(pki.AgentCertLifetime)
	valid(false)

	e.join(t, "vm1")
	valid(true)
	if _, err := e.svc.RevokeAgent(e.ctx, id, enroll.ReasonTerminated); err != nil {
		t.Fatal(err)
	}
	valid(false)
}
