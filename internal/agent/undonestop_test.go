package agent

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/server"
	"github.com/josegonzalez/tidepool/internal/tunnel"
)

// TestPlanAfterAStopIsUndone: an agent whose tunnel opened while its
// server was going away, when the control server has no plan for it, or
// one without a run, gets the plan of a server that stays after all, on
// that same tunnel, and does its run.
func TestPlanAfterAStopIsUndone(t *testing.T) {
	t.Parallel()
	encode := func(p gen.AgentBootstrap) string {
		b, err := json.Marshal(p)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	idle := gen.AgentBootstrap{Account: ada(false)}
	for _, tc := range []struct {
		name string
		// away is the plan as the tunnel opens, "" for none.
		away, back string
	}{
		{"terminating to bootstrapping", "", encode(testPlan("r1", gen.Sshd))},
		{"terminating to running", "", encode(idle)},
		{"stopping to bootstrapping", encode(idle), encode(testPlan("r1", gen.Sshd))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t, server.AgentLimits{})
			e.newToken(t)
			if tc.away != "" {
				e.setPlan(http.StatusOK, tc.away)
			}
			a := e.newAgent(t, t.TempDir())
			run(t, a)
			serial := e.tunnelSerial(t, "")
			if tc.away == "" {
				eventually(t, "the answer that there is no plan", func() bool {
					return strings.Contains(e.agentLg.String(), "no plan for this agent")
				})
				// It asks again and again, and says so once.
				for range 3 {
					e.clock.Advance(time.Minute)
				}
				if n := strings.Count(e.agentLg.String(), "no plan for this agent"); n != 1 {
					t.Errorf("it said %d times that there is no plan", n)
				}
			} else {
				eventually(t, "the first plan", func() bool { return a.account.Load() != nil })
			}
			e.setPlan(http.StatusOK, tc.back)
			eventually(t, "the plan of a server that stays", func() bool {
				if tc.back == encode(idle) {
					if a.account.Load() != nil {
						return true
					}
				} else if len(e.sent(tunnel.MessageBootstrap)) > 0 {
					return true
				}
				e.clock.Advance(10 * time.Second)
				return false
			})
			if tn, ok := e.hub.Get(vm1); !ok || tn.Serial != serial {
				t.Error("the tunnel opened again")
			}
		})
	}
}
