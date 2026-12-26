package agent

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/agent/agenttest"
	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/homesync"
	"github.com/josegonzalez/tidepool/internal/pki"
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

// TestFinalPushWithoutAPlan: an agent that started again while its server
// is terminating has no plan, and does the final push all the same, with
// the sync settings it asks for as the push comes. It keeps none of them:
// it pushes nothing on its own.
func TestFinalPushWithoutAPlan(t *testing.T) {
	t.Parallel()
	e := newEnv(t, server.AgentLimits{})
	e.newToken(t)
	a := e.newAgent(t, t.TempDir())
	r := &fakeRunner{}
	a.sync.runner = r
	run(t, a)
	e.tunnelSerial(t, "")
	tn, _ := e.hub.Get(vm1)
	// A control server that says nothing of it, as an older one.
	if err := tn.SyncPush(t.Context()); err == nil || !strings.Contains(err.Error(), errNoSyncPlan.Error()) {
		t.Errorf("without settings = %v", err)
	}
	e.mu.Lock()
	e.syncPush = `{"uid":1000,"gid":1001,"sync":{"home":"/home/ada","push_interval_seconds":60,"excludes":["tmp/"],"max_bytes":1024}}`
	e.mu.Unlock()
	if err := tn.SyncPush(t.Context()); err != nil {
		t.Fatalf("the final push = %v", err)
	}
	// Never as root.
	e.mu.Lock()
	e.syncPush = strings.Replace(e.syncPush, `"uid":1000`, `"uid":0`, 1)
	e.mu.Unlock()
	if err := tn.SyncPush(t.Context()); err == nil || !strings.Contains(err.Error(), errNoSyncAccount.Error()) {
		t.Errorf("as root = %v", err)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.jobs) != 1 || r.jobs[0].Op != homesync.OpPush || !r.jobs[0].Final || r.jobs[0].Root != "/home/ada" ||
		r.jobs[0].MaxBytes != 1024 || r.jobs[0].VMID != vm1.ID || len(r.jobs[0].Excludes) != 1 {
		t.Errorf("jobs = %+v", r.jobs)
	}
	if plan, _, _, _ := a.sync.state(); plan != nil {
		t.Error("the agent kept the settings")
	}
}

// TestPlanAfterARefreshStream: an agent that waits to ask for its plan
// again asks at once when the control server says it changed.
func TestPlanAfterARefreshStream(t *testing.T) {
	t.Parallel()
	e := newEnv(t, server.AgentLimits{})
	e.newToken(t)
	a := e.newAgent(t, t.TempDir())
	run(t, a)
	e.tunnelSerial(t, "")
	eventually(t, "the answer that there is no plan", func() bool {
		return strings.Contains(e.agentLg.String(), "no plan for this agent")
	})
	e.setPlanOf(t, gen.AgentBootstrap{Account: ada(false)})
	tn, _ := e.hub.Get(vm1)
	if err := tn.Refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	// The clock stands still, so no wait ends.
	eventually(t, "the plan", func() bool { return a.account.Load() != nil })
}

// TestFinalPushAfterARenewal: a final push of an agent that renewed its
// certificate after its server began to terminate, so that it has the
// settings of its last plan and gets no newer one, goes with the new
// certificate, as the renewal revoked the other.
func TestFinalPushAfterARenewal(t *testing.T) {
	t.Parallel()
	e := newEnv(t, server.AgentLimits{})
	e.newToken(t)
	a := e.newAgent(t, t.TempDir())
	r := &fakeRunner{}
	a.sync.runner = r
	e.setPlanOf(t, gen.AgentBootstrap{Account: ada(false), Sync: &gen.AgentSyncPlan{Home: "/home/ada", PushIntervalSeconds: 7 * 24 * 3600, Excludes: []string{}, MaxBytes: 1024}})
	run(t, a)
	first := e.tunnelSerial(t, "")
	eventually(t, "the plan", func() bool { plan, _, _, _ := a.sync.state(); return plan != nil })
	e.setPlan(0, "")
	// The hub's expiry timer, and the agent's renewal and stable timers.
	if err := e.clock.BlockUntil(t.Context(), 3); err != nil {
		t.Fatal(err)
	}
	e.clock.Advance(pki.AgentCertLifetime / 2)
	e.tunnelSerial(t, first)
	tn, _ := e.hub.Get(vm1)
	if err := tn.SyncPush(t.Context()); err != nil {
		t.Fatalf("the final push = %v", err)
	}
	if ops := r.ops(); len(ops) != 1 {
		t.Errorf("jobs = %v", ops)
	}
}

// TestUnmountWithoutAPlan: an agent that started again while its server
// is terminating unmounts its network home with the request alone, the
// server's id in the script's environment included.
func TestUnmountWithoutAPlan(t *testing.T) {
	t.Parallel()
	e := newEnv(t, server.AgentLimits{})
	e.newToken(t)
	m := agenttest.New(t)
	runs := fakeScripts(t, m, false, false)
	m.Write(mountInfo, homeMountInfo)
	run(t, e.newAgentOn(t, t.TempDir(), HostSystem{Root: m.Root, Command: m.Run, Kill: m.Kill}))
	e.tunnelSerial(t, "")
	tn, _ := e.hub.Get(vm1)
	if out, err := tn.Unmount(t.Context(), unmountReq(ada(false), testNetworkHome(gen.AgentNetworkHomeUnreachableFail))); err != nil {
		t.Fatalf("unmount = %q, %v", out, err)
	}
	if r := runs(); len(r) != 1 || r[0].env["TIDEPOOL_SERVER_ID"] != vm1.ID {
		t.Errorf("runs = %+v", r)
	}
}
