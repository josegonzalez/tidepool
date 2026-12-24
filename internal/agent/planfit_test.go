package agent

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/vms"
	"github.com/josegonzalez/tidepool/internal/vms/vmsapi"
)

// TestLargestPlanFits: a plan with the largest scripts, each of the
// characters JSON escapes, and the most credential bytes a template's
// credentials may hold, fits what the agent reads, with room for the
// rest of the plan (§7.9.6.1).
func TestLargestPlanFits(t *testing.T) {
	t.Parallel()
	// A quote or a backslash takes 2 bytes in JSON, the most a script's
	// characters take; <, > and & would take 6 were they escaped.
	script := strings.Repeat(`"\`, config.MaxSetupScript/2)
	html := strings.Repeat("<>&", config.MaxSetupScript/3)
	values := map[string][]byte{}
	var names []string
	per := config.MaxHomeCredentialBytes / config.MaxHomeCredentials
	for i := range config.MaxHomeCredentials {
		name := fmt.Sprintf("c%031d", i)
		names = append(names, name)
		values[name] = []byte(strings.Repeat("\xff", per))
	}
	p := vms.Plan{SetupScript: script, Account: vms.Account{Login: strings.Repeat("a", 32)},
		NetworkHome: &vms.NetworkHomePlan{Home: "/home/" + strings.Repeat("a", 32), MountScript: html, UnmountScript: script,
			Credentials: names, Values: values, Mode: vms.HomeNetwork}}
	w := httptest.NewRecorder()
	vmsapi.WritePlan(w, vmsapi.PlanJSON(p))
	const rest = 128 << 10
	if n := w.Body.Len(); n+rest > maxPlan {
		t.Errorf("the largest plan is %d bytes, leaving under %d of the agent's %d for the rest", n, rest, maxPlan)
	}
	if strings.Contains(w.Body.String(), `\u003c`) {
		t.Error("the plan escapes <")
	}
	var back gen.AgentBootstrap
	if err := json.Unmarshal(w.Body.Bytes(), &back); err != nil || back.SetupScript != script || back.NetworkHome == nil || back.NetworkHome.MountScript != html ||
		len(back.NetworkHome.CredentialValues[names[0]]) != per {
		t.Errorf("the plan doesn't read back: %v", err)
	}
}
