package commands

import (
	"strings"
	"testing"

	"github.com/josegonzalez/tidepool/internal/api/gen"
)

// TestCommandsShowWhatIsHidden: what a host, a job or a user wrote can't
// hide anything in what the commands print.
func TestCommandsShowWhatIsHidden(t *testing.T) {
	t.Parallel()
	const sent, seen = "a\u202eb\n\x1b[2Kc \\u200b", `a\u202eb\u000a\u001b[2Kc \u005cu200b`
	text := sent
	policy, problem := gen.HostEnforcementPolicyGatewayOnly, gen.HostEnforcementProblemFailed
	notTrusted := gen.HostCaTrustOk
	h := gen.Host{Mode: gen.HostModeAgent, SshdWarning: &text, CaTrust: &notTrusted, CaTrustMatchFile: &text,
		Health: &gen.HostHealth{Error: &text}, Enforcement: &gen.HostEnforcement{Policy: &policy, Problem: &problem, Error: &text},
		Cleanup: &gen.HostCleanup{Removed: []string{sent}, Left: []string{sent, "x"}}}
	name := sent
	for what, c := range map[string]struct {
		text string
		n    int
	}{
		"hosts show": {hostText(h), 6},
		"cleanup":    {cleanupText(h), 2},
		"job":        {jobText(gen.RunJob{Command: sent, Error: &text, Signal: &text, ArtifactPath: &text, Artifacts: gen.RunJobArtifacts{State: "collected"}}), 4},
		"job's end":  {jobLine(gen.RunJob{State: "errored", Error: &text}), 1},
		"key":        {sshKeyLabel(gen.SSHKey{Name: &name, Fingerprint: "SHA256:x"}), 1},
		"template":   {valuesText(map[string]any{"image": "a\u202eb \\u200b"}, nil, nil) + listOrNone([]string{sent}), 1},
	} {
		if n := strings.Count(c.text, seen); n != c.n || strings.ContainsAny(c.text, "\u202e\x1b") {
			t.Errorf("%s has it %d times, want %d: %q", what, n, c.n, c.text)
		}
	}
	if got := valuesText(map[string]any{"image": "a\u202eb \\u200b"}, nil, nil); got != `   image: a\u202eb \u005cu200b` {
		t.Errorf("setting = %q", got)
	}
}
