package directsession

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

// TestWrapHangsUpWithHangUpsIgnored: a wrapper started with SIGHUP
// ignored, as under nohup, still ends its program with a hang-up, which
// the program would otherwise ignore too. What a process ignores holds
// for all its tests, so the tests that hang a program up run in a process
// of their own.
func TestWrapHangsUpWithHangUpsIgnored(t *testing.T) {
	t.Parallel()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	tests := []string{"TestWrapGivesUpOnAnAgentThatDoesntComeBack", "TestWrapResumeRefused", "TestWrapEndsWhileTheAgentIsAway"}
	cmd := exec.CommandContext(t.Context(), "/bin/sh", "-c", `trap "" HUP; exec "$0" "$@"`,
		self, "-test.v", "-test.count=1", "-test.run=^("+strings.Join(tests, "|")+")$")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("with SIGHUP ignored: %v\n%s", err, out)
	}
	for _, name := range tests {
		if !strings.Contains(string(out), "--- PASS: "+name+" ") {
			t.Errorf("%s didn't run:\n%s", name, out)
		}
	}
}
