package agent

import (
	"os"
	"strings"
	"testing"
)

// A command run with a terminal has it as its own, and its output is what
// it prints alone.
func TestRunTTY(t *testing.T) {
	t.Parallel()
	if _, err := os.Stat("/dev/ptmx"); err != nil {
		t.Skip("no terminals here")
	}
	out := newTail(maxStepOutput)
	err := HostSystem{OutputDir: t.TempDir()}.RunTTY(t.Context(), out, "/bin/sh", "-c", "test -t 0 && echo ok > /dev/tty && echo printed")
	if err != nil || strings.TrimSpace(out.String()) != "printed" {
		t.Errorf("out = %q, %v", out.String(), err)
	}
}
