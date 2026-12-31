package vms

import (
	"testing"

	"github.com/josegonzalez/tidepool/internal/visible/visibletest"
)

// TestPlainValues: the pages and commands print these values as they are, so
// what they accept can't hide anything.
func TestPlainValues(t *testing.T) {
	t.Parallel()
	visibletest.Plain(t, "a server", "brave-otter", ValidName)
	visibletest.Plain(t, "an id", "abcdefghijklmnopqrstuvwxyz", ValidID)
	visibletest.Plain(t, "an agent's version", "1.2.3+dev", versionRE.MatchString)
	visibletest.Plain(t, "a login", "ada", loginRE.MatchString)
}
