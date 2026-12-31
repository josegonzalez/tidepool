package homeseed

import (
	"testing"

	"github.com/josegonzalez/tidepool/internal/visible/visibletest"
)

// TestPlainValues: the pages and commands print these values as they are, so
// what they accept can't hide anything.
func TestPlainValues(t *testing.T) {
	t.Parallel()
	visibletest.Plain(t, "a secret", "npm", secretRE.MatchString)
	visibletest.Plain(t, "a mode", "0644", modeRE.MatchString)
}
