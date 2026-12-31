package hosts

import (
	"testing"

	"github.com/josegonzalez/tidepool/internal/visible/visibletest"
)

// TestPlainValues: the pages and commands print these values as they are, so
// what they accept can't hide anything.
func TestPlainValues(t *testing.T) {
	t.Parallel()
	visibletest.Plain(t, "a profile", "prod-db", ValidName)
	visibletest.Plain(t, "a host", "web1", ValidHostName)
	visibletest.Plain(t, "an agent's version", "1.2.3+dev", agentVersionRE.MatchString)
	visibletest.Plain(t, "an address", "web1.example.com", func(s string) bool { return checkAddress(s) == "" })
}
