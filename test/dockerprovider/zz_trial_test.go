//go:build dockere2e

package dockerprovider

import "testing"

// TestTrialFailure fails on purpose, to see that the other suites still
// report. It must not be merged.
func TestTrialFailure(t *testing.T) {
	t.Fatal("trial: the Docker suite's failure")
}
