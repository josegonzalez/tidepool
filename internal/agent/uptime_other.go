//go:build !linux

package agent

import "time"

// sinceBoot is Linux's alone, as the /proc its answer is compared with.
func sinceBoot() time.Duration { return 0 }
