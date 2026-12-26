package agent

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
)

// mountID is the mount that the open file f is in. No other mount has the
// id while f is open.
func mountID(f *os.File) (uint64, error) {
	b, err := os.ReadFile(fmt.Sprintf("/proc/self/fdinfo/%d", f.Fd()))
	if err != nil {
		return 0, fmt.Errorf("reading which mount %s is in: %w", f.Name(), err)
	}
	for line := range strings.Lines(string(b)) {
		if v, ok := strings.CutPrefix(line, "mnt_id:"); ok {
			return strconv.ParseUint(strings.TrimSpace(v), 10, 64)
		}
	}
	return 0, errors.New("the kernel doesn't say which mount a file is in")
}
