//go:build !linux

package agent

import "os"

// mountID is the file system of f, as there are no bind mounts.
func mountID(f *os.File) (uint64, error) {
	fi, err := f.Stat()
	if err != nil {
		return 0, err
	}
	return deviceOf(fi), nil
}
