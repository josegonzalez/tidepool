//go:build !linux

package agent

import (
	"errors"
	"os"
)

// openTTY has no terminals to give where agents don't run.
func openTTY() (ptm, tty *os.File, err error) {
	return nil, nil, errors.New("only on Linux")
}
