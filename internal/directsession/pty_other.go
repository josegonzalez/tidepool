//go:build !linux && !darwin

package directsession

import (
	"errors"
	"os"
)

// openPTY can't open a pseudo-terminal here.
func openPTY() (ptm, pts *os.File, err error) {
	return nil, nil, errors.New("directsession: no pseudo-terminals on this system")
}
