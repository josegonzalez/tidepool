//go:build !linux

package agent

import (
	"errors"
	"os"
	"os/exec"
)

var errSocketLinux = errors.New("a devcontainer can only be entered on Linux")

func dupFile(f *os.File) (*os.File, error) { return os.Open(f.Name()) }

func runSocketHelper(*os.File, int, int, string, func(args ...string) *exec.Cmd) (*os.File, string, error) {
	return nil, "", errSocketLinux
}

// ServeContainerSocket is the container-socket command.
func ServeContainerSocket(int, int, string) error { return errSocketLinux }
