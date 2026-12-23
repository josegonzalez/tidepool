//go:build darwin

package directsession

import (
	"bytes"
	"os"
	"unsafe"

	"golang.org/x/sys/unix"
)

// openPTY opens a new pseudo-terminal's controlling side and terminal.
func openPTY() (ptm, pts *os.File, err error) {
	fd, err := unix.Open("/dev/ptmx", unix.O_RDWR|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, nil, err
	}
	ptm = os.NewFile(uintptr(fd), "/dev/ptmx")
	fail := func(err error) (*os.File, *os.File, error) {
		_ = ptm.Close()
		return nil, nil, err
	}
	if err := ioctl(fd, unix.TIOCPTYGRANT, 0); err != nil {
		return fail(err)
	}
	if err := ioctl(fd, unix.TIOCPTYUNLK, 0); err != nil {
		return fail(err)
	}
	buf := make([]byte, 128)
	if err := ioctl(fd, unix.TIOCPTYGNAME, uintptr(unsafe.Pointer(&buf[0]))); err != nil { //nolint:gosec // G103: TIOCPTYGNAME fills buf, of the 128 bytes it writes at most
		return fail(err)
	}
	name := string(buf[:bytes.IndexByte(buf, 0)])
	sfd, err := unix.Open(name, unix.O_RDWR|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
	if err != nil {
		return fail(err)
	}
	return ptm, os.NewFile(uintptr(sfd), name), nil
}

func ioctl(fd int, req uint, arg uintptr) error {
	//nolint:staticcheck // SA1019: x/sys exports no ioctl that takes a buffer; this file is only for development on macOS
	if _, _, e := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), uintptr(req), arg); e != 0 {
		return e
	}
	return nil
}
