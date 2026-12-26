//go:build !linux && !darwin

package play

// Quiet can't change a terminal here.
func Quiet(int) (restore func()) { return func() {} }
