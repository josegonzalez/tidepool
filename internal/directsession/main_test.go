package directsession

import (
	"os"
	"os/signal"
	"syscall"
	"testing"
)

// TestMain lets the sessions' programs be hung up. A process started with
// SIGHUP ignored, as under nohup, passes that on to the programs it
// starts, and a shell can't take it back: it would outlive the wrapper's
// hang-up until the kill stopGrace later, which a test with a fake clock
// waits for in vain. A signal the process handles starts at its default
// in the programs instead.
func TestMain(m *testing.M) {
	if signal.Ignored(syscall.SIGHUP) {
		signal.Notify(make(chan os.Signal, 1), syscall.SIGHUP)
	}
	os.Exit(m.Run())
}
