// Package exectest writes the programs that tests run.
package exectest

import (
	"os"
	"syscall"
	"testing"
)

// Write writes a program to path, a script or a binary, that the test
// can run at once.
//
// Linux doesn't run a file that is open for writing ("text file busy").
// With os.WriteFile alone, a parallel test that starts a process while
// the file is open gives the child a copy of the open file, which it
// keeps until its own exec, so the file can still be busy after
// os.WriteFile returns. Write holds syscall.ForkLock while the file is
// open, so no process starts in between.
func Write(t testing.TB, path, content string) {
	t.Helper()
	if err := write(path, content); err != nil {
		t.Fatal(err)
	}
}

func write(path, content string) error {
	syscall.ForkLock.RLock()
	defer syscall.ForkLock.RUnlock()
	return os.WriteFile(path, []byte(content), 0o755) // #nosec G306 -- a test's program must be executable.
}
