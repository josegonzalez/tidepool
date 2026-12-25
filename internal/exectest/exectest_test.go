package exectest

import (
	"os/exec"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
)

// TestWrite writes and runs scripts from several goroutines at once, so
// processes start all the time while files are written.
func TestWrite(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	var wg sync.WaitGroup
	for g := range 8 {
		wg.Go(func() {
			for i := range 25 {
				name := strconv.Itoa(g) + "-" + strconv.Itoa(i)
				path := filepath.Join(dir, name)
				if err := write(path, "#!/bin/sh\necho "+name+"\n"); err != nil {
					t.Error(err)
					return
				}
				if out, err := exec.Command(path).CombinedOutput(); err != nil || string(out) != name+"\n" {
					t.Errorf("%s: %q, %v", name, out, err)
				}
			}
		})
	}
	wg.Wait()
}

// fatalTB records Fatal instead of ending the test.
type fatalTB struct {
	testing.TB
	fatal []any
}

func (f *fatalTB) Helper()           {}
func (f *fatalTB) Fatal(args ...any) { f.fatal = args }

func TestWriteFails(t *testing.T) {
	t.Parallel()
	f := &fatalTB{TB: t}
	Write(f, filepath.Join(t.TempDir(), "missing", "x"), "")
	if len(f.fatal) != 1 {
		t.Errorf("a file that can't be written: Fatal(%v)", f.fatal)
	}
}
