package jobrun

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/clock"
)

// A Run that isn't told to start the job never starts its command: a job
// without a spool, as one whose server rebooted, is lost, whatever the
// offset.
func TestRunWithoutStart(t *testing.T) {
	t.Parallel()
	for _, offset := range []int64{0, 4096} {
		o, out, errs := opts(t)
		marker := filepath.Join(t.TempDir(), "ran")
		o.Start, o.Offset, o.Command = false, offset, "touch "+marker
		// Neither the folder for jobs nor the job's is there, and then
		// only the job's isn't.
		for range 2 {
			if code := Run(t.Context(), o); code != 0 {
				t.Fatalf("Run() at %d = %d, %q", offset, code, errs.String())
			}
			if r := result(t, errs.String()); r.State != StateLost || r.MAC != "" || out.String() != "" {
				t.Errorf("at %d: result = %+v, output %q", offset, r, out.String())
			}
			if err := os.MkdirAll(o.Base, 0o700); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := os.Stat(filepath.Join(o.Base, o.ID)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("at %d: the job's folder was made: %v", offset, err)
		}
		if _, err := os.Stat(marker); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("at %d: the command ran: %v", offset, err)
		}
	}
	// A spool that isn't the user's alone is refused, as when starting.
	o, _, errs := opts(t)
	o.Start = false
	dir := spool(t, o)
	if err := os.Chmod(dir, 0o755); err != nil { // #nosec G302 -- the mode the test is about.
		t.Fatal(err)
	}
	if code := Run(t.Context(), o); code != 1 || !strings.Contains(errs.String(), "the job's folder can't be used") {
		t.Errorf("Run() on a folder with another mode = %d, %q", code, errs.String())
	}
	if err := os.Chmod(o.Base, 0o755); err != nil { // #nosec G302 -- the mode the test is about.
		t.Fatal(err)
	}
	if code := Run(t.Context(), o); code != 1 || !strings.Contains(errs.String(), "the folder for job output can't be used") {
		t.Errorf("Run() under a folder with another mode = %d, %q", code, errs.String())
	}
}

// A folder another Run is still filling is followed, not lost: its
// output file and its lock come a moment after the folder.
func TestAttachWhileStarting(t *testing.T) {
	t.Parallel()
	o, _, errs := opts(t)
	o.Start = false
	dir := filepath.Join(o.Base, o.ID)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	clk := clock.NewFake(time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC))
	o.Clock = clk
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan int, 1)
	go func() { done <- Run(ctx, o) }()
	step := func() {
		t.Helper()
		if err := clk.BlockUntil(ctx, 1); err != nil {
			t.Fatal(err)
		}
	}
	// No output file yet: one more look.
	step()
	for _, f := range []string{outputFile, lockFile} {
		if err := os.WriteFile(filepath.Join(dir, f), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	clk.Advance(o.Poll)
	// No lock holder yet: one more look, by when the supervisor has it.
	step()
	if strings.Contains(errs.String(), ResultPrefix) {
		t.Fatalf("a folder without a lock was lost at the first look: %q", errs.String())
	}
	hold(t, dir)
	clk.Advance(o.Poll)
	step()
	clk.Advance(o.Poll)
	step()
	if strings.Contains(errs.String(), ResultPrefix) {
		t.Errorf("a job whose supervisor holds the lock was reported: %q", errs.String())
	}
	cancel()
	if code := <-done; code != 1 {
		t.Errorf("Run() = %d", code)
	}

	// The caller leaves while the output file is waited for.
	o2, _, _ := opts(t)
	o2.Start = false
	if err := os.MkdirAll(filepath.Join(o2.Base, o2.ID), 0o700); err != nil {
		t.Fatal(err)
	}
	gone, leave := context.WithCancel(t.Context())
	leave()
	o2.Clock = clock.NewFake(time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC))
	if code := Run(gone, o2); code != 1 {
		t.Errorf("Run() for a caller that left = %d", code)
	}
}

// A supervisor that can't write its result leaves a note, and the job
// reads as ended without a result, not as lost.
func TestResultNotWritten(t *testing.T) {
	t.Parallel()
	o, _, errs := opts(t)
	dir := spool(t, o)
	if err := os.Mkdir(filepath.Join(dir, resultFile+".tmp"), 0o700); err != nil {
		t.Fatal(err)
	}
	o.Command = "true"
	if code := Supervise(t.Context(), o); code != 1 {
		t.Fatalf("Supervise() = %d", code)
	}
	o.Start, o.Stdin = false, nil
	if code := Run(t.Context(), o); code != 0 {
		t.Fatalf("Run() = %d, %q", code, errs.String())
	}
	if r := result(t, errs.String()); r.State != StateUnwritten || !strings.Contains(r.Error, resultFile+".tmp") || r.Verify(token) {
		t.Errorf("result = %+v", r)
	}
}

// Tar writes a folder's files as a tar, whatever the folder is named.
func TestTar(t *testing.T) {
	t.Parallel()
	if _, err := exec.LookPath("tar"); err != nil {
		t.Skip("no tar")
	}
	dir := filepath.Join(t.TempDir(), `it's a "dist" \(x)`)
	if err := os.MkdirAll(filepath.Join(dir, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "sub", "app"), []byte("binary"), 0o600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	errs := &syncBuffer{}
	if code := Tar(t.Context(), Options{Path: dir, Stdout: &out, Stderr: errs}); code != 0 {
		t.Fatalf("Tar() = %d, %q", code, errs.String())
	}
	tr := tar.NewReader(&out)
	found := false
	for {
		h, err := tr.Next()
		if err != nil {
			break
		}
		if strings.TrimPrefix(h.Name, "./") == "sub/app" && h.Size == 6 {
			found = true
		}
	}
	if !found {
		t.Error("the tar doesn't hold sub/app")
	}
	if code := Tar(t.Context(), Options{Path: filepath.Join(dir, "missing"), Stdout: io.Discard, Stderr: errs}); code == 0 || errs.String() == "" {
		t.Errorf("Tar() of a missing folder = %d, %q", code, errs.String())
	}
	for _, path := range []string{"", "a\x00b"} {
		errs := &syncBuffer{}
		if code := Tar(t.Context(), Options{Path: path, Stdout: io.Discard, Stderr: errs}); code != 1 || !strings.Contains(errs.String(), "no folder to read") {
			t.Errorf("Tar(%q) = %d, %q", path, code, errs.String())
		}
	}
	// A tar that can't be run.
	gone, leave := context.WithCancel(t.Context())
	leave()
	errs = &syncBuffer{}
	if code := Tar(gone, Options{Path: dir, Stdout: io.Discard, Stderr: errs}); code != 1 || !strings.Contains(errs.String(), "tar couldn't be run") {
		t.Errorf("Tar() for a caller that left = %d, %q", code, errs.String())
	}
}
