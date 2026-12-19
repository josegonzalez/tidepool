package recording

import (
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/gateway"
)

// TestSpoolResumesAnUnrecordedSession resumes a session under the off
// policy, which has no recording to cut or reopen.
func TestSpoolResumesAnUnrecordedSession(t *testing.T) {
	t.Parallel()
	clk := clock.NewFake(start)
	dir := filepath.Join(t.TempDir(), "spool")
	open := func() *Spool {
		sp, err := NewSpool(SpoolOptions{Dir: dir, Policy: func() string { return PolicyOff }, ResumeWindow: time.Minute,
			Clock: clk, Logger: slog.New(slog.DiscardHandler)})
		if err != nil {
			t.Fatal(err)
		}
		return sp
	}
	sp := open()
	id, token := suspended(t, sp, "x")
	next := open()
	if err := next.Recover(); err != nil {
		t.Fatal(err)
	}
	tp, _, err := next.Resume(context.Background(), id, token, "ada")
	if err != nil {
		t.Fatal(err)
	}
	tp.Close(gateway.EndTarget)
	if e, _ := next.read(id); e.End == nil || e.Recorded {
		t.Errorf("ended = %+v", e)
	}
}

func TestSpoolWriteFailures(t *testing.T) {
	t.Parallel()
	clk := clock.NewFake(start)
	sp, _ := spoolAt(t, filepath.Join(t.TempDir(), "spool"), clk, time.Minute, 0)
	// An entry whose place is a folder with something in it can't be
	// written, and a recording that is one can't be removed.
	if err := os.MkdirAll(filepath.Join(sp.metaPath("x"), "in"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := sp.write(SpoolEntry{ID: "x"}); err == nil {
		t.Error("wrote over a folder")
	}
	if err := os.MkdirAll(filepath.Join(sp.CastPath("y"), "in"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := sp.Remove("y"); err == nil {
		t.Error("removed a folder")
	}
}
