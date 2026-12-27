package recording

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/gateway"
)

func TestSpoolResumeEdges(t *testing.T) {
	t.Parallel()
	clk := clock.NewFake(start)
	dir := filepath.Join(t.TempDir(), "spool")
	sp, _ := spoolAt(t, dir, clk, time.Minute, 0)
	// A session that hasn't started can't be resumed.
	tp := sp.Open(context.Background(), directInfo())
	if _, _, ok := tp.(*tap).Resumable(); ok {
		t.Error("resumable before it started")
	}
	if err := tp.(*tap).Checkpoint(1); err == nil {
		t.Error("checkpointed before it started")
	}
	tp.Close(gateway.EndTarget)
	// Holding twice keeps one timer.
	sp.hold(SpoolEntry{ID: "x", Login: "ada"})
	sp.hold(SpoolEntry{ID: "x", Login: "ada"})
	if len(sp.held) != 1 {
		t.Errorf("held %v", sp.held)
	}
	// Ending a session whose entry can't be written is logged.
	sp.end(SpoolEntry{ID: "../../nowhere/x"})

	// A held session whose recording went is ended by Recover; one whose
	// recording is a link isn't reopened.
	id, token := suspended(t, sp, "x")
	id2, token2 := suspended(t, sp, "y")
	_ = os.Remove(sp.CastPath(id))
	next, _ := spoolAt(t, dir, clk, time.Minute, 0)
	if err := next.Recover(); err != nil {
		t.Fatal(err)
	}
	if _, _, err := next.Resume(context.Background(), id, token, "ada"); err == nil {
		t.Error("resumed without a recording")
	}
	other := filepath.Join(t.TempDir(), "other")
	_ = os.WriteFile(other, []byte("{}\n"), 0o600)
	_ = os.Rename(next.CastPath(id2), other+".bak")
	_ = os.Symlink(other, next.CastPath(id2))
	if _, _, err := next.Resume(context.Background(), id2, token2, "ada"); err == nil {
		t.Error("resumed through a link")
	}
	// A recording that is a folder isn't cut.
	if err := next.cut(SpoolEntry{ID: "dir", Recorded: true, Resume: &SpoolResume{}}); err == nil {
		t.Error("cut a missing recording")
	}
	_ = os.Mkdir(next.CastPath("dir"), 0o700)
	if err := next.cut(SpoolEntry{ID: "dir", Recorded: true, Resume: &SpoolResume{}}); err == nil {
		t.Error("cut a folder")
	}
}

func TestSpoolReadOnly(t *testing.T) {
	t.Parallel()
	if os.Geteuid() == 0 {
		t.Skip("root writes anywhere")
	}
	clk := clock.NewFake(start)
	dir := filepath.Join(t.TempDir(), "spool")
	sp, _ := spoolAt(t, dir, clk, time.Minute, 0)
	tp := sp.Open(context.Background(), directInfo())
	if err := tp.Request(true, "shell", nil); err != nil {
		t.Fatal(err)
	}
	_ = tp.Output([]byte("x"))
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	// Nothing can be saved: the session can't be resumed, and its end is
	// left to the sweep.
	if _, _, ok := tp.(*tap).Resumable(); ok {
		t.Error("resumable without a save")
	}
	tp.Close(gateway.EndTarget)
	if sp.live[""] {
		t.Error("kept live")
	}
	// A session can't start.
	tp2 := sp.Open(context.Background(), directInfo())
	if err := tp2.Request(true, "shell", nil); err == nil {
		t.Error("started without a save")
	}
	tp2.Close(gateway.EndTarget)
	_ = os.Chmod(dir, 0o700)
	if n := sp.Sweep(); n != 1 {
		t.Errorf("swept %d", n)
	}
}
