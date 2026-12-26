package directsession

import (
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/gateway"
	"github.com/josegonzalez/tidepool/internal/recording"
)

// fullSpool is a recording.Spool whose sessions can't be saved while they
// run, as on a full disk, and can again as they end.
type fullSpool struct {
	*recording.Spool
	t *testing.T
}

type fullSpoolTap struct {
	gateway.SessionTap
	r  Resumable
	sp fullSpool
}

func (f fullSpoolTap) Resumable() (id, token string, ok bool) { return f.r.Resumable() }
func (f fullSpoolTap) Suspend(frames uint64) error            { return f.r.Suspend(frames) }

func (s fullSpool) Open(ctx context.Context, info gateway.TapInfo) gateway.SessionTap {
	tap := s.Spool.Open(ctx, info)
	return fullSpoolTap{tap, tap.(Resumable), s}
}

func (f fullSpoolTap) Checkpoint(frames uint64) error {
	id, _, _ := f.r.Resumable()
	// The file a save writes first can't be made.
	tmp := filepath.Join(f.sp.Dir(), "."+id+".tmp")
	if err := os.Mkdir(tmp, 0o700); err != nil {
		f.sp.t.Error(err)
	}
	defer func() { _ = os.Remove(tmp) }()
	return f.r.Checkpoint(frames)
}

// TestEndOfASessionThatCantBeSaved: a session whose progress can't be saved
// ends with a reason that the control server takes for a direct session.
func TestEndOfASessionThatCantBeSaved(t *testing.T) {
	t.Parallel()
	clk := clock.NewFake(time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC))
	ended := make(chan struct{}, 4)
	sp, err := recording.NewSpool(recording.SpoolOptions{Dir: filepath.Join(t.TempDir(), "spool"),
		Policy: func() string { return recording.PolicyOutput }, Clock: clk, ResumeWindow: time.Minute,
		Logger: slog.New(slog.DiscardHandler), Changed: func() { ended <- struct{}{} }})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(socketDir(t), "s.sock")
	serve(t, path, fullSpool{sp, t}, clk)
	c := dialT(t, path)
	_ = WriteJSON(c, FrameHello, Hello{Request: RequestShell})
	expect(t, c, FrameAccept)
	recv(t, ended, "the session's start")
	chunk := make([]byte, 32<<10)
	for range ackEvery / len(chunk) {
		_ = WriteFrame(c, FrameOutput, chunk)
	}
	expect(t, c, FrameEnd)
	recv(t, ended, "the session's end")
	list, err := sp.List()
	if err != nil || len(list) != 1 || list[0].End == nil {
		t.Fatalf("spool = %+v, %v", list, err)
	}
	// recording's tests have EndDirect take it, and refuse gateway_closed.
	if e := list[0].End; e.Reason != recording.EndRecordingFailed || !e.Incomplete || e.Size == 0 {
		t.Errorf("end = %+v", e)
	}
}
