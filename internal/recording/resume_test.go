package recording

import (
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/gateway"
)

// spoolAt opens a spool on dir, as an agent that starts does.
func spoolAt(t *testing.T, dir string, clk *clock.Fake, window time.Duration, max int64) (*Spool, *atomic.Int32) {
	t.Helper()
	var changes atomic.Int32
	sp, err := NewSpool(SpoolOptions{Dir: dir, Policy: func() string { return PolicyOutputInput }, MaxBytes: max,
		Changed: func() { changes.Add(1) }, ResumeWindow: window, Clock: clk, Logger: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	return sp, &changes
}

// suspended starts a session that prints first, and leaves it for the
// next agent, as an agent that stops does. It returns the session's id
// and token.
func suspended(t *testing.T, sp *Spool, first string) (string, string) {
	t.Helper()
	tp := sp.Open(context.Background(), directInfo())
	if err := tp.Request(true, "shell", nil); err != nil {
		t.Fatal(err)
	}
	tt := tp.(*tap)
	id, token, ok := tt.Resumable()
	if !ok {
		t.Fatal("not resumable")
	}
	if id2, token2, _ := tt.Resumable(); id2 != id || token2 != token {
		t.Error("the token changed")
	}
	_ = tp.Output([]byte(first))
	if err := tt.Checkpoint(1); err != nil {
		t.Fatal(err)
	}
	// What follows the last checkpoint is saved when the agent stops.
	_ = tp.Output([]byte(" \xe2\x82"))
	if err := tt.Suspend(2); err != nil {
		t.Fatal(err)
	}
	if err := tt.Checkpoint(3); err == nil {
		t.Error("checkpointed a suspended session")
	}
	if err := tt.Suspend(3); err == nil {
		t.Error("suspended twice")
	}
	tp.Close(gateway.EndGateway)
	return id, token
}

func TestSpoolResumesASession(t *testing.T) {
	t.Parallel()
	dir := filepath.Join(t.TempDir(), "spool")
	clk := clock.NewFake(start)
	sp, _ := spoolAt(t, dir, clk, time.Minute, 0)
	id, token := suspended(t, sp, "hello")
	list, _ := sp.List()
	if len(list) != 1 || list[0].End != nil || list[0].Resume == nil || list[0].Resume.Frames != 2 ||
		list[0].Sendable() != list[0].Resume.CastSize || list[0].Resume.Pending[EventOutput] == nil {
		t.Fatalf("suspended = %+v", list)
	}
	// What a stopping agent wrote past its last save is cut.
	f, _ := os.OpenFile(sp.CastPath(id), os.O_APPEND|os.O_WRONLY, 0)
	_, _ = f.WriteString(`[9.0, "o", "lost"]` + "\n")
	_ = f.Close()

	next, changes := spoolAt(t, dir, clk, time.Minute, 0)
	if err := next.Recover(); err != nil {
		t.Fatal(err)
	}
	for _, try := range []struct{ token, login string }{{"wrong", "ada"}, {token, "bob"}} {
		if _, _, err := next.Resume(context.Background(), id, try.token, try.login); err == nil {
			t.Errorf("resumed with %+v", try)
		}
	}
	if _, _, err := next.Resume(context.Background(), "other", token, "ada"); err == nil {
		t.Error("resumed a session that isn't held")
	}
	tp, frames, err := next.Resume(context.Background(), id, token, "ada")
	if err != nil || frames != 2 {
		t.Fatalf("resume = %d %v", frames, err)
	}
	if _, _, err := next.Resume(context.Background(), id, token, "ada"); err == nil {
		t.Error("resumed twice")
	}
	// A swept spool leaves a live session be.
	if n := next.Sweep(); n != 0 {
		t.Errorf("swept %d", n)
	}
	clk.Advance(time.Second)
	_ = tp.Output([]byte("\xac again"))
	tp.Close(gateway.EndTarget)
	list, _ = next.List()
	e := list[0]
	if e.End == nil || e.End.Reason == EndRecordingFailed || e.End.Incomplete || e.Resume != nil || e.Sendable() != -1 {
		t.Errorf("ended = %+v %+v", e.End, e.Resume)
	}
	b, _ := os.ReadFile(next.CastPath(id))
	for _, want := range []string{`"hello"`, "recording resumed", "€ again"} {
		if !strings.Contains(string(b), want) {
			t.Errorf("cast lacks %q: %s", want, b)
		}
	}
	if strings.Contains(string(b), "lost") {
		t.Errorf("cast keeps what wasn't saved: %s", b)
	}
	if res, _, err := repairFile(next.CastPath(id)); err != nil || res.SHA256 != e.End.SHA256 || res.Size != e.End.Size {
		t.Errorf("sum = %+v %v, end = %+v", res, err, e.End)
	}
	if changes.Load() == 0 {
		t.Error("no change")
	}
}

func TestSpoolHeldSessionExpires(t *testing.T) {
	t.Parallel()
	dir := filepath.Join(t.TempDir(), "spool")
	clk := clock.NewFake(start)
	sp, _ := spoolAt(t, dir, clk, time.Minute, 0)
	id, _ := suspended(t, sp, "hello")
	next, changes := spoolAt(t, dir, clk, time.Minute, 0)
	if err := next.Recover(); err != nil {
		t.Fatal(err)
	}
	// Held: a sweep leaves it be.
	if n := next.Sweep(); n != 0 {
		t.Errorf("swept %d", n)
	}
	clk.Advance(time.Minute)
	list, _ := next.List()
	if e := list[0]; e.ID != id || e.End == nil || e.End.Reason != EndRecordingFailed || !e.End.Incomplete || e.Resume != nil {
		t.Errorf("expired = %+v", e.End)
	}
	if changes.Load() == 0 {
		t.Error("no change")
	}
	next.expire(id)

	// An agent that doesn't resume sessions ends them at once.
	dir2 := filepath.Join(t.TempDir(), "spool")
	sp2, _ := spoolAt(t, dir2, clk, time.Minute, 0)
	suspended(t, sp2, "x")
	none, _ := spoolAt(t, dir2, clk, 0, 0)
	if err := none.Recover(); err != nil {
		t.Fatal(err)
	}
	if list, _ := none.List(); list[0].End == nil {
		t.Error("left open")
	}
	// As does one whose recording is shorter than was saved.
	dir3 := filepath.Join(t.TempDir(), "spool")
	sp3, _ := spoolAt(t, dir3, clk, time.Minute, 0)
	id3, token3 := suspended(t, sp3, "x")
	_ = os.Truncate(sp3.CastPath(id3), 1)
	short, _ := spoolAt(t, dir3, clk, time.Minute, 0)
	if err := short.Recover(); err != nil {
		t.Fatal(err)
	}
	if _, _, err := short.Resume(context.Background(), id3, token3, "ada"); err == nil {
		t.Error("resumed a cut recording")
	}
}

func TestSpoolResumeFails(t *testing.T) {
	t.Parallel()
	dir := filepath.Join(t.TempDir(), "spool")
	clk := clock.NewFake(start)
	sp, _ := spoolAt(t, dir, clk, time.Minute, 0)
	id, token := suspended(t, sp, "hello")
	next, _ := spoolAt(t, dir, clk, time.Minute, 0)
	if err := next.Recover(); err != nil {
		t.Fatal(err)
	}
	// The recording went away while the session was held: it ends.
	_ = os.Remove(next.CastPath(id))
	if _, _, err := next.Resume(context.Background(), id, token, "ada"); err == nil {
		t.Error("resumed with no recording")
	}
	if list, _ := next.List(); list[0].End == nil {
		t.Error("left open")
	}
	// Its entry went away.
	id2, token2 := suspended(t, next, "x")
	third, _ := spoolAt(t, dir, clk, time.Minute, 0)
	if err := third.Recover(); err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(filepath.Join(dir, id2+".json"))
	if _, _, err := third.Resume(context.Background(), id2, token2, "ada"); err == nil {
		t.Error("resumed with no entry")
	}
}

func TestSpoolSweepsWhatNoTapHolds(t *testing.T) {
	t.Parallel()
	dir := filepath.Join(t.TempDir(), "spool")
	clk := clock.NewFake(start)
	sp, _ := spoolAt(t, dir, clk, time.Minute, 0)
	tp := sp.Open(context.Background(), directInfo())
	if err := tp.Request(true, "shell", nil); err != nil {
		t.Fatal(err)
	}
	_ = tp.Output([]byte("x"))
	if n := sp.Sweep(); n != 0 {
		t.Errorf("swept a live session: %d", n)
	}
	// Another agent's spool doesn't know the session.
	other, changes := spoolAt(t, dir, clk, time.Minute, 0)
	if n := other.Sweep(); n != 1 || changes.Load() == 0 {
		t.Errorf("swept %d", n)
	}
	tp.Close(gateway.EndTarget)
	_ = os.RemoveAll(dir)
	if n := other.Sweep(); n != 0 {
		t.Errorf("swept a missing folder: %d", n)
	}
}

func TestSpoolCapsRecordings(t *testing.T) {
	t.Parallel()
	clk := clock.NewFake(start)
	// The spool fills while the session records.
	sp, _ := spoolAt(t, filepath.Join(t.TempDir(), "spool"), clk, time.Minute, 64<<10)
	tp := sp.Open(context.Background(), directInfo())
	if err := tp.Request(true, "shell", nil); err != nil {
		t.Fatal(err)
	}
	chunk := []byte(strings.Repeat("y", 16<<10))
	var err error
	for range 16 {
		if err = tp.Output(chunk); err != nil {
			break
		}
		if _, _, ok := tp.(*tap).Resumable(); ok {
			err = tp.(*tap).Checkpoint(1)
		}
		if err != nil {
			break
		}
	}
	if err == nil {
		t.Error("recorded past the spool's size")
	}
	tp.Close(gateway.EndTarget)
	list, _ := sp.List()
	if e := list[0]; e.End == nil || e.End.Reason != EndRecordingFailed {
		t.Errorf("ended = %+v", e.End)
	}
	// A recording past its own cap.
	f, _ := os.CreateTemp(t.TempDir(), "c")
	defer func() { _ = f.Close() }()
	c := &cappedFile{File: f, sp: sp, size: MaxDirectRecording}
	if _, err := c.Write([]byte("x")); err != ErrDirectTooLarge {
		t.Errorf("write = %v", err)
	}
	c.size = 0
	_ = c.Truncate(0)
	if err := (&cappedFile{File: f, sp: sp}).Truncate(-1); err == nil {
		t.Error("truncated to -1")
	}
}

func TestContinueCastErrors(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	f, _ := os.Create(filepath.Join(dir, "c"))
	defer func() { _ = f.Close() }()
	_, _ = f.WriteString("abc")
	clk := clock.NewFake(start)
	if _, err := continueCast(f, f, start, -1, nil, clk); err == nil {
		t.Error("cut to -1")
	}
	// The file is shorter than was saved.
	r, _ := os.Open(filepath.Join(dir, "c"))
	defer func() { _ = r.Close() }()
	if _, err := continueCast(nopTruncate{f}, r, start, 10, nil, clk); err == nil {
		t.Error("continued a short file")
	}
}

// nopTruncate is a File that can't be cut.
type nopTruncate struct{ *os.File }

func (nopTruncate) Truncate(int64) error { return nil }
