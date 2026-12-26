package recording

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/gateway"
)

// heldSpool suspends a session that printed first in one agent's spool
// and recovers it in the next one's.
func heldSpool(t *testing.T, clk *clock.Fake, max int64, first string) (*Spool, string, string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "spool")
	sp, _ := spoolAt(t, dir, clk, time.Minute, max)
	id, token := suspended(t, sp, first)
	next, _ := spoolAt(t, dir, clk, time.Minute, max)
	if err := next.Recover(); err != nil {
		t.Fatal(err)
	}
	return next, id, token
}

func ended(t *testing.T, sp *Spool, id string) bool {
	t.Helper()
	e, err := sp.read(id)
	return err == nil && e.End != nil
}

// TestSpoolResumeKeepsTheTotal resumes a large recording: the spool
// counts it once, so other sessions still fit.
func TestSpoolResumeKeepsTheTotal(t *testing.T) {
	t.Parallel()
	clk := clock.NewFake(start)
	big := strings.Repeat("x", 600<<10)
	sp, id, token := heldSpool(t, clk, 1<<20, big)
	before := sp.total.Load()
	tp, _, err := sp.Resume(context.Background(), id, token, "ada")
	if err != nil {
		t.Fatal(err)
	}
	if after := sp.total.Load(); after > before+(4<<10) {
		t.Errorf("the total went from %d to %d", before, after)
	}
	// Another session starts and records.
	other := sp.Open(context.Background(), directInfo())
	if err := other.Request(true, "shell", nil); err != nil {
		t.Fatal(err)
	}
	if err := other.Output([]byte("more")); err != nil {
		t.Fatal(err)
	}
	other.Close(gateway.EndTarget)
	tp.Close(gateway.EndTarget)
	list, _ := sp.List()
	for _, e := range list {
		if e.End == nil || e.End.Reason == EndRecordingFailed {
			t.Errorf("%s ended %+v", e.ID, e.End)
		}
	}
}

// TestSpoolResumeIsNeverSwept sweeps while an attempt reopens a held
// session: it is held until the attempt succeeds, then live.
func TestSpoolResumeIsNeverSwept(t *testing.T) {
	t.Parallel()
	clk := clock.NewFake(start)
	sp, id, token := heldSpool(t, clk, 0, "x")
	if !sp.claim(id) {
		t.Fatal("not claimed")
	}
	if sp.claim(id) {
		t.Error("claimed twice")
	}
	if n := sp.Sweep(); n != 0 {
		t.Errorf("swept a session being resumed: %d", n)
	}
	if _, _, err := sp.Resume(context.Background(), id, token, "ada"); err == nil {
		t.Error("resumed a session another attempt has")
	}
	tp, _, err := sp.resume(context.Background(), id, token, "ada")
	if err != nil {
		t.Fatal(err)
	}
	if !sp.release(id, true, false, nil) {
		t.Fatal("not released")
	}
	sp.mu.Lock()
	_, held := sp.held[id]
	live := sp.live[id]
	sp.mu.Unlock()
	if held || !live {
		t.Errorf("held %v live %v", held, live)
	}
	if n := sp.Sweep(); n != 0 {
		t.Errorf("swept a live session: %d", n)
	}
	tp.Close(gateway.EndTarget)
	undone := false
	if sp.release("none", true, false, func() { undone = true }) || !undone {
		t.Errorf("released a session not held, undone %v", undone)
	}
}

// TestSpoolResumeRevokedEndsTheFile takes access away while an attempt
// resumes a session successfully: the session ends with the size and
// hash of its file as it is, the marker the attempt wrote included.
func TestSpoolResumeRevokedEndsTheFile(t *testing.T) {
	t.Parallel()
	clk := clock.NewFake(start)
	sp, id, token := heldSpool(t, clk, 0, "x")
	sp.claim(id)
	sp.EndHeld("ada", 0)()
	tp, n, err := sp.resume(context.Background(), id, token, "ada")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := sp.finish(id, tp, n, nil); err == nil {
		t.Fatal("resumed after access went")
	}
	e, err := sp.read(id)
	if err != nil || e.End == nil {
		t.Fatalf("not ended: %+v, %v", e, err)
	}
	b, err := os.ReadFile(sp.CastPath(id))
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(b)
	if e.End.Size != int64(len(b)) || e.End.SHA256 != hex.EncodeToString(sum[:]) {
		t.Errorf("end saved %d %s, the file is %d %x", e.End.Size, e.End.SHA256, len(b), sum)
	}
	if !strings.Contains(string(b), "recording resumed") {
		t.Errorf("the file lacks the marker: %q", b)
	}
	sp.mu.Lock()
	_, held := sp.held[id]
	live := sp.live[id]
	sp.mu.Unlock()
	if held || live {
		t.Errorf("held %v live %v", held, live)
	}

	// While the attempt closes what it opened, the session is still
	// held: Sweep and its window's end leave it to the attempt.
	sp, id, token = heldSpool(t, clk, 0, "x")
	sp.claim(id)
	sp.EndHeld("ada", 0)()
	tp, _, err = sp.resume(context.Background(), id, token, "ada")
	if err != nil {
		t.Fatal(err)
	}
	if sp.release(id, true, false, func() {
		_, _ = tp.cast.Close()
		clk.Advance(time.Minute)
		if got := sp.Sweep(); got != 0 || ended(t, sp, id) {
			t.Errorf("ended a session being ended: %d", got)
		}
	}) {
		t.Error("resumed after access went")
	}
	if !ended(t, sp, id) {
		t.Error("not ended")
	}
}

// TestSpoolResumeWindow keeps the first deadline after a wrong token,
// and ends a session after maxResumeFails.
func TestSpoolResumeWindow(t *testing.T) {
	t.Parallel()
	clk := clock.NewFake(start)
	sp, id, token := heldSpool(t, clk, 0, "x")
	clk.Advance(50 * time.Second)
	if _, _, err := sp.Resume(context.Background(), id, "wrong", "ada"); err == nil {
		t.Fatal("resumed with a wrong token")
	}
	clk.Advance(10 * time.Second)
	if !ended(t, sp, id) {
		t.Error("a wrong token restarted the window")
	}
	if _, _, err := sp.Resume(context.Background(), id, token, "ada"); err == nil {
		t.Error("resumed past the window")
	}

	sp2, id2, token2 := heldSpool(t, clk, 0, "y")
	for range maxResumeFails {
		_, _, _ = sp2.Resume(context.Background(), id2, "wrong", "ada")
	}
	if !ended(t, sp2, id2) {
		t.Error("left after the last attempt")
	}
	if _, _, err := sp2.Resume(context.Background(), id2, token2, "ada"); err == nil {
		t.Error("resumed after the last attempt")
	}
}

// TestSpoolResumeEndsMeanwhile has a session's access go while an
// attempt reopens it: it ends. One whose window ends meanwhile is
// resumed, however long the attempt read its recording, and one whose
// attempt failed meanwhile ends.
func TestSpoolResumeEndsMeanwhile(t *testing.T) {
	t.Parallel()
	clk := clock.NewFake(start)
	sp, id, token := heldSpool(t, clk, 0, "x")
	sp.claim(id)
	if n := sp.EndHeld("ada", 0)(); n != 0 {
		t.Errorf("ended %d busy sessions at once", n)
	}
	tp, n, err := sp.resume(context.Background(), id, token, "ada")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := sp.finish(id, tp, n, nil); err == nil {
		t.Error("resumed after access went")
	}
	if !ended(t, sp, id) {
		t.Error("not ended")
	}

	sp, id, token = heldSpool(t, clk, 0, "x")
	sp.claim(id)
	clk.Advance(time.Minute)
	if ended(t, sp, id) {
		t.Error("ended while an attempt reads it")
	}
	tp, _, err = sp.resume(context.Background(), id, token, "ada")
	if err != nil {
		t.Fatal(err)
	}
	if !sp.release(id, true, false, nil) {
		t.Error("an attempt that began in time wasn't resumed")
	}
	tp.Close(gateway.EndTarget)

	sp, id, _ = heldSpool(t, clk, 0, "x")
	sp.claim(id)
	clk.Advance(time.Minute)
	sp.release(id, false, true, nil)
	if !ended(t, sp, id) {
		t.Error("a failed attempt past the window left it open")
	}
	// Access taken away from a session no attempt has ends it at once.
	sp, id, token = heldSpool(t, clk, 0, "x")
	if !sp.Holds(id) || sp.Holds("nope") || !slices.Equal(sp.HeldLogins(), []string{"ada"}) {
		t.Errorf("holds %v of %q", sp.Holds(id), sp.HeldLogins())
	}
	if n := sp.EndHeld("bob", 0)(); n != 0 {
		t.Errorf("ended %d of another account", n)
	}
	if n := sp.EndHeld("ada", 0)(); n != 1 || !ended(t, sp, id) {
		t.Errorf("ended %d", n)
	}
	if _, _, err := sp.Resume(context.Background(), id, token, "ada"); err == nil {
		t.Error("resumed after access was taken away")
	}
}

// TestEndHeldStaysHeld: a session whose end is being saved stays held, so
// Sweep doesn't end it too, and none may be resumed. One that started
// after the moment asked for is left alone.
func TestEndHeldStaysHeld(t *testing.T) {
	t.Parallel()
	clk := clock.NewFake(start)
	sp, id, token := heldSpool(t, clk, 0, "x")
	sp.held[id].uptime = time.Minute
	if n := sp.EndHeld("ada", time.Minute-1)(); n != 0 || ended(t, sp, id) {
		t.Errorf("ended %d sessions that started later", n)
	}
	finish := sp.EndHeld("ada", time.Minute)
	if n := sp.EndHeld("ada", 0)(); n != 0 {
		t.Errorf("ended %d sessions being ended", n)
	}
	clk.Advance(time.Minute)
	if n := sp.Sweep(); n != 0 || ended(t, sp, id) {
		t.Errorf("swept %d sessions being ended", n)
	}
	if _, _, err := sp.Resume(context.Background(), id, token, "ada"); err == nil {
		t.Error("resumed after access was taken away")
	}
	if n := finish(); n != 1 || !ended(t, sp, id) {
		t.Errorf("ended %d", n)
	}
	if len(sp.held) != 0 {
		t.Errorf("held %v", sp.held)
	}
}

// TestUptimeKept: a session keeps the uptime of its start, however often
// it is resumed.
func TestUptimeKept(t *testing.T) {
	t.Parallel()
	clk := clock.NewFake(start)
	dir := filepath.Join(t.TempDir(), "spool")
	sp, _ := spoolAt(t, dir, clk, time.Minute, 0)
	sp.o.Uptime = func() time.Duration { return time.Hour }
	id, token := suspended(t, sp, "x")
	for range 2 {
		sp, _ = spoolAt(t, dir, clk, time.Minute, 0)
		sp.o.Uptime = func() time.Duration { return 2 * time.Hour }
		if err := sp.Recover(); err != nil {
			t.Fatal(err)
		}
		if up := sp.held[id].uptime; up != time.Hour {
			t.Errorf("held with an uptime of %s", up)
		}
		tp, frames, err := sp.Resume(context.Background(), id, token, "ada")
		if err != nil {
			t.Fatal(err)
		}
		if err := tp.(*tap).Suspend(frames + 1); err != nil {
			t.Fatal(err)
		}
		tp.Close(gateway.EndGateway)
	}
}
