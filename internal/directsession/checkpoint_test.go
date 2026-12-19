package directsession

import (
	"encoding/json"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/gateway"
)

// TestServerSavesQuietSessions saves a session that printed less than
// ackEvery once checkpointEvery has passed, so its recording is sent.
func TestServerSavesQuietSessions(t *testing.T) {
	t.Parallel()
	path := filepath.Join(socketDir(t), "s.sock")
	clk := clock.NewFake(time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC))
	rs := newResumer()
	serve(t, path, rs, clk)
	c := dialT(t, path)
	_ = WriteJSON(c, FrameHello, Hello{Request: RequestShell})
	expect(t, c, FrameAccept)
	tap := <-rs.taps
	// The ticker is waiting before anything is unsaved: a tick saves
	// nothing.
	if err := clk.BlockUntil(t.Context(), 1); err != nil {
		t.Fatal(err)
	}
	clk.Advance(checkpointEvery)
	_ = WriteFrame(c, FrameOutput, []byte("$ "))
	for {
		if _, out, _, _ := tap.saw(); out != "" {
			break
		}
		runtime.Gosched()
	}
	clk.Advance(checkpointEvery)
	var a Ack
	if err := json.Unmarshal(expect(t, c, FrameAck), &a); err != nil || a.Frames != 1 {
		t.Errorf("ack = %+v, %v", a, err)
	}
	tap.mu.Lock()
	if len(tap.checkpoints) != 1 || tap.checkpoints[0] != 1 {
		t.Errorf("checkpoints = %v", tap.checkpoints)
	}
	tap.mu.Unlock()
	_ = WriteJSON(c, FrameClose, Close{Reason: gateway.EndClient})
	if r := <-tap.closed; r != gateway.EndClient {
		t.Errorf("reason = %q", r)
	}
}
