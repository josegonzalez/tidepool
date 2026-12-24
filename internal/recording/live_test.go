package recording

import (
	"io"
	"slices"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/gateway"
)

func TestJoinsAreRecorded(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ana := e.user("ana")
	id := e.server(ana, "dev", PolicyOutput)
	c := e.dial(ana, "dev")
	s, in, out := shell(t, c, 100, 30)
	var info gateway.LiveInfo
	deadline := time.Now().Add(10 * time.Second)
	for {
		if live := e.gw.LiveOn(id); len(live) == 1 {
			info = live[0]
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the session didn't go live")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if info.OwnerID != ana.ID || info.UserID != ana.ID {
		t.Errorf("live = %+v", info)
	}
	w, err := e.gw.Join(e.ctx, gateway.JoinRequest{User: ana, SessionID: info.ID})
	if err != nil {
		t.Fatal(err)
	}
	out.waitFor(t, "tidepool: ana joined this session (view-only)\r\n")
	w.Close()
	_, _ = io.WriteString(in, "exit")
	if err := s.Wait(); err != nil {
		t.Fatal(err)
	}
	sess := e.session(e.waitEnded(1)[0])
	if sess.ID != info.ID {
		t.Errorf("live id %q, session %q", info.ID, sess.ID)
	}
	_, evs := e.cast(sess.Recording)
	got := markers(evs)
	want := []string{"ssh session started", "ana joined (view-only)", "ana left", "session ended: exit 0"}
	if !slices.Equal(got, want) {
		t.Errorf("markers %q, want %q", got, want)
	}
	// The audit entries name the terminal session as "session", which
	// the audit log keeps, and the live view's name its recording too.
	e.rec.Flush()
	for action, rid := range map[string]string{"session.start": sess.Recording.ID, "session.end": sess.Recording.ID,
		"session.join": sess.Recording.ID, "session.leave": sess.Recording.ID} {
		var n int
		if err := e.st.DB().QueryRow(`SELECT count(*) FROM audit_events WHERE action = ?
			AND json_extract(details, '$.session') = ? AND json_extract(details, '$.recording_id') = ?`,
			action, sess.ID, rid).Scan(&n); err != nil || n != 1 {
			t.Errorf("%d %s entries naming the session, %v", n, action, err)
		}
	}
}

func TestLiveTapBeforeAndAfter(t *testing.T) {
	t.Parallel()
	tp := &tap{}
	if id, owner := tp.LiveSession(); id != "" || owner != "" {
		t.Errorf("before start: %q %q", id, owner)
	}
	if err := tp.Marker("nothing"); err != nil {
		t.Errorf("Marker without a recording: %v", err)
	}
	if id := tp.LiveRecording(); id != "" {
		t.Errorf("LiveRecording without a recording = %q", id)
	}
}
