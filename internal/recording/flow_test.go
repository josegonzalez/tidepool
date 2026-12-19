package recording

import (
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// A session whose connection ran a connect flow first (the menu, or
// waiting for a server) is recorded like any other: the recording sees
// the terminal and the shell the client asked for during the flow.
func TestSessionAfterAConnectFlowIsRecorded(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ana := e.user("ana")
	e.server(ana, "dev", PolicyOutputInput)
	c := e.dial(ana, "flow-dev")
	s, in, _ := shell(t, c, 100, 30)
	_, _ = io.WriteString(in, "hi\r")
	_, _ = io.WriteString(in, "exit")
	if err := s.Wait(); err != nil {
		t.Fatalf("Wait = %v", err)
	}
	sess := e.session(e.waitEnded(1)[0])
	if sess.Kind != KindSSH || !sess.PTY || sess.TargetName != "dev" || sess.EndReason != EndExit || sess.Recording == nil {
		t.Fatalf("session = %+v", sess)
	}
	h, evs := e.cast(sess.Recording)
	if h.Width != 100 || h.Height != 30 || stream(evs, EventInput) != "hi\rexit" || !strings.Contains(stream(evs, EventOutput), "hi") {
		t.Errorf("header %+v, events %v", h, evs)
	}
}

// A recording that can't start refuses the session after the flow too.
func TestRecordingThatCantStartRefusesAfterAConnectFlow(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ana := e.user("ana")
	e.server(ana, "dev", PolicyOutput)
	if err := os.WriteFile(filepath.Join(e.dir, Dir), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	c := e.dial(ana, "flow-dev")
	out, status := runCmd(t, c, "echo hi")
	if status != 1 || !strings.Contains(out, "tidepool: the session can't be recorded right now") || strings.Contains(out, "hi\n") {
		t.Errorf("run = %q, %d", out, status)
	}
	if got := e.audited(); !slices.Equal(got, []string{"session.start failure recording_failed"}) {
		t.Errorf("audited %q", got)
	}
}

// Sessions the client opened while the flow ran wait for it, and are
// recorded like any other once it ends.
func TestSessionsQueuedDuringAConnectFlowAreRecorded(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ana := e.user("ana")
	e.server(ana, "dev", PolicyOutput)
	c := e.dial(ana, "gate-dev")
	first := make(chan string, 1)
	go func() {
		out, _ := runCmd(t, c, "echo one")
		first <- out
	}()
	// The second session is opened once the first is waiting on the
	// flow; its open waits with it.
	<-e.flowing
	queued := make(chan string, 1)
	go func() {
		out, _ := runCmd(t, c, "echo two")
		queued <- out
	}()
	close(e.gate)
	if out := <-first; !strings.Contains(out, "one") {
		t.Errorf("first = %q", out)
	}
	if out := <-queued; !strings.Contains(out, "two") {
		t.Errorf("queued = %q", out)
	}
	var commands []string
	for _, id := range e.waitEnded(2) {
		sess := e.session(id)
		if sess.Recording == nil || sess.Recording.State != StateLocal {
			t.Errorf("session %+v", sess)
		}
		commands = append(commands, sess.Command)
	}
	slices.Sort(commands)
	if !slices.Equal(commands, []string{"echo one", "echo two"}) {
		t.Errorf("commands %q", commands)
	}
}
