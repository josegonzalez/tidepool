package recording

import (
	"slices"
	"testing"
)

// A session whose recording is kept on disk hands it to
// Options.Finished, for search (§7.30.1); one without a recording
// doesn't.
func TestFinishedGetsKeptRecordings(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ana := e.user("ana")
	e.server(ana, "dev", PolicyOutput)
	e.server(ana, "off", PolicyOff)
	c := e.dial(ana, "dev")
	runCmd(t, c, "echo hi")
	off := e.dial(ana, "off")
	runCmd(t, off, "echo hi")
	ids := e.waitEnded(2)
	var want []string
	for _, id := range ids {
		if s := e.session(id); s.Recording != nil {
			want = append(want, s.Recording.ID)
		}
	}
	e.mu.Lock()
	got := slices.Clone(e.finished)
	e.mu.Unlock()
	if len(want) != 1 || !slices.Equal(got, want) {
		t.Errorf("finished %v, want %v", got, want)
	}
}
