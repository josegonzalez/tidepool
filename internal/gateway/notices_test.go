package gateway

import (
	"strings"
	"testing"

	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/vms"
)

// noticed waits until n sessions of the server take notices.
func (e *env) noticed(n int) {
	e.t.Helper()
	eventually(e.t, "sessions taking notices", func() bool { return len(e.gw.notices.of(vmID)) == n })
}

const notice = "brave-otter stops for being idle in 15 minutes"

func TestNoticesReachSSHSessions(t *testing.T) {
	t.Parallel()
	tap := newFakeTap()
	e := newEnv(t, func(c *envConfig) { c.tap = tap })
	vera := e.user("vera", auth.RoleDeveloper)
	e.server(vera, "brave-otter", vms.StateRunning)
	c := e.mustDial("brave-otter", e.key(vera))
	sh := shell(t, c)
	cmd := command(t, c, "hang")
	// A file transfer takes none.
	sub := open(t, c, false)
	if err := sub.s.RequestSubsystem("sftp"); err != nil {
		t.Fatal(err)
	}
	e.noticed(2)
	if n := e.gw.Notify(vmID, notice); n != 2 {
		t.Fatalf("notified %d sessions, want 2", n)
	}
	sh.expect("tidepool: " + notice + "\r\n")
	cmd.expect("tidepool: " + notice + "\r\n")
	if !strings.Contains(cmd.err.String(), notice) {
		t.Errorf("a command's notice isn't on its stderr: %q", cmd.err.String())
	}
	// Another server's notices don't reach them.
	if n := e.gw.Notify("other", notice); n != 0 {
		t.Errorf("notified %d sessions of another server", n)
	}
	// Notices aren't recorded.
	for _, s := range tap.seen() {
		if strings.Contains(s, notice) {
			t.Errorf("the tap saw %q", s)
		}
	}
	_ = c.Close()
	e.noticed(0)
}

func TestNoticesReachWebSessions(t *testing.T) {
	t.Parallel()
	e, vera, _ := webEnv(t)
	w, err := e.openWeb(e.ctx, vera, vmID)
	if err != nil {
		t.Fatal(err)
	}
	out := readWeb(w)
	e.noticed(1)
	e.gw.Notify(vmID, notice)
	out.waitFor(t, "tidepool: "+notice)
	_ = w.Close()
	out.waitEnd(t)
	e.noticed(0)
}

func TestNoticesReachMoshSessions(t *testing.T) {
	t.Parallel()
	m := newFakeMosh(&MoshOpen{Term: "xterm-256color", Cols: 90, Rows: 20})
	e, _, _, bootstrap := moshEnv(t, m, vms.StateRunning)
	bootstrap()
	w := <-m.sessions
	out := readWeb(w)
	// The bootstrap's session is gone; the mosh session takes notices.
	e.noticed(1)
	e.gw.Notify(vmID, notice)
	out.waitFor(t, "tidepool: "+notice)
	_ = w.Close()
	out.waitEnd(t)
	e.noticed(0)
}
