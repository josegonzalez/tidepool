package gateway

import (
	"fmt"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/permissions"
	"github.com/josegonzalez/tidepool/internal/vms"
)

// activityLog records what Activity is told.
type activityLog struct {
	mu   sync.Mutex
	seen []string
}

func (a *activityLog) add(s string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.seen = append(a.seen, s)
}

func (a *activityLog) SessionOpened(id string) { a.add("open " + id) }
func (a *activityLog) SessionClosed(id string) { a.add("close " + id) }
func (a *activityLog) SessionInput(id string)  { a.add("input " + id) }

// count is how many times Activity was told s.
func (a *activityLog) count(s string) int {
	a.mu.Lock()
	defer a.mu.Unlock()
	n := 0
	for _, x := range a.seen {
		if x == s {
			n++
		}
	}
	return n
}

func TestActivityOfSessions(t *testing.T) {
	t.Parallel()
	act := &activityLog{}
	e := newEnv(t, func(c *envConfig) { c.activity = act })
	vera := e.user("vera", auth.RoleDeveloper)
	e.server(vera, "brave-otter", vms.StateRunning)
	c := e.mustDial("brave-otter", e.key(vera))
	if out, _, _ := run(t, c, "whoami"); out != "vera\n" {
		t.Fatalf("whoami = %q", out)
	}
	// The command's output counts; the session is told closed.
	eventually(t, "the session to close", func() bool { return act.count("close "+vmID) == 1 })
	if act.count("open "+vmID) != 1 || act.count("input "+vmID) != 1 {
		t.Fatalf("activity = %q", act.seen)
	}

	// A shell's input and its echo are passed on at most once a second.
	s, err := c.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	in, _ := s.StdinPipe()
	out, _ := s.StdoutPipe()
	if err := s.Shell(); err != nil {
		t.Fatal(err)
	}
	echo := func(msg string) {
		t.Helper()
		if _, err := io.WriteString(in, msg); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, len(msg))
		if _, err := io.ReadFull(out, buf); err != nil || string(buf) != msg {
			t.Fatalf("echo = %q, %v", buf, err)
		}
	}
	for i := range 5 {
		echo(fmt.Sprintf("line %d\n", i))
	}
	if act.count("open "+vmID) != 2 || act.count("input "+vmID) != 2 {
		t.Fatalf("activity = %q", act.seen)
	}
	e.clock.Advance(time.Second)
	echo("again\n")
	if got := act.count("input " + vmID); got != 3 {
		t.Fatalf("input told %d times after a second, want 3: %q", got, act.seen)
	}
	_ = s.Close()
	eventually(t, "the shell to close", func() bool { return act.count("close "+vmID) == 2 })
	for _, x := range act.seen {
		if !strings.HasSuffix(x, " "+vmID) {
			t.Errorf("told %q", x)
		}
	}
}

func TestActivityOfMosh(t *testing.T) {
	t.Parallel()
	act := &activityLog{}
	m := newFakeMosh(&MoshOpen{Term: "xterm-256color", Cols: 90, Rows: 20})
	e, vera, _, bootstrap := moshEnv(t, m, vms.StateRunning, func(c *envConfig) { c.activity = act })
	bootstrap()
	w := <-m.sessions
	out := readWeb(w)
	// The mosh session holds its bootstrap's slot: still one open, and
	// its input counts.
	eventually(t, "the bootstrap to close", func() bool { return e.gw.Conns() == 1 })
	before := act.count("input " + vmID)
	e.clock.Advance(time.Second)
	_, _ = w.Write([]byte("typed in mosh"))
	out.waitFor(t, "typed in mosh")
	if n := act.open(); n != 1 || act.count("input "+vmID) <= before {
		t.Fatalf("%d open, activity %q", n, act.seen)
	}
	_ = w.Close()
	out.waitEnd(t)
	eventually(t, "the slot to close", func() bool { return e.gw.Sessions(vera.ID) == 0 })
	eventually(t, "the mosh session to close", func() bool { return act.open() == 0 })
}

// open is how many sessions and forwards Activity was told are open.
func (a *activityLog) open() int {
	return a.count("open "+vmID) - a.count("close "+vmID)
}

func TestActivityOfForwards(t *testing.T) {
	t.Parallel()
	act := &activityLog{}
	e := newEnv(t, grant(permissions.Permissions{PortForwarding: true}), func(c *envConfig) { c.activity = act })
	vera := e.user("vera", auth.RoleDeveloper)
	e.server(vera, "brave-otter", vms.StateRunning)
	c := e.mustDial("brave-otter", e.key(vera))

	// A -L channel is open while it is.
	conn, err := c.Dial("tcp", "127.0.0.1:80")
	if err != nil {
		t.Fatal(err)
	}
	echo(t, conn, "hello")
	eventually(t, "the forward to count", func() bool { return act.open() == 1 })
	// Its data counts as input, at most once a second.
	before := act.count("input " + vmID)
	if before == 0 {
		t.Fatalf("the forward's data wasn't told: %q", act.seen)
	}
	echo(t, conn, "again")
	if got := act.count("input " + vmID); got != before {
		t.Fatalf("input told %d times within a second, want %d", got, before)
	}
	e.clock.Advance(time.Second)
	echo(t, conn, "later")
	if got := act.count("input " + vmID); got != before+1 {
		t.Fatalf("input told %d times after a second, want %d", got, before+1)
	}
	_ = conn.Close()
	eventually(t, "the forward to close", func() bool { return act.open() == 0 })

	// A held -R forward is open until it is canceled.
	ln, err := c.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	eventually(t, "the -R forward to count", func() bool { return act.open() == 1 })
	// The server's channels for it count, and their data too.
	go e.sshd.openRemote()
	rc, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	e.clock.Advance(time.Second)
	before = act.count("input " + vmID)
	echo(t, rc, "hello -R")
	if n := act.open(); n != 2 || act.count("input "+vmID) <= before {
		t.Fatalf("%d open, activity %q", n, act.seen)
	}
	_ = rc.Close()
	eventually(t, "the -R channel to close", func() bool { return act.open() == 1 })
	_ = ln.Close()
	eventually(t, "the canceled forward to close", func() bool { return act.open() == 0 })
	// A cancel of nothing held counts nothing.
	if _, _, err := c.SendRequest(reqTCPIPCancel, true, ssh.Marshal(struct {
		Addr string
		Port uint32
	}{"127.0.0.1", 4242})); err != nil {
		t.Fatal(err)
	}
	if n := act.open(); n != 0 {
		t.Fatalf("%d open after a stray cancel", n)
	}
	// A forward asked for without a reply isn't known to be granted, so
	// it counts for nothing, refused (port 1) or not.
	for _, port := range []uint32{1, 0} {
		if _, _, err := c.SendRequest(reqTCPIPForward, false, ssh.Marshal(struct {
			Addr string
			Port uint32
		}{"127.0.0.1", port})); err != nil {
			t.Fatal(err)
		}
	}
	// Requests are handled in order: once this one is answered, so were
	// those.
	if _, _, err := c.SendRequest(reqTCPIPCancel, true, ssh.Marshal(struct {
		Addr string
		Port uint32
	}{"127.0.0.1", 4242})); err != nil {
		t.Fatal(err)
	}
	if n := act.open(); n != 0 {
		t.Fatalf("%d open after forwards without replies", n)
	}

	// A held forward also closes when the connection ends.
	if _, err := c.Listen("tcp", "127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the -R forward to count", func() bool { return act.open() == 1 })
	_ = c.Close()
	eventually(t, "the connection's forward to close", func() bool { return act.open() == 0 })
}
