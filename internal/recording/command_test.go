package recording

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/josegonzalez/tidepool/internal/gateway"
)

// longCommand is a harmless start of maxCommand bytes and what it hides.
var longCommand = "true " + strings.Repeat("a", maxCommand-5) + "; hidden"

// TestCutCommand: a command line that isn't kept whole says so, with its
// full length, for the gateway's sessions, forwarded channels and the
// recording's header.
func TestCutCommand(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		command string
		bytes   int64
	}{
		"cut":           {longCommand, maxCommand + 8},
		"just fits":     {longCommand[:maxCommand], 0},
		"one byte over": {longCommand[:maxCommand+1], maxCommand + 1},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t)
			check := func(what, got string, n int64) {
				t.Helper()
				if got != tc.command[:maxCommand] || n != tc.bytes {
					t.Errorf("%s: %d bytes kept of %d, want %d", what, len(got), n, tc.bytes)
				}
			}
			tp := e.directTap("dev")
			if err := tp.Request(true, "exec", ssh.Marshal(struct{ Command string }{tc.command})); err != nil {
				t.Fatal(err)
			}
			tp.Close(gateway.EndTarget)
			sess := e.session(e.waitEnded(1)[0])
			check("the session", sess.Command, sess.CommandBytes)
			h, _ := e.cast(sess.Recording)
			check("the header", h.Command, h.CommandBytes)
			ft := e.forwardTap("fwd", KindForward, tc.command)
			id := ft.(*forwardTap).id
			ft.Close(gateway.EndTarget)
			sess = e.session(id)
			check("a forward", sess.Command, sess.CommandBytes)
		})
	}
}

// TestCutDirectCommand: the agent cuts a direct session's command line and
// says its length, also after a restart, and the control server cuts one
// that an agent sends whole.
func TestCutDirectCommand(t *testing.T) {
	t.Parallel()
	sp, _, _ := newSpool(t, PolicyOutput, 0)
	tp := sp.Open(context.Background(), directInfo())
	if err := tp.Request(true, "exec", ssh.Marshal(struct{ Command string }{longCommand})); err != nil {
		t.Fatal(err)
	}
	list, err := sp.List()
	if err != nil || len(list) != 1 || list[0].Command != longCommand[:maxCommand] || list[0].CommandBytes != int64(len(longCommand)) {
		t.Fatalf("list = %+v, %v", list, err)
	}
	b, _ := os.ReadFile(sp.CastPath(list[0].ID))
	if !strings.Contains(string(b), `"command_bytes":4104`) {
		t.Errorf("the recording starts with %.200s", b)
	}
	tp.Close(gateway.EndTarget)

	e := newEnv(t)
	u := e.user("ada")
	vm := e.server(u, "box", PolicyOutput)
	e.clock.Advance(time.Minute)
	for ref, tc := range map[string]struct {
		command     string
		said, bytes int64
	}{
		"cut":      {longCommand[:maxCommand], 9000, 9000},
		"whole":    {longCommand, 0, int64(len(longCommand))},
		"short":    {"ls", 0, 0},
		"tooshort": {"ls", 2, 0},
		"negative": {"ls", -5, 0},
	} {
		s, err := e.svc.StartDirect(e.ctx, vm, DirectStart{Ref: ref, Kind: KindExec, Login: directLogin(u), Command: tc.command,
			CommandBytes: tc.said, StartedAt: start.Add(30 * time.Second)})
		if err != nil {
			t.Fatal(err)
		}
		if got := e.session(s.ID); got.CommandBytes != tc.bytes || len(got.Command) != min(len(tc.command), maxCommand) {
			t.Errorf("%s: %d bytes kept of %d", ref, len(got.Command), got.CommandBytes)
		}
	}
}
