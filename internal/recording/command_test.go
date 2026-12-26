package recording

import (
	"context"
	"errors"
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
		// transfer is what the agent says, and kept what is kept of it.
		transfer, kept string
	}{
		"cut":      {longCommand[:maxCommand], 9000, 9000, "", ""},
		"whole":    {longCommand, 0, int64(len(longCommand)), "", ""},
		"short":    {"ls", 0, 0, "", ""},
		"negative": {"ls", -5, 0, "", ""},
		"latin1":   {"\ufffd\ufffd", 2, 2, "", ""},
		"noscp":    {"scp -f /a", 5000, 5000, "", ""},
		"scp":      {"scp -v -v", 5000, 5000, transferSCP, transferSCP},
		"rsync":    {"rsync --server", 5000, 5000, transferRsync, transferRsync},
		"wholels":  {"ls", 0, 0, transferSCP, ""},
		"wholescp": {"scp -f /a", 0, 0, "", transferSCP},
	} {
		s, err := e.svc.StartDirect(e.ctx, vmID(vm), DirectStart{Ref: ref, Kind: KindExec, Login: directLogin(u), Command: tc.command,
			CommandBytes: tc.said, Transfer: tc.transfer, StartedAt: start.Add(30 * time.Second)})
		if err != nil {
			t.Fatal(err)
		}
		if got := e.session(s.ID); got.CommandBytes != tc.bytes || len(got.Command) != min(len(tc.command), maxCommand) {
			t.Errorf("%s: %d bytes kept of %d", ref, len(got.Command), got.CommandBytes)
		} else if got.Transfer != tc.kept || got.UnlistedTransfer() {
			t.Errorf("%s: transfer = %q, want %q", ref, got.Transfer, tc.kept)
		}
	}
	if _, err := e.svc.StartDirect(e.ctx, vmID(vm), DirectStart{Ref: "bad", Kind: KindExec, Login: directLogin(u), Transfer: "ftp"}); !errors.Is(err, ErrDirectInvalid) {
		t.Errorf("an unknown protocol: %v", err)
	}
}

// TestCutDirectTransferListsItsFiles: a direct scp whose command was cut
// keeps its file list, also when its agent doesn't say that it is one.
func TestCutDirectTransferListsItsFiles(t *testing.T) {
	t.Parallel()
	command := "scp" + strings.Repeat(" -v", maxCommand) + " -t /tmp"
	sp, _, _ := newSpool(t, PolicyOutput, 0)
	tp := sp.Open(context.Background(), directInfo())
	if err := tp.Request(true, "exec", ssh.Marshal(struct{ Command string }{command})); err != nil {
		t.Fatal(err)
	}
	list, err := sp.List()
	if err != nil || len(list) != 1 || list[0].Transfer != transferSCP || list[0].CommandBytes != int64(len(command)) {
		t.Fatalf("list = %+v, %v", list, err)
	}
	tp.Close(gateway.EndTarget)

	e := newEnv(t)
	u := e.user("ada")
	vm := e.server(u, "box", PolicyOutput)
	files := []TransferFile{{Path: "/tmp/a", Direction: DirUpload, Size: 3, Transferred: 3, Outcome: OutcomeComplete}}
	for ref, tc := range map[string]struct {
		transfer, kept string
		end            DirectEnd
		files          int
	}{
		"said":       {transferSCP, transferSCP, DirectEnd{Files: files}, 1},
		"notsaid":    {"", transferSCP, DirectEnd{Files: files}, 1},
		"incomplete": {"", transferSCP, DirectEnd{FilesIncomplete: true}, 0},
		"nofiles":    {"", "", DirectEnd{}, 0},
	} {
		s, err := e.svc.StartDirect(e.ctx, vmID(vm), DirectStart{Ref: ref, Kind: KindExec, Login: directLogin(u), Command: list[0].Command,
			CommandBytes: list[0].CommandBytes, Transfer: tc.transfer})
		if err != nil {
			t.Fatal(err)
		}
		tc.end.Reason = EndExit
		if err := e.svc.EndDirect(e.ctx, vmID(vm), s.ID, tc.end); err != nil {
			t.Fatal(err)
		}
		got, err := e.svc.Files(e.ctx, s.ID)
		if sess := e.session(s.ID); err != nil || len(got) != tc.files || sess.Transfer != tc.kept || sess.FilesIncomplete != tc.end.FilesIncomplete {
			t.Errorf("%s: files %+v, transfer %q, incomplete %v, %v", ref, got, sess.Transfer, sess.FilesIncomplete, err)
		}
	}
}

// TestCutCommandBytes: bytes that aren't UTF-8 are kept as U+FFFD, within
// the limit, so they neither vanish nor hide that something was cut.
func TestCutCommandBytes(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		in, want string
		bytes    int64
	}{
		"whole":         {"echo \xe9\xe8!", "echo \ufffd\ufffd!", 0},
		"latin-1":       {strings.Repeat("\xe9", 5000), strings.Repeat("\ufffd", maxCommand/3), 5000},
		"grows too big": {strings.Repeat("\xe9", 2000), strings.Repeat("\ufffd", maxCommand/3), 2000},
		"a split rune":  {strings.Repeat("a", maxCommand-1) + "é", strings.Repeat("a", maxCommand-1), maxCommand + 1},
	} {
		if got, n := cutCommand(tc.in); got != tc.want || n != tc.bytes {
			t.Errorf("%s: %.20q (%d bytes) of %d", name, got, len(got), n)
		}
	}
	if !(Session{Kind: KindExec, Command: "scp -f /a"}).UnlistedTransfer() || (Session{Kind: KindExec, Command: "scp -f /a", CommandBytes: 9}).UnlistedTransfer() {
		t.Error("UnlistedTransfer doesn't tell a cut command from a whole one")
	}
}
