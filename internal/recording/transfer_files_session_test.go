package recording

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/josegonzalez/tidepool/internal/gateway"
)

// script is a scripted transfer: the steps each side takes in turn, and
// the server's exit status once its steps are done.
type script struct {
	steps  []step
	status int
}

// serve is the server's side: it reads what the user sends, and writes
// its own steps.
func (sc script) serve(ch ssh.Channel) {
	for _, st := range sc.steps {
		switch st.from {
		case 'c':
			if _, err := io.ReadFull(ch, make([]byte, len(st.data))); err != nil {
				exit(ch, 1)
				return
			}
		case 's':
			_, _ = ch.Write(st.data)
		case 'e':
			_, _ = ch.Stderr().Write(st.data)
		}
	}
	exit(ch, sc.status)
}

// script sets the server's side of cmd's transfers.
func (d *testSSHD) script(cmd string, sc script) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.scripts == nil {
		d.scripts = map[string]script{}
	}
	d.scripts[cmd] = sc
}

// converse runs a scripted transfer on c ("sftp" asks for the
// subsystem): the user's side sends its steps, reading the server's in
// between, and it returns the exit status.
func (e *env) converse(c *ssh.Client, cmd string, sc script) int {
	e.t.Helper()
	e.sshd.script(cmd, sc)
	s, err := c.NewSession()
	if err != nil {
		e.t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	in, _ := s.StdinPipe()
	out, _ := s.StdoutPipe()
	errOut, _ := s.StderrPipe()
	if cmd == "sftp" {
		err = s.RequestSubsystem("sftp")
	} else {
		err = s.Start(cmd)
	}
	if err != nil {
		e.t.Fatal(err)
	}
	for i, st := range sc.steps {
		switch st.from {
		case 'c':
			_, _ = in.Write(st.data)
		default:
			r := out
			if st.from == 'e' {
				r = errOut
			}
			got := make([]byte, len(st.data))
			if _, err := io.ReadFull(r, got); err != nil || !bytes.Equal(got, st.data) {
				e.t.Fatalf("%s step %d: read %q, %v; want %q", cmd, i, got, err, st.data)
			}
		}
	}
	_ = in.Close()
	_, _ = io.Copy(io.Discard, out)
	if cmd == "sftp" {
		// A subsystem has no Wait.
		return 0
	}
	err = s.Wait()
	var ee *ssh.ExitError
	if errors.As(err, &ee) {
		return ee.ExitStatus()
	}
	if err != nil {
		e.t.Fatal(err)
	}
	return 0
}

// files reads a session's files.
func (e *env) files(id string) string {
	e.t.Helper()
	fs, err := e.svc.Files(e.ctx, id)
	if err != nil {
		e.t.Fatal(err)
	}
	return filesString(fs)
}

// The files of scp and sftp sessions are listed, whatever the policy,
// with no recording; stderr isn't part of the protocol.
func TestTransferFilesAreListed(t *testing.T) {
	t.Parallel()
	for _, policy := range []string{PolicyOff, PolicyOutput} {
		e := newEnv(t)
		ana := e.user("ana")
		e.server(ana, "dev", policy)
		c := e.dial(ana, "dev")
		transfers := []struct {
			cmd    string
			sc     script
			files  string
			status int
		}{
			{"scp -t /up", script{steps: scpSteps(se("motd\n"), svs("\x00"), scpFileSteps(true, "a.txt", "hello"))},
				"upload /up/a.txt 5/5 complete", 0},
			{"scp -r -f /srv/site", script{steps: scpSteps(cls("\x00"), svs("D0755 0 site\n"), cls("\x00"),
				scpFileSteps(false, "index.html", "<html>"), svs("E\n"), cls("\x00"))},
				"download /srv/site/index.html 6/6 complete", 0},
			{"scp -f /nope", script{steps: scpSteps(cls("\x00"), svs("\x01scp: /nope: No such file or directory\n")), status: 1},
				"download /nope 0/0 failed (scp: /nope: No such file or directory)", 1},
			{"scp -t /tmp/part", script{steps: scpSteps(svs("\x00"), cls("C0644 10 part\n"), svs("\x00"), cls("abcd")), status: 1},
				"upload /tmp/part 4/10 partial", 1},
			{"sftp", script{steps: []step{sftpHello, se("noise from the server"), sftpWelcome,
				sOpen(1, "/up/b.bin", fWrite), sHandle(1, "h"), sWrite(2, "h", 0, "data"), se("more noise"),
				sStatus(2, 0, ""), sClose(3, "h"), sStatus(3, 0, ""),
				sOpen(4, "/etc/shadow", fRead), sStatus(4, 3, "Permission denied")}},
				"upload /up/b.bin 4/4 complete; download /etc/shadow 0/0 failed (Permission denied)", 0},
		}
		for _, tr := range transfers {
			if status := e.converse(c, tr.cmd, tr.sc); status != tr.status {
				t.Errorf("%s: exit %d", tr.cmd, status)
			}
			id := e.waitEnded(1)[0]
			sess := e.session(id)
			if got := e.files(id); got != tr.files || sess.FilesIncomplete || sess.Recording != nil ||
				sess.Transfer != strings.Fields(tr.cmd)[0] {
				t.Errorf("%s %s: files %q, %+v", policy, tr.cmd, got, sess)
			}
		}
		// rsync lists no files; other sessions aren't transfers.
		if _, err := transfer(t, c, "rsync --server -e.LsfxC . /a", false, rsyncHi); err != nil {
			t.Fatal(err)
		}
		if out, _ := runCmd(t, c, "echo hi"); out != "hi\n" {
			t.Errorf("echo = %q", out)
		}
		for _, id := range e.waitEnded(2) {
			sess := e.session(id)
			want := ""
			if sess.Kind == KindExec && strings.HasPrefix(sess.Command, "rsync") {
				want = transferRsync
			}
			if got := e.files(id); got != "" || sess.Transfer != want || sess.FilesIncomplete ||
				want != "" && sess.Recording != nil {
				t.Errorf("%q: files %q, %+v", sess.Command, got, sess)
			}
		}
	}
}

// A transfer that stops speaking its protocol after its first message is
// recorded from there when its template records sessions, and its file
// list is marked incomplete either way. rsync is checked by its first
// message only.
func TestTransferThatStopsSpeakingIsRecordedFromThere(t *testing.T) {
	t.Parallel()
	shell := "$ whoami\nroot\n"
	for _, policy := range []string{PolicyOff, PolicyOutput} {
		e := newEnv(t)
		ana := e.user("ana")
		e.server(ana, "dev", policy)
		c := e.dial(ana, "dev")
		e.converse(c, "scp -t /tmp", script{steps: scpSteps(svs("\x00"), cls("C0644 5 a\n"), svs(shell))})
		e.converse(c, "sftp", script{steps: []step{sftpHello, sftpWelcome, sOpen(1, "/a", fRead), svs(shell)}})
		e.converse(c, "rsync --server -e.LsfxC . /a", script{steps: []step{cl(rsyncHi), sv(rsyncHi), svs(shell)}})
		for _, id := range e.waitEnded(3) {
			sess := e.session(id)
			if sess.Transfer == transferRsync {
				if sess.Recording != nil || sess.FilesIncomplete {
					t.Errorf("rsync: %+v", sess)
				}
				continue
			}
			files := e.files(id)
			if !sess.FilesIncomplete || sess.Transfer == transferSCP && files != "upload /tmp/a 0/5 unknown" ||
				sess.Transfer == transferSFTP && files != "" {
				t.Errorf("%s %s: files %q, %+v", policy, sess.Transfer, files, sess)
			}
			if policy == PolicyOff {
				if sess.Recording != nil {
					t.Errorf("%s recorded under off", sess.Transfer)
				}
				continue
			}
			if sess.Recording == nil {
				t.Errorf("%s isn't recorded", sess.Transfer)
				continue
			}
			_, evs := e.cast(sess.Recording)
			var out strings.Builder
			for _, ev := range evs {
				if ev[1] == EventOutput {
					out.WriteString(ev[2].(string))
				}
			}
			m := markers(evs)
			if out.String() != shell || len(m) != 3 ||
				m[1] != "the session stopped speaking the "+sess.Transfer+" protocol, so it is recorded from here" {
				t.Errorf("%s: output %q, markers %q", sess.Transfer, out.String(), m)
			}
		}
		if policy == PolicyOutput && strings.Count(e.logs.String(), "stopped speaking its protocol") != 2 {
			t.Errorf("logs %s", e.logs.String())
		}
	}
}

// A transfer past what the parser tracks, as sftp -R 2048 is, has an
// incomplete list but isn't recorded while it still speaks SFTP; one that
// then stops speaking it is recorded from there.
func TestTransferPastParserLimits(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ana := e.user("ana")
	e.server(ana, "dev", PolicyOutput)
	c := e.dial(ana, "dev")
	steps := []step{sftpHello, sftpWelcome, sOpen(1<<20, "/big", fRead), sHandle(1<<20, "h")}
	for i := range uint32(sftpMaxPending + 1) {
		steps = append(steps, cl(pkt(sftpRead, u32(i), str("h"), u64(uint64(i)), u32(1))))
	}
	for i := range uint32(sftpMaxPending + 1) {
		steps = append(steps, sv(pkt(sftpData, u32(i), str("x"))))
	}
	e.converse(c, "sftp", script{steps: steps})
	sess := e.session(e.waitEnded(1)[0])
	if sess.Recording != nil || !sess.FilesIncomplete {
		t.Errorf("past the limit: %+v", sess)
	}
	shell := "$ whoami\nroot\n"
	e.converse(c, "sftp", script{steps: append(steps, svs(shell))})
	sess = e.session(e.waitEnded(1)[0])
	if sess.Recording == nil || !sess.FilesIncomplete {
		t.Fatalf("not sftp past the limit: %+v", sess)
	}
	_, evs := e.cast(sess.Recording)
	var out strings.Builder
	for _, ev := range evs {
		if ev[1] == EventOutput {
			out.WriteString(ev[2].(string))
		}
	}
	// Recording starts with the write the parser stopped in.
	if !strings.HasSuffix(out.String(), shell) {
		t.Errorf("recorded %q", out.String())
	}
}

// A wrapper that answers SFTP's first message and then runs a shell is
// recorded from there, whichever side's text is read as a packet first:
// text read as a length is longer than any packet.
func TestSFTPThenShellIsRecorded(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ana := e.user("ana")
	e.server(ana, "dev", PolicyOutput)
	c := e.dial(ana, "dev")
	for _, tc := range []struct {
		step step
		want string
	}{
		// "/hom" is about 795MB, followed by 'e', an answer's type.
		{svs("/home/user\n"), "/home/user\n"},
		// "true" is about 1.95GB, followed by '\n', a request's type.
		{cls("true\n"), "$ "},
	} {
		e.converse(c, "sftp", script{steps: []step{sftpHello, sftpWelcome, tc.step, svs("$ ")}})
		sess := e.session(e.waitEnded(1)[0])
		if sess.Recording == nil || !sess.FilesIncomplete {
			t.Errorf("%q: %+v", tc.want, sess)
			continue
		}
		_, evs := e.cast(sess.Recording)
		var out strings.Builder
		for _, ev := range evs {
			if ev[1] == EventOutput {
				out.WriteString(ev[2].(string))
			}
		}
		// Recording starts with the write the parser stopped in.
		if !strings.HasSuffix(out.String(), tc.want+"$ ") && !strings.HasSuffix(out.String(), tc.want) {
			t.Errorf("recorded %q, want %q", out.String(), tc.want)
		}
	}
}

// The protocol check ignores stderr, so a noisy login doesn't make a real
// transfer recorded; a transfer that isn't one is recorded with what it
// wrote on stderr.
func TestTransferStderr(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ana := e.user("ana")
	e.server(ana, "dev", PolicyOutput)
	c := e.dial(ana, "dev")
	e.converse(c, "scp -t /tmp", script{steps: scpSteps(se("Last login: never\n"), svs("\x00"), scpFileSteps(true, "a", "x"))})
	if sess := e.session(e.waitEnded(1)[0]); sess.Recording != nil || sess.FilesIncomplete {
		t.Errorf("noisy scp: %+v", sess)
	}
	e.converse(c, "scp -f a", script{steps: scpSteps(se("warning\n"), svs("$ "))})
	sess := e.session(e.waitEnded(1)[0])
	if sess.Recording == nil {
		t.Fatal("a transfer that isn't one isn't recorded")
	}
	_, evs := e.cast(sess.Recording)
	var out strings.Builder
	for _, ev := range evs {
		if ev[1] == EventOutput {
			out.WriteString(ev[2].(string))
		}
	}
	// stdout and stderr are relayed apart, in either order.
	if got := out.String(); got != "warning\n$ " && got != "$ warning\n" {
		t.Errorf("recorded %q", out.String())
	}

	// A transfer that ends undecided having written only on stderr, as
	// a wrapper that answers on stderr would, is recorded from its
	// start with what it wrote.
	e.converse(c, "scp -f c2VjcmV0", script{steps: scpSteps(cls("\x00"), se("uid=0(root)\n"))})
	sess = e.session(e.waitEnded(1)[0])
	if sess.Recording == nil {
		t.Fatal("a transfer that wrote only on stderr isn't recorded")
	}
	_, evs = e.cast(sess.Recording)
	out.Reset()
	for _, ev := range evs {
		if ev[1] == EventOutput {
			out.WriteString(ev[2].(string))
		}
	}
	if out.String() != "uid=0(root)\n" {
		t.Errorf("stderr only: recorded %q", out.String())
	}
}

// Driven directly: a transfer whose parser gives up while its first
// message is still held is recorded from its start; one recorded from
// there whose recording can't be made ends; stderr reaches a recording.
func TestTransferParserFallbacks(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	scp := ssh.Marshal(execReq{Command: "scp -t /tmp"})

	// The sniffer still undecided (an acknowledgment then a stray
	// byte from the server, all at once), the parser not.
	tp := e.directTap("held")
	if err := tp.Request(true, "exec", scp); err != nil {
		t.Fatal(err)
	}
	if err := tp.Output([]byte("\x00\x00")); err != nil {
		t.Fatal(err)
	}
	if tp.cast == nil || !tp.fromStart || tp.sniff != nil {
		t.Errorf("held: cast %v, from start %v", tp.cast != nil, tp.fromStart)
	}
	if err := tp.Stderr([]byte("err\n")); err != nil {
		t.Fatal(err)
	}
	tp.Close(gateway.EndTarget)
	sess := e.session(e.waitEnded(1)[0])
	_, evs := e.cast(sess.Recording)
	var out strings.Builder
	for _, ev := range evs {
		if ev[1] == EventOutput {
			out.WriteString(ev[2].(string))
		}
	}
	if out.String() != "\x00\x00err\n" || !sess.FilesIncomplete {
		t.Errorf("held: recorded %q, %+v", out.String(), sess)
	}

	// Recording from here fails: the session ends.
	tp = e.directTap("full")
	if err := tp.Request(true, "exec", scp); err != nil {
		t.Fatal(err)
	}
	_ = tp.Output([]byte{0})
	_ = tp.Input([]byte("C0644 1 a\n"))
	e.svc.create = func(string) (File, error) { return nil, errors.New("disk full") }
	if err := tp.Output([]byte("$ ")); !errors.Is(err, refuseRecording) {
		t.Errorf("Output = %v", err)
	}
	tp.Close(gateway.EndTarget)
	if sess := e.session(e.waitEnded(1)[0]); sess.EndReason != EndRecordingFailed || sess.Recording != nil {
		t.Errorf("full: %+v", sess)
	}

	// A parser that gives up on the user's input records too.
	e.svc.create = func(path string) (File, error) { return openFile(path) }
	tp = e.directTap("input")
	if err := tp.Request(true, "exec", scp); err != nil {
		t.Fatal(err)
	}
	_ = tp.Output([]byte{0})
	_ = tp.Input([]byte("C0644 1 a\n"))
	_ = tp.Output([]byte{0})
	if err := tp.Input([]byte("a?")); err != nil || tp.cast == nil {
		t.Errorf("input: %v, cast %v", err, tp.cast != nil)
	}
	tp.Close(gateway.EndClient)
	e.waitEnded(1)
}

// A client sends its first bytes without waiting for its request's
// answer, so input can reach the tap before the session starts: it is
// checked and parsed when it does. Too much of it leaves the list
// incomplete.
func TestEarlyInput(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	sftp := ssh.Marshal(execReq{Command: "sftp"})
	tp := e.directTap("early")
	if err := tp.Input(sftpHello.data); err != nil {
		t.Fatal(err)
	}
	if err := tp.Request(true, "subsystem", sftp); err != nil {
		t.Fatal(err)
	}
	for _, st := range []step{sftpWelcome, sOpen(1, "/a", fWrite), sHandle(1, "h"), sClose(2, "h"), sStatus(2, 0, "")} {
		var err error
		if st.from == 'c' {
			err = tp.Input(st.data)
		} else {
			err = tp.Output(st.data)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	tp.Close(gateway.EndClient)
	id := e.waitEnded(1)[0]
	if sess := e.session(id); sess.Recording != nil || sess.FilesIncomplete || e.files(id) != "upload /a 0/0 complete" {
		t.Errorf("early: %+v, files %q", sess, e.files(id))
	}

	// Early input that isn't the protocol is caught at the start.
	tp = e.directTap("early-shell")
	_ = tp.Input([]byte("whoami\n"))
	if err := tp.Request(true, "subsystem", sftp); err != nil || tp.cast == nil {
		t.Errorf("early shell: %v, cast %v", err, tp.cast != nil)
	}
	tp.Close(gateway.EndClient)
	e.waitEnded(1)

	tp = e.directTap("flood")
	_ = tp.Input(sftpHello.data)
	_ = tp.Input(make([]byte, maxEarly))
	if err := tp.Request(true, "subsystem", sftp); err != nil {
		t.Fatal(err)
	}
	_ = tp.Output(sftpWelcome.data)
	tp.Close(gateway.EndClient)
	if sess := e.session(e.waitEnded(1)[0]); !sess.FilesIncomplete {
		t.Errorf("flood: %+v", sess)
	}
}

// Stored files come back in order, with the count past the cap.
func TestSaveFiles(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ana := e.user("ana")
	srv := e.server(ana, "dev", PolicyOff)
	e.openSession("s", ana.ID, srv, "")
	l := &fileLog{}
	for i := range MaxFiles + 3 {
		l.add(TransferFile{Path: fmt.Sprintf("/f/%d", i), Direction: DirUpload, Size: 2, Transferred: 1, Outcome: OutcomePartial})
	}
	l.files[0].fail("nope")
	err := e.st.Tx(context.Background(), func(tx *sql.Tx) error { return saveFiles(e.ctx, tx, "s", l) })
	if err != nil {
		t.Fatal(err)
	}
	fs, err := e.svc.Files(e.ctx, "s")
	if err != nil || len(fs) != MaxFiles || fileString(fs[0]) != "upload /f/0 1/2 failed (nope)" || fs[MaxFiles-1].Path != "/f/999" {
		t.Fatalf("files %d, %v", len(fs), err)
	}
	if sess := e.session("s"); sess.FilesOmitted != 3 || sess.FilesIncomplete {
		t.Errorf("%+v", sess)
	}
	if fs, err := e.svc.Files(e.ctx, "none"); err != nil || len(fs) != 0 {
		t.Errorf("no files = %v, %v", fs, err)
	}
}

// A transfer the server left open has an incomplete file list, since its
// files are kept when it ends.
func TestRecoverMarksTransferFilesIncomplete(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ana := e.user("ana")
	srv := e.server(ana, "dev", PolicyOff)
	for id, proto := range map[string]string{"scp": transferSCP, "sftp": transferSFTP, "rsync": transferRsync, "shell": ""} {
		e.openSession(id, ana.ID, srv, "")
		if _, err := e.st.DB().Exec(`UPDATE sessions SET transfer = ? WHERE id = ?`, nullString(proto), id); err != nil {
			t.Fatal(err)
		}
	}
	if n, err := e.svc.Recover(e.ctx); err != nil || n != 4 {
		t.Fatalf("Recover = %d, %v", n, err)
	}
	for id, want := range map[string]bool{"scp": true, "sftp": true, "rsync": false, "shell": false} {
		if sess := e.session(id); sess.FilesIncomplete != want || sess.EndReason != EndServerRestart {
			t.Errorf("%s: %+v", id, sess)
		}
	}
}
