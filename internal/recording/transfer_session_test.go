package recording

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

// Client messages of the transfer protocols.
var (
	scpFile   = []byte("C0644 5 notes.txt\nhello\x00")
	sftpInitP = []byte{0, 0, 0, 5, 1, 0, 0, 0, 3}
	rsyncHi   = []byte{31, 0, 0, 0}
)

// transfer runs cmd on c ("sftp" asks for the subsystem), with a
// terminal when pty is set, sends in and closes its input, and returns
// its output and how it exited.
func transfer(t *testing.T, c *ssh.Client, cmd string, pty bool, in []byte) (string, error) {
	t.Helper()
	s, err := c.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	// One writer for both streams: a bytes.Buffer read into from two
	// goroutines loses what one of them read.
	out := newSyncBuf()
	s.Stdout, s.Stderr = out, out
	s.Stdin = bytes.NewReader(in)
	if pty {
		if err := s.RequestPty("xterm", 24, 80, ssh.TerminalModes{}); err != nil {
			t.Fatal(err)
		}
	}
	if cmd == "sftp" {
		// A subsystem isn't started as a command is; its streams are
		// read and written by hand.
		s.Stdin, s.Stdout, s.Stderr = nil, nil, nil
		w, _ := s.StdinPipe()
		r, _ := s.StdoutPipe()
		if err := s.RequestSubsystem("sftp"); err != nil {
			t.Fatal(err)
		}
		_, _ = w.Write(in)
		_ = w.Close()
		b, err := io.ReadAll(r)
		return string(b), err
	}
	if err := s.Start(cmd); err != nil {
		t.Fatal(err)
	}
	err = s.Wait()
	return out.String(), err
}

// casts lists the recording files written.
func (e *env) casts() []string {
	var out []string
	_ = filepath.WalkDir(e.dir, func(path string, d os.DirEntry, err error) error {
		if err == nil && filepath.Ext(path) == ".cast" {
			out = append(out, path)
		}
		return nil
	})
	return out
}

func TestRealTransfersAreNotRecorded(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ana := e.user("ana")
	e.server(ana, "dev", PolicyOutputInput)
	c := e.dial(ana, "dev")
	for _, tr := range []struct {
		cmd  string
		in   []byte
		want string
	}{
		{"scp -t /tmp", scpFile, "\x00" + string(scpFile)},
		{"scp -f notes.txt", []byte{0}, "C0644 5 notes.txt\nhello\x00"},
		{"sftp", append(sftpInitP, "more"...), "\x00\x00\x00\x05\x02\x00\x00\x00\x03more"},
		{"rsync --server -vlogDtpre.iLsfxCIvu . /dest/", append(rsyncHi, "files"...), "\x1f\x00\x00\x00" + string(rsyncHi) + "files"},
	} {
		if out, err := transfer(t, c, tr.cmd, false, tr.in); err != nil || out != tr.want {
			t.Errorf("%s = %q, %v", tr.cmd, out, err)
		}
	}
	for _, id := range e.waitEnded(4) {
		if sess := e.session(id); sess.Recording != nil || sess.BytesIn == 0 || sess.BytesOut == 0 {
			t.Errorf("%s %q: %+v", sess.Kind, sess.Command, sess)
		}
	}
	if got := e.casts(); len(got) != 0 {
		t.Errorf("recordings written: %q", got)
	}
}

// Commands that only look like transfers, and transfers with a terminal,
// are recorded under the policy.
func TestTransferBypassesAreRecorded(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ana := e.user("ana")
	e.server(ana, "dev", PolicyOutput)
	c := e.dial(ana, "dev")
	cmds := []string{"scp -t /tmp; bash -il", "scp -t /tmp && bash", "scp -t $(bash)", "rsync --server -e . /a | bash",
		"/usr/bin/scp -t /tmp"}
	for _, cmd := range cmds {
		// The test server doesn't know every one of them; they still
		// start.
		_, _ = transfer(t, c, cmd, false, scpFile)
	}
	if _, err := transfer(t, c, "scp -t /tmp", true, scpFile); err != nil {
		t.Errorf("scp with a terminal: %v", err)
	}
	for _, id := range e.waitEnded(len(cmds) + 1) {
		sess := e.session(id)
		if sess.Recording == nil {
			t.Errorf("%q (pty %v) isn't recorded", sess.Command, sess.PTY)
			continue
		}
		if _, evs := e.cast(sess.Recording); len(evs) < 3 {
			t.Errorf("%q: events %v", sess.Command, evs)
		}
	}
}

// A transfer whose server is a shell instead is recorded from its start,
// with what it sent before that was known.
func TestTransfersThatArentAreRecorded(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ana := e.user("ana")
	e.server(ana, "dev", PolicyOutputInput)
	e.sshd.swap.Store(true)
	c := e.dial(ana, "dev")
	for _, tr := range []struct{ cmd, in string }{
		{"scp -t /tmp", "id\n"},
		{"sftp", "whoami\n"},
		{"rsync --server -e.LsfxC . /a", "ls\n"},
	} {
		if out, err := transfer(t, c, tr.cmd, false, []byte(tr.in)); err != nil || out != "$ "+tr.in {
			t.Errorf("%s = %q, %v", tr.cmd, out, err)
		}
	}
	for _, id := range e.waitEnded(3) {
		sess := e.session(id)
		if sess.Recording == nil || sess.Recording.Policy != PolicyOutputInput || sess.Recording.State != StateLocal {
			t.Errorf("%q: recording %+v", sess.Command, sess.Recording)
			continue
		}
		h, evs := e.cast(sess.Recording)
		var out strings.Builder
		for _, ev := range evs {
			if ev[1] == EventOutput {
				out.WriteString(ev[2].(string))
			}
			if ev[1] == EventInput {
				t.Errorf("%q: input recorded without a terminal", sess.Command)
			}
		}
		proto := strings.Fields(sess.Command)[0]
		m := markers(evs)
		if h.Timestamp != sess.StartedAt.Unix() || !strings.HasPrefix(out.String(), "$ ") ||
			len(m) != 3 || m[0] != sess.Kind+" session started" ||
			m[1] != "the session didn't speak the "+proto+" protocol, so it is recorded" {
			t.Errorf("%q: header %+v, output %q, markers %q", sess.Command, h, out.String(), m)
		}
	}
	if !strings.Contains(e.logs.String(), "didn't speak its protocol") {
		t.Errorf("logs %s", e.logs.String())
	}
}

// A transfer still undecided after sniffTimeout, or when it ends with
// output that isn't its protocol, is recorded.
func TestUndecidedTransfersAreRecorded(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ana := e.user("ana")
	e.server(ana, "dev", PolicyOutput)
	c := e.dial(ana, "dev")

	s, _ := c.NewSession()
	in, _ := s.StdinPipe()
	var out bytes.Buffer
	s.Stdout = &out
	if err := s.Start("scp -f notes.txt"); err != nil {
		t.Fatal(err)
	}
	// The exec request was seen before Start returned, so the timer runs.
	e.clock.Advance(sniffTimeout)
	_, _ = in.Write([]byte{0})
	_ = in.Close()
	if err := s.Wait(); err != nil {
		t.Fatal(err)
	}
	if _, err := transfer(t, c, "scp -t /x/partial", false, nil); err != nil {
		t.Fatal(err)
	}
	for _, id := range e.waitEnded(2) {
		sess := e.session(id)
		if sess.Recording == nil {
			t.Errorf("%q isn't recorded", sess.Command)
			continue
		}
		_, evs := e.cast(sess.Recording)
		if len(evs) < 4 {
			t.Errorf("%q: events %v", sess.Command, evs)
		}
	}
}

// When the recording of a transfer that isn't one can't be made, the
// session ends.
func TestTransferThatCantBeRecordedEnds(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ana := e.user("ana")
	e.server(ana, "dev", PolicyOutput)
	e.svc.create = func(string) (File, error) { return nil, errors.New("disk full") }
	c := e.dial(ana, "dev")
	e.sshd.swap.Store(true)
	out, err := transfer(t, c, "scp -t /tmp", false, nil)
	var ee *ssh.ExitError
	if !errors.As(err, &ee) || ee.ExitStatus() != 1 || !strings.Contains(out, "can't be recorded") {
		t.Errorf("scp = %q, %v", out, err)
	}

	// Found out at the timeout, it ends at the next byte either way.
	e.sshd.swap.Store(false)
	s, _ := c.NewSession()
	in, _ := s.StdinPipe()
	s.Stdout, s.Stderr = io.Discard, io.Discard
	if err := s.Start("scp -f notes.txt"); err != nil {
		t.Fatal(err)
	}
	e.clock.Advance(sniffTimeout)
	_, _ = in.Write([]byte{0})
	if err := s.Wait(); !errors.As(err, &ee) || ee.ExitStatus() != 1 {
		t.Errorf("Wait = %v", err)
	}
	for _, id := range e.waitEnded(2) {
		if sess := e.session(id); sess.EndReason != EndRecordingFailed || sess.Recording != nil {
			t.Errorf("%q: %+v", sess.Command, sess)
		}
	}
}

// Shell, exec and subsystem requests the gateway can't read are refused,
// so a lenient server can't run them unrecorded.
func TestUnreadableRequestsAreRefused(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ana := e.user("ana")
	e.server(ana, "dev", PolicyOff)
	c := e.dial(ana, "dev")
	for _, r := range []struct {
		typ     string
		payload []byte
	}{{"shell", []byte("x")}, {"exec", []byte{0, 0, 0, 9, 'l'}}, {"subsystem", []byte{1}}} {
		ch, reqs, err := c.OpenChannel("session", nil)
		if err != nil {
			t.Fatal(err)
		}
		status := make(chan uint32, 1)
		go func() {
			for req := range reqs {
				var m struct{ Status uint32 }
				if req.Type == "exit-status" && ssh.Unmarshal(req.Payload, &m) == nil {
					status <- m.Status
				}
			}
			close(status)
		}()
		_, _ = ch.SendRequest(r.typ, true, r.payload)
		errOut, _ := io.ReadAll(ch.Stderr())
		if got, ok := <-status; !ok || got != 1 || !strings.Contains(string(errOut), "couldn't start the session") {
			t.Errorf("%s: status %d %v, stderr %q", r.typ, got, ok, errOut)
		}
		_ = ch.Close()
	}
	if list, _ := e.svc.List(e.ctx, Filter{}); len(list) != 0 {
		t.Errorf("sessions %+v", list)
	}
}

// transfer is the test server's scp, sftp and rsync (testSSHD).
func (d *testSSHD) transfer(ch ssh.Channel, name, arg string) {
	switch {
	case strings.HasSuffix(arg, "/partial"):
		_, _ = io.WriteString(ch, "C0644 1 x")
		exit(ch, 0)
		return
	case d.swap.Load():
		_, _ = io.WriteString(ch, "$ ")
	case name == "sftp":
		init := make([]byte, 9)
		if _, err := io.ReadFull(ch, init); err != nil {
			exit(ch, 1)
			return
		}
		_, _ = ch.Write([]byte{0, 0, 0, 5, 2, 0, 0, 0, 3})
	case name == "rsync":
		_, _ = ch.Write([]byte{31, 0, 0, 0})
	case strings.Contains(arg, "-t"):
		_, _ = ch.Write([]byte{0})
	default:
		// scp -f: the client acknowledges first.
		ack := make([]byte, 1)
		if _, err := io.ReadFull(ch, ack); err != nil {
			exit(ch, 1)
			return
		}
		_, _ = io.WriteString(ch, "C0644 5 notes.txt\nhello\x00")
	}
	_, _ = io.Copy(ch, ch)
	exit(ch, 0)
}
