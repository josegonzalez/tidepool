package recording

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/josegonzalez/tidepool/internal/gateway"
)

// shell opens a shell with a terminal of w by h on c and returns its
// stdin and the session.
func shell(t *testing.T, c *ssh.Client, w, h int) (*ssh.Session, io.WriteCloser, *syncBuf) {
	t.Helper()
	s, err := c.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	in, err := s.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out := newSyncBuf()
	s.Stdout, s.Stderr = out, out
	if err := s.RequestPty("xterm-256color", h, w, ssh.TerminalModes{}); err != nil {
		t.Fatal(err)
	}
	if err := s.Shell(); err != nil {
		t.Fatal(err)
	}
	return s, in, out
}

func TestShellIsRecorded(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ana := e.user("ana")
	id := e.server(ana, "dev", PolicyOutput)
	c := e.dial(ana, "dev")
	s, in, _ := shell(t, c, 100, 30)
	_, _ = io.WriteString(in, "hello\r")
	e.clock.Advance(2 * time.Second)
	if err := s.WindowChange(40, 120); err != nil {
		t.Fatal(err)
	}
	// The gateway relays the user's requests and data on their own
	// goroutines, and a window-change wants no answer: the exit below
	// could end the session before the tap sees the resize. Requests
	// are relayed in order, each seen by the tap first, so once a later
	// one is answered the resize is recorded.
	if _, err := s.SendRequest("env", true, ssh.Marshal(struct{ Name, Value string }{"LANG", "C"})); err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(in, "exit")
	if err := s.Wait(); err != nil {
		t.Fatalf("Wait = %v", err)
	}
	sess := e.session(e.waitEnded(1)[0])

	if sess.Kind != KindSSH || !sess.PTY || sess.TargetID != id || sess.TargetName != "dev" || sess.UserID != ana.ID ||
		sess.Username != "ana" || sess.Login != "ana" || sess.OwnerID != ana.ID || sess.Path != PathGateway {
		t.Errorf("session = %+v", sess)
	}
	if sess.EndReason != EndExit || sess.ExitStatus == nil || *sess.ExitStatus != 0 || sess.Live() {
		t.Errorf("ended %q with %v", sess.EndReason, sess.ExitStatus)
	}
	if sess.BytesIn != int64(len("hello\rexit")) || sess.BytesOut != sess.BytesIn {
		t.Errorf("bytes in %d out %d", sess.BytesIn, sess.BytesOut)
	}
	if sess.ClientAddr != "127.0.0.1" || !sess.StartedAt.Equal(start) || !sess.EndedAt.Equal(start.Add(2*time.Second)) {
		t.Errorf("client %q, %v - %v", sess.ClientAddr, sess.StartedAt, sess.EndedAt)
	}
	r := sess.Recording
	if r == nil || r.State != StateLocal || r.Policy != PolicyOutput {
		t.Fatalf("recording = %+v", r)
	}
	if want := filepath.Join("recordings", "2026", "12", "18", r.ID+".cast"); r.LocalPath != want {
		t.Errorf("path %q, want %q", r.LocalPath, want)
	}
	b, err := os.ReadFile(filepath.Join(e.dir, r.LocalPath))
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(b)
	if r.Size != int64(len(b)) || r.SHA256 != hex.EncodeToString(sum[:]) {
		t.Errorf("size %d sha %s, file %d %x", r.Size, r.SHA256, len(b), sum)
	}
	if info, _ := os.Stat(filepath.Join(e.dir, r.LocalPath)); info.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", info.Mode())
	}
	h, evs := e.cast(r)
	if h.Version != 2 || h.Width != 100 || h.Height != 30 || h.Timestamp != start.Unix() || h.Title != "ana on dev" ||
		h.Env["TERM"] != "xterm-256color" || h.Command != "" {
		t.Errorf("header = %+v", h)
	}
	if got := stream(evs, EventOutput); got != "hello\rexit" {
		t.Errorf("output %q", got)
	}
	if got := stream(evs, EventInput); got != "" {
		t.Errorf("input recorded under output: %q", got)
	}
	if got := stream(evs, EventResize); got != "120x40" {
		t.Errorf("resizes %q", got)
	}
	if got := markers(evs); len(got) != 2 || got[0] != "ssh session started" || evs[0][1] != EventMarker {
		t.Errorf("markers %q", got)
	}
	if got := lastMarker(evs); got != "session ended: exit 0" {
		t.Errorf("markers %q", got)
	}
	if last := evs[len(evs)-1]; last[0].(float64) != 2 {
		t.Errorf("last event at %v, want 2", last[0])
	}
	if got := e.audited(); !slices.Equal(got, []string{"session.start success", "session.end success"}) {
		t.Errorf("audited %q", got)
	}
	var n int
	if err := e.st.ReadDB().QueryRow(`SELECT count(*) FROM activity_events WHERE kind = 'session' AND owner_id = ?`, ana.ID).Scan(&n); err != nil || n != 2 {
		t.Errorf("activity entries %d, %v", n, err)
	}
	var summary string
	_ = e.st.ReadDB().QueryRow(`SELECT summary FROM activity_events WHERE action = 'session.end'`).Scan(&summary)
	if summary != "ssh session ended  2s" {
		t.Errorf("summary %q", summary)
	}
	var after, local int64
	var archive *int64
	_ = e.st.ReadDB().QueryRow(`SELECT archive_after, local_retention, archive_retention FROM recordings`).Scan(&after, &local, &archive)
	if after != 7*86400 || local != 30*86400 || archive != nil {
		t.Errorf("retention %d %d %v", after, local, archive)
	}
}

func TestInputIsRecordedWithATerminal(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ana := e.user("ana")
	e.server(ana, "dev", PolicyOutputInput)
	c := e.dial(ana, "dev")
	s, in, _ := shell(t, c, 80, 24)
	_, _ = io.WriteString(in, "ls\rexit")
	_ = s.Wait()
	sess := e.session(e.waitEnded(1)[0])
	_, evs := e.cast(sess.Recording)
	if got := stream(evs, EventInput); got != "ls\rexit" {
		t.Errorf("input %q", got)
	}
	if sess.Recording.Policy != PolicyOutputInput {
		t.Errorf("policy %q", sess.Recording.Policy)
	}
}

func TestCommandsAreRecorded(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ana := e.user("ana")
	e.server(ana, "dev", PolicyOutputInput)
	c := e.dial(ana, "dev")

	// Without a terminal, stdin is data, not keystrokes.
	s, _ := c.NewSession()
	s.Stdin = strings.NewReader("piped secret")
	out, err := s.Output("cat")
	if err != nil || string(out) != "piped secret" {
		t.Fatalf("cat = %q, %v", out, err)
	}
	if got, status := runCmd(t, c, "stderr oops"); got != "oops\n" || status != 0 {
		t.Errorf("stderr = %q, %d", got, status)
	}
	if _, status := runCmd(t, c, "exit 3"); status != 3 {
		t.Errorf("exit = %d", status)
	}
	if _, status := runCmd(t, c, "signal"); status != 137 {
		t.Errorf("signal = %d", status)
	}
	ids := e.waitEnded(4)
	byCmd := map[string]Session{}
	for _, id := range ids {
		sess := e.session(id)
		byCmd[sess.Command] = sess
	}
	cat := byCmd["cat"]
	if cat.Kind != KindExec || cat.PTY || cat.BytesIn != 12 || cat.BytesOut != 12 {
		t.Errorf("cat session = %+v", cat)
	}
	h, evs := e.cast(cat.Recording)
	if h.Command != "cat" || h.Width != 80 || h.Height != 24 || h.Env != nil {
		t.Errorf("header = %+v", h)
	}
	if got := stream(evs, EventOutput); got != "piped secret" {
		t.Errorf("output %q", got)
	}
	if got := stream(evs, EventInput); got != "" {
		t.Errorf("stdin without a terminal recorded: %q", got)
	}
	_, evs = e.cast(byCmd["stderr oops"].Recording)
	if got := stream(evs, EventOutput); got != "oops\n" {
		t.Errorf("stderr output %q", got)
	}
	ex := byCmd["exit 3"]
	if ex.EndReason != EndExit || ex.ExitStatus == nil || *ex.ExitStatus != 3 {
		t.Errorf("exit 3 ended %q %v", ex.EndReason, ex.ExitStatus)
	}
	sig := byCmd["signal"]
	if sig.EndReason != EndSignal || sig.ExitStatus != nil {
		t.Errorf("signal ended %q %v", sig.EndReason, sig.ExitStatus)
	}
	_, evs = e.cast(sig.Recording)
	if got := lastMarker(evs); got != "session ended: signal KILL" {
		t.Errorf("marker %q", got)
	}
}

func TestPolicyOffKeepsMetadataOnly(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ana := e.user("ana")
	e.server(ana, "off", PolicyOff)
	off := e.dial(ana, "off")
	if out, status := runCmd(t, off, "echo hi"); out != "hi\n" || status != 0 {
		t.Errorf("echo = %q, %d; logs %s", out, status, e.logs.String())
	}
	sess := e.session(e.waitEnded(1)[0])
	if sess.Recording != nil || sess.Kind != KindExec || sess.BytesOut != 3 || *sess.ExitStatus != 0 {
		t.Errorf("echo session = %+v", sess)
	}
	if entries, _ := os.ReadDir(e.dir); len(entries) != 0 {
		t.Errorf("files written: %v", entries)
	}
}

func TestClientLeavingClosesTheRecording(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ana := e.user("ana")
	e.server(ana, "dev", PolicyOutput)
	c := e.dial(ana, "dev")
	s, _ := c.NewSession()
	if err := s.Start("hang"); err != nil {
		t.Fatal(err)
	}
	<-e.sshd.hung
	e.clock.Advance(5 * time.Second)
	_ = c.Close()
	sess := e.session(e.waitEnded(1)[0])
	if sess.EndReason != gateway.EndClient || sess.ExitStatus != nil || sess.Recording.State != StateLocal {
		t.Errorf("ended %q %v, recording %+v", sess.EndReason, sess.ExitStatus, sess.Recording)
	}
	_, evs := e.cast(sess.Recording)
	if got := lastMarker(evs); got != "session ended: the client disconnected" {
		t.Errorf("marker %q", got)
	}
}

func TestServerGoingAwayClosesTheRecording(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ana := e.user("ana")
	e.server(ana, "dev", PolicyOutput)
	c := e.dial(ana, "dev")
	s, _ := c.NewSession()
	if err := s.Start("hang"); err != nil {
		t.Fatal(err)
	}
	<-e.sshd.hung
	e.sshd.closeAll()
	_ = s.Wait()
	sess := e.session(e.waitEnded(1)[0])
	// The gateway closes the user's connection when the server's goes;
	// the server still left first.
	if sess.EndReason != gateway.EndTarget || sess.Recording.State != StateLocal {
		t.Errorf("ended %q, recording %+v", sess.EndReason, sess.Recording)
	}
	_, evs := e.cast(sess.Recording)
	if got := lastMarker(evs); got != "session ended: the server closed the connection" {
		t.Errorf("marker %q", got)
	}
}

// The server can say that a command ended while its session goes on; one
// that Tidepool closes says so, next to the status.
func TestGatewayClosingClosesTheRecording(t *testing.T) {
	t.Parallel()
	for cmd, exited := range map[string]bool{"hang": false, "exit-hang": true} {
		t.Run(cmd, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t)
			ana := e.user("ana")
			e.server(ana, "dev", PolicyOutput)
			c := e.dial(ana, "dev")
			s, _ := c.NewSession()
			if err := s.Start(cmd); err != nil {
				t.Fatal(err)
			}
			<-e.sshd.hung
			e.gw.ProxyUnlinked(ana.ID)
			_ = s.Wait()
			sess := e.session(e.waitEnded(1)[0])
			if sess.EndReason != gateway.EndGateway || sess.Recording.State != StateLocal {
				t.Errorf("ended %q, recording %+v", sess.EndReason, sess.Recording)
			}
			if got := sess.ExitStatus != nil && *sess.ExitStatus == 0; got != exited {
				t.Errorf("exit status %v", sess.ExitStatus)
			}
			_, evs := e.cast(sess.Recording)
			if got := lastMarker(evs); got != "session ended: Tidepool closed the connection" {
				t.Errorf("marker %q", got)
			}
		})
	}
}

func TestRecordingThatCantStartRefusesTheSession(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ana := e.user("ana")
	e.server(ana, "dev", PolicyOutput)
	// The recordings folder can't be made.
	if err := os.WriteFile(filepath.Join(e.dir, Dir), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	c := e.dial(ana, "dev")
	out, status := runCmd(t, c, "echo hi")
	if status != 1 || !strings.Contains(out, "tidepool: the session can't be recorded right now") || strings.Contains(out, "hi\n") {
		t.Errorf("run = %q, %d", out, status)
	}
	if got := e.audited(); !slices.Equal(got, []string{"session.start failure recording_failed"}) {
		t.Errorf("audited %q", got)
	}
	if list, _ := e.svc.List(e.ctx, Filter{}); len(list) != 0 {
		t.Errorf("sessions %v", list)
	}
}

func TestLookupFailureRefusesTheSession(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ana := e.user("ana")
	e.lookupFn = func(gateway.Target) (TargetInfo, error) { return TargetInfo{}, errors.New("no such server") }
	c := e.dial(ana, "dev")
	out, status := runCmd(t, c, "echo hi")
	if status != 1 || !strings.Contains(out, "tidepool: the gateway couldn't start the session") {
		t.Errorf("run = %q, %d", out, status)
	}
}

// failingFile fails writes after its first (the header), or its Sync.
type failingFile struct {
	f         *os.File
	writes    int
	failWrite bool
	failSync  bool
}

func (f *failingFile) Write(p []byte) (int, error) {
	f.writes++
	if f.failWrite && f.writes > 1 {
		return 0, errors.New("no space left on device")
	}
	return f.f.Write(p)
}

func (f *failingFile) Sync() error {
	if f.failSync {
		return errors.New("i/o error")
	}
	return f.f.Sync()
}

func (f *failingFile) Truncate(n int64) error { return f.f.Truncate(n) }
func (f *failingFile) Close() error           { return f.f.Close() }

func TestWriteFailureEndsTheSession(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ana := e.user("ana")
	e.server(ana, "dev", PolicyOutput)
	e.svc.create = func(path string) (File, error) {
		f, err := openFile(path)
		return &failingFile{f: f, failWrite: true}, err
	}
	c := e.dial(ana, "dev")
	s, in, out := shell(t, c, 80, 24)
	_, _ = io.WriteString(in, "a")
	// The flush after FlushInterval fails, and the next output ends the
	// session.
	out.waitFor(t, "a")
	e.clock.Advance(FlushInterval)
	_, _ = io.WriteString(in, "b")
	err := s.Wait()
	var ee *ssh.ExitError
	if !errors.As(err, &ee) || ee.ExitStatus() != 1 || !strings.Contains(out.String(), "tidepool: the session can't be recorded") {
		t.Errorf("Wait = %v, output %q", err, out.String())
	}
	sess := e.session(e.waitEnded(1)[0])
	if sess.EndReason != EndRecordingFailed || sess.Recording.State != StateLocal {
		t.Errorf("ended %q, recording %+v", sess.EndReason, sess.Recording)
	}
	if got := e.audited(); !slices.Equal(got, []string{"session.start success", "session.end failure recording_failed"}) {
		t.Errorf("audited %q", got)
	}
}

func TestSyncFailureMarksTheSession(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ana := e.user("ana")
	e.server(ana, "dev", PolicyOutput)
	e.svc.create = func(path string) (File, error) {
		f, err := openFile(path)
		return &failingFile{f: f, failSync: true}, err
	}
	c := e.dial(ana, "dev")
	runCmd(t, c, "echo hi")
	sess := e.session(e.waitEnded(1)[0])
	if sess.EndReason != EndRecordingFailed {
		t.Errorf("ended %q", sess.EndReason)
	}
}

// syncBuf is a buffer safe to write and read from two goroutines.
type syncBuf struct {
	mu      sync.Mutex
	b       strings.Builder
	written chan struct{}
}

func newSyncBuf() *syncBuf { return &syncBuf{written: make(chan struct{}, 1)} }

func (b *syncBuf) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	n, err := b.b.Write(p)
	select {
	case b.written <- struct{}{}:
	default:
	}
	return n, err
}

// waitFor waits until the buffer holds exactly want, woken by each
// write.
func (b *syncBuf) waitFor(t *testing.T, want string) {
	t.Helper()
	timeout := time.After(10 * time.Second)
	for b.String() != want {
		select {
		case <-b.written:
		case <-timeout:
			t.Fatalf("output %q, want %q", b.String(), want)
		}
	}
}

func (b *syncBuf) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.String()
}
