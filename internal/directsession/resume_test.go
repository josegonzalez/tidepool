package directsession

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/gateway"
)

// waitTime bounds a test's wait for what should happen at once, so a miss
// fails the test rather than hangs the package.
const waitTime = 30 * time.Second

// recv receives from ch, failing the test when nothing comes in waitTime.
func recv[T any](t *testing.T, ch <-chan T, what string) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(waitTime):
		t.Fatalf("nothing came for %s in %v", what, waitTime)
	}
	var zero T
	return zero
}

// until yields until ok, failing the test when it isn't in waitTime.
func until(t *testing.T, what string, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(waitTime)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatalf("%s didn't happen in %v", what, waitTime)
		}
		runtime.Gosched()
	}
}

// blockUntil waits for n waiters on clk, failing the test when they
// don't come in waitTime.
func blockUntil(t *testing.T, clk *clock.Fake, n int) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), waitTime)
	defer cancel()
	if err := clk.BlockUntil(ctx, n); err != nil {
		t.Fatalf("%d waiters on the clock: %v (it has %d)", n, err, clk.Waiters())
	}
}

// resumableTap is a fakeTap an agent can resume.
type resumableTap struct {
	*fakeTap
	mu          sync.Mutex
	checkpoints []uint64
	suspended   chan uint64
	failCheck   bool
	failSuspend bool
	noResume    bool
}

func (r *resumableTap) Resumable() (string, string, bool) { return "s-1", "tok", !r.noResume }

func (r *resumableTap) Checkpoint(n uint64) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.failCheck {
		return errors.New("disk full")
	}
	r.checkpoints = append(r.checkpoints, n)
	return nil
}

func (r *resumableTap) Suspend(n uint64) error {
	if r.failSuspend {
		return errors.New("disk full")
	}
	r.suspended <- n
	return nil
}

func (r *resumableTap) Stderr(p []byte) error { return r.fakeTap.Stderr(p) }

// resumer opens resumable taps and resumes the session s-1.
type resumer struct {
	taps    chan *resumableTap
	frames  uint64
	err     error
	logins  chan string
	options func(*resumableTap)
}

func newResumer() *resumer {
	return &resumer{taps: make(chan *resumableTap, 4), logins: make(chan string, 4)}
}

func (rs *resumer) open(info gateway.TapInfo) *resumableTap {
	t := &resumableTap{fakeTap: &fakeTap{info: info, closed: make(chan string, 1)}, suspended: make(chan uint64, 1)}
	if rs.options != nil {
		rs.options(t)
	}
	rs.taps <- t
	return t
}

func (rs *resumer) Open(_ context.Context, info gateway.TapInfo) gateway.SessionTap {
	return rs.open(info)
}

func (rs *resumer) Holds(id string) bool { return id != "gone" }

func (rs *resumer) Resume(_ context.Context, id, token, login string) (gateway.SessionTap, uint64, error) {
	rs.logins <- login
	if rs.err != nil {
		return nil, 0, rs.err
	}
	if id != "s-1" || token != "tok" {
		return nil, 0, errors.New("unknown")
	}
	return rs.open(gateway.TapInfo{}), rs.frames, nil
}

// serve serves a Server for uid 1000 at path until the returned cancel.
func serve(t *testing.T, path string, taps Tapper, clk clock.Clock) (*Server, func()) {
	t.Helper()
	srv, err := NewServer(ServerOptions{Path: path, ServerID: func() string { return "vm-1" }, Taps: taps, Clock: clk,
		Accounts: func() []Account { return []Account{{Login: "ada", UID: 1000}} }, Logger: slog.New(slog.DiscardHandler),
		peer: func(*net.UnixConn) (int, error) { return 1000, nil }})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Listen(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { srv.Serve(ctx); close(done) }()
	stop := func() {
		cancel()
		select {
		case <-done:
		case <-time.After(waitTime):
			t.Errorf("the server at %s didn't stop in %v", path, waitTime)
		}
	}
	t.Cleanup(stop)
	return srv, stop
}

// readUntil reads r until it has seen want, within waitTime.
func readUntil(t *testing.T, r *os.File, want string) {
	t.Helper()
	_ = r.SetReadDeadline(time.Now().Add(waitTime))
	var got strings.Builder
	buf := make([]byte, 256)
	for !strings.Contains(got.String(), want) {
		n, err := r.Read(buf)
		got.Write(buf[:n])
		if err != nil {
			t.Fatalf("read %q, %v", got.String(), err)
		}
	}
}

func TestWrapResumesAfterTheAgentRestarts(t *testing.T) {
	t.Parallel()
	path := filepath.Join(socketDir(t), "s.sock")
	clk := clock.NewFake(time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC))
	first := newResumer()
	_, stop := serve(t, path, first, clk)
	inR, inW, _ := os.Pipe()
	outR, outW, _ := os.Pipe()
	_, errW, _ := os.Pipe()
	defer func() { _ = inW.Close(); _ = outR.Close() }()
	o := WrapOptions{Getenv: func(k string) string {
		return map[string]string{"SSH_ORIGINAL_COMMAND": "echo ready; read x; echo got $x"}[k]
	}, Environ: []string{"PATH=/usr/bin:/bin"}, Stdin: inR, Stdout: outW, Stderr: errW, Socket: path, Shell: "/bin/sh", Clock: clk}
	done := make(chan int)
	go func() { done <- Wrap(context.Background(), o); _ = outW.Close() }()
	readUntil(t, outR, "ready")
	tap := recv(t, first.taps, "the session's tap")
	until(t, "the session's output", func() bool { _, out, _, _ := tap.saw(); return out != "" })
	// The agent stops: the session is left open for the next one, which
	// holds its first frames.
	stop()
	n := recv(t, tap.suspended, "the suspended session")
	if n == 0 {
		t.Fatal("suspended with no frames")
	}
	// The wrapper finds no agent, and tries the socket again every
	// resumeRetry, within its window.
	blockUntil(t, clk, 2)
	second := newResumer()
	second.frames = n
	serve(t, path, second, clk)
	clk.Advance(resumeRetry)
	if login := recv(t, second.logins, "the resume"); login != "ada" {
		t.Errorf("login = %q", login)
	}
	resumed := recv(t, second.taps, "the resumed tap")
	_, _ = inW.WriteString("x\n")
	readUntil(t, outR, "got x")
	if code := recv(t, done, "the wrapper's end"); code != 0 {
		t.Fatalf("code = %d", code)
	}
	if r := recv(t, resumed.closed, "the session's end"); r != gateway.EndTarget {
		t.Errorf("reason = %q", r)
	}
	reqs, out, in, _ := resumed.saw()
	if in != "x\n" || !strings.Contains(out, "got x") || strings.Contains(out, "ready") || reqs[0] != "exit-status" {
		t.Errorf("resumed tap saw %v %q %q", reqs, out, in)
	}
	// The agent closing the session it was told ended isn't the agent
	// going away: the wrapper doesn't ask to resume it.
	if n := len(second.logins); n != 0 {
		t.Errorf("%d resumes of a session that ended", n)
	}
}

// TestWrapEndsWhileTheAgentIsAway ends a session while no agent runs:
// its end waits for the next agent, which resumes the session first and
// then records how it ended.
func TestWrapEndsWhileTheAgentIsAway(t *testing.T) {
	t.Parallel()
	path := filepath.Join(socketDir(t), "s.sock")
	clk := clock.NewFake(time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC))
	first := newResumer()
	_, stop := serve(t, path, first, clk)
	s := newSession(t, path, map[string]string{"SSH_ORIGINAL_COMMAND": "echo ready; read x"})
	s.o.Clock = clk
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan int, 1)
	go func() {
		done <- Wrap(ctx, s.o)
		_ = s.o.Stdout.Close()
		_ = s.o.Stderr.Close()
	}()
	tap := recv(t, first.taps, "the session's tap")
	until(t, "the session's output", func() bool { _, out, _, _ := tap.saw(); return out != "" })
	stop()
	n := recv(t, tap.suspended, "the suspended session")
	blockUntil(t, clk, 2)
	// Something on the server ends the session: its processes stop, and
	// the wrapper holds the session's end for the agent.
	cancel()
	select {
	case code := <-done:
		t.Fatalf("the wrapper ended with %d while no agent had its end", code)
	default:
	}
	second := newResumer()
	second.frames = n
	serve(t, path, second, clk)
	clk.Advance(resumeRetry)
	recv(t, second.logins, "the resume")
	resumed := recv(t, second.taps, "the resumed tap")
	if r := recv(t, resumed.closed, "the session's end"); r != gateway.EndTarget {
		t.Errorf("reason = %q", r)
	}
	recv(t, done, "the wrapper's end")
	if n := len(second.logins); n != 0 {
		t.Errorf("%d resumes of a session that ended", n)
	}
	_ = s.stdin.Close()
}

// TestLinkFinish ends a link with its last frame: the agent closing the
// connection afterwards ends the reader, which asks for no resume.
func TestLinkFinish(t *testing.T) {
	t.Parallel()
	path := filepath.Join(socketDir(t), "s.sock")
	rs := newResumer()
	serve(t, path, rs, nil)
	a, b := net.Pipe()
	defer func() { _ = a.Close() }()
	w := &wrapper{o: WrapOptions{Socket: path, ResumeWindow: time.Second, MaxBuffer: 1 << 10},
		clk: clock.NewFake(time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC))}
	l := newLink(w, a, Accepted{ID: "s-1", Token: "tok"})
	// The agent reads the session's Close and closes the connection.
	got := make(chan byte, 1)
	go func() {
		typ, _, _ := ReadFrame(b)
		got <- typ
		_ = b.Close()
	}()
	if err := l.finish(FrameClose, []byte(`{"reason":"target_closed"}`)); err != nil {
		t.Fatal(err)
	}
	if typ := recv(t, got, "the Close"); typ != FrameClose {
		t.Fatalf("frame = %q", typ)
	}
	ended := make(chan string, 1)
	watched := make(chan struct{})
	go func() { l.watch(ended); close(watched) }()
	recv(t, watched, "the reader's end")
	if len(ended) != 0 || len(rs.logins) != 0 {
		t.Errorf("ended %d, resumes %d", len(ended), len(rs.logins))
	}
	if err := l.send(FrameOutput, nil); !errors.Is(err, errLinkDown) {
		t.Errorf("send after the last frame = %v", err)
	}
}

// TestLinkFinishWhileTheAgentIsAway ends a link whose agent just went
// away: the Close that couldn't be written is held, the next agent
// resumes the session once and gets it, and the link ends with it.
func TestLinkFinishWhileTheAgentIsAway(t *testing.T) {
	t.Parallel()
	path := filepath.Join(socketDir(t), "s.sock")
	rs := newResumer()
	serve(t, path, rs, nil)
	a, b := net.Pipe()
	_ = b.Close()
	defer func() { _ = a.Close() }()
	w := &wrapper{o: WrapOptions{Socket: path, ResumeWindow: time.Second, MaxBuffer: 1 << 10},
		clk: clock.NewFake(time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC))}
	l := newLink(w, a, Accepted{ID: "s-1", Token: "tok"})
	if err := l.finish(FrameClose, []byte(`{"reason":"client_closed"}`)); err != nil {
		t.Fatal(err)
	}
	if l.closed() {
		t.Fatal("the link ended with a Close no agent got")
	}
	ended := make(chan string, 1)
	watched := make(chan struct{})
	go func() { l.watch(ended); close(watched) }()
	recv(t, rs.logins, "the resume")
	tap := recv(t, rs.taps, "the resumed tap")
	if r := recv(t, tap.closed, "the session's end"); r != gateway.EndClient {
		t.Errorf("reason = %q", r)
	}
	recv(t, watched, "the reader's end")
	if len(ended) != 0 || len(rs.logins) != 0 || !l.closed() {
		t.Errorf("ended %d, resumes %d, closed %v", len(ended), len(rs.logins), l.closed())
	}
	l.kill()
}

func TestWrapGivesUpOnAnAgentThatDoesntComeBack(t *testing.T) {
	t.Parallel()
	path := filepath.Join(socketDir(t), "s.sock")
	clk := clock.NewFake(time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC))
	rs := newResumer()
	_, stop := serve(t, path, rs, clk)
	s := newSession(t, path, map[string]string{"SSH_ORIGINAL_COMMAND": "echo ready; read x"})
	s.o.Clock, s.o.ResumeWindow = clk, 2*time.Second
	done := make(chan int)
	go func() { done <- s.run() }()
	tap := recv(t, rs.taps, "the session's tap")
	until(t, "the session's output", func() bool { _, out, _, _ := tap.saw(); return out != "" })
	stop()
	recv(t, tap.suspended, "the suspended session")
	// No agent comes back within the window.
	for range 4 {
		blockUntil(t, clk, 2)
		clk.Advance(resumeRetry)
	}
	if code := recv(t, done, "the wrapper's end"); code != 1 || !strings.Contains(s.stderr.String(), "stopped") {
		t.Errorf("code = %d %q", code, s.stderr.String())
	}
	_ = s.stdin.Close()
}

func TestWrapResumeRefused(t *testing.T) {
	t.Parallel()
	path := filepath.Join(socketDir(t), "s.sock")
	clk := clock.NewFake(time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC))
	rs := newResumer()
	_, stop := serve(t, path, rs, clk)
	s := newSession(t, path, map[string]string{"SSH_ORIGINAL_COMMAND": "echo ready; read x"})
	s.o.Clock = clk
	done := make(chan int)
	go func() { done <- s.run() }()
	tap := recv(t, rs.taps, "the session's tap")
	// The agent stops once it relays the session: one it stops before
	// it accepted it has nothing to suspend.
	until(t, "the session's output", func() bool { _, out, _, _ := tap.saw(); return out != "" })
	stop()
	recv(t, tap.suspended, "the suspended session")
	// The next agent doesn't know the session: the wrapper ends it at
	// once.
	blockUntil(t, clk, 2)
	next := newResumer()
	next.err = errors.New("gone")
	serve(t, path, next, clk)
	clk.Advance(resumeRetry)
	if code := recv(t, done, "the wrapper's end"); code != 1 || !strings.Contains(s.stderr.String(), "stopped") {
		t.Errorf("code = %d %q", code, s.stderr.String())
	}
	_ = s.stdin.Close()
}

func TestServerAcksAndResumes(t *testing.T) {
	t.Parallel()
	path := filepath.Join(socketDir(t), "s.sock")
	rs := newResumer()
	serve(t, path, rs, nil)
	c, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	_ = WriteJSON(c, FrameHello, Hello{Request: RequestShell})
	var acc Accepted
	if err := json.Unmarshal(expect(t, c, FrameAccept), &acc); err != nil || acc.ID != "s-1" || acc.Token != "tok" {
		t.Fatalf("accepted %+v, %v", acc, err)
	}
	tap := recv(t, rs.taps, "the session's tap")
	chunk := make([]byte, 32<<10)
	for range ackEvery / len(chunk) {
		_ = WriteFrame(c, FrameOutput, chunk)
	}
	var a Ack
	if err := json.Unmarshal(expect(t, c, FrameAck), &a); err != nil || a.Frames != ackEvery/uint64(len(chunk)) {
		t.Errorf("ack = %+v, %v", a, err)
	}
	tap.mu.Lock()
	if len(tap.checkpoints) != 1 {
		t.Errorf("checkpoints = %v", tap.checkpoints)
	}
	tap.failCheck = true
	tap.mu.Unlock()
	// A checkpoint that fails ends the session.
	for range ackEvery / len(chunk) {
		_ = WriteFrame(c, FrameOutput, chunk)
	}
	expect(t, c, FrameEnd)
	if r := recv(t, tap.closed, "the session's end"); r != endIncomplete {
		t.Errorf("reason = %q", r)
	}

	// Resumes: refused for a bad payload or token, accepted with the
	// frames the agent holds.
	for _, b := range [][]byte{[]byte("{"), []byte(`{"id":"s-1","token":"bad"}`)} {
		c := dialT(t, path)
		_ = WriteFrame(c, FrameResume, b)
		expect(t, c, FrameRefuse)
	}
	recv(t, rs.logins, "the resume")
	rs.frames = 7
	c = dialT(t, path)
	_ = WriteJSON(c, FrameResume, Resume{ID: "s-1", Token: "tok"})
	if err := json.Unmarshal(expect(t, c, FrameAccept), &acc); err != nil || acc.Frames != 7 {
		t.Errorf("resumed %+v, %v", acc, err)
	}
	recv(t, rs.logins, "the resume")
	tap = recv(t, rs.taps, "the resumed tap")
	_ = WriteJSON(c, FrameClose, Close{Reason: gateway.EndClient})
	if r := recv(t, tap.closed, "the session's end"); r != gateway.EndClient {
		t.Errorf("reason = %q", r)
	}
	// A server whose taps can't resume refuses.
	plain := filepath.Join(socketDir(t), "p.sock")
	serve(t, plain, &tapper{taps: make(chan *fakeTap, 1)}, nil)
	c = dialT(t, plain)
	_ = WriteJSON(c, FrameResume, Resume{ID: "s-1", Token: "tok"})
	expect(t, c, FrameRefuse)
}

func dialT(t *testing.T, path string) net.Conn {
	t.Helper()
	c, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func TestServerStopsWhatItCantSuspend(t *testing.T) {
	t.Parallel()
	for name, opt := range map[string]func(*resumableTap){
		"suspend fails": func(r *resumableTap) { r.failSuspend = true },
		"not resumable": func(r *resumableTap) { r.noResume = true },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			path := filepath.Join(socketDir(t), "s.sock")
			rs := newResumer()
			rs.options = opt
			_, stop := serve(t, path, rs, nil)
			c := dialT(t, path)
			_ = WriteJSON(c, FrameHello, Hello{Request: RequestShell})
			expect(t, c, FrameAccept)
			tap := recv(t, rs.taps, "the session's tap")
			stop()
			if r := recv(t, tap.closed, "the session's end"); r != endIncomplete {
				t.Errorf("reason = %q", r)
			}
		})
	}
}

func TestServerLimitsStarts(t *testing.T) {
	t.Parallel()
	path := filepath.Join(socketDir(t), "s.sock")
	clk := clock.NewFake(time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC))
	tp := &tapper{taps: make(chan *fakeTap, helloBurst+1)}
	serve(t, path, tp, clk)
	for range helloBurst {
		c := dialT(t, path)
		_ = WriteJSON(c, FrameHello, Hello{Request: RequestShell})
		expect(t, c, FrameAccept)
	}
	c := dialT(t, path)
	_ = WriteJSON(c, FrameHello, Hello{Request: RequestShell})
	if b := expect(t, c, FrameRefuse); !strings.Contains(string(b), "too many direct sessions started") {
		t.Errorf("refusal = %s", b)
	}
	clk.Advance(helloEvery)
	c = dialT(t, path)
	_ = WriteJSON(c, FrameHello, Hello{Request: RequestShell})
	expect(t, c, FrameAccept)
}

func TestLink(t *testing.T) {
	t.Parallel()
	a, b := net.Pipe()
	defer func() { _ = a.Close(); _ = b.Close() }()
	w := &wrapper{o: WrapOptions{ResumeWindow: time.Second, MaxBuffer: 4}, clk: clock.New()}
	l := newLink(w, a, Accepted{ID: "s", Token: "t"})
	go func() {
		for {
			if _, _, err := ReadFrame(b); err != nil {
				return
			}
		}
	}()
	if err := l.send(FrameOutput, []byte("abc")); err != nil {
		t.Fatal(err)
	}
	// The buffer holds 4 bytes: the next frame waits for an ack.
	sent := make(chan error)
	go func() { sent <- l.send(FrameOutput, []byte("de")) }()
	for range 100 {
		runtime.Gosched()
	}
	l.mu.Lock()
	if l.sent != 1 {
		t.Error("sent past the buffer")
	}
	l.mu.Unlock()
	l.ack(1)
	if err := <-sent; err != nil {
		t.Fatal(err)
	}
	if l.heldBytes != 2 || l.acked != 1 || l.sent != 2 {
		t.Errorf("held %d acked %d sent %d", l.heldBytes, l.acked, l.sent)
	}
	// A restarted agent that holds less than it saved, or more than was
	// sent, can't go on.
	c, d := net.Pipe()
	defer func() { _ = c.Close(); _ = d.Close() }()
	if l.replay(c, 0) || l.replay(c, 3) {
		t.Error("replayed past what was saved or sent")
	}
	l.kill()
	if err := l.send(FrameOutput, nil); !errors.Is(err, errLinkDown) {
		t.Errorf("send after kill = %v", err)
	}
	// A link that can't resume fails its send at once.
	e, f := net.Pipe()
	_ = f.Close()
	plain := newLink(w, e, Accepted{})
	if err := plain.send(FrameOutput, []byte("x")); err == nil {
		t.Error("sent to a closed pipe")
	}
}
