package recording

import (
	"context"
	"errors"
	"io"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/config"
)

// withReserve gives the env's Service a configuration with the reserve
// and a free space it reads from free.
func (e *env) withReserve(reserve int64, free *atomic.Int64) {
	cfg := config.Default()
	cfg.Retention.Recordings.DiskReserve = config.Size(reserve)
	e.svc.o.Config = func() *config.Config { return cfg }
	e.svc.disk.free = func(string) (int64, error) { return free.Load(), nil }
}

func TestDiskReserveRefusesNewSessions(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	bob := e.user("bob")
	e.server(bob, "brave-otter", PolicyOff)
	var free atomic.Int64
	free.Store(4 << 30)
	e.withReserve(5<<30, &free)

	c := e.dial(bob, "brave-otter")
	out, code := runCmd(t, c, "echo hi")
	if code != 1 || !strings.Contains(out, "tidepool: the control server's disk is almost full; new sessions are refused until an admin frees space") || strings.Contains(out, "hi\n") {
		t.Fatalf("a session below the reserve = %q, %d", out, code)
	}
	if _, code := runCmd(t, c, "echo again"); code != 1 {
		t.Fatalf("a second session = %d", code)
	}
	if got := e.audited(); !slices.Equal(got, []string{"session.start failure disk_full", "session.start failure disk_full"}) {
		t.Errorf("audited %v", got)
	}
	// Admins are told once while it stays low.
	if n := countFeed(t, e, actionDiskLow); n != 1 {
		t.Errorf("%d disk_low entries, want 1", n)
	}
	if d := e.svc.Disk(); !d.Low || d.Critical || d.Free != 4<<30 || d.Reserve != 5<<30 {
		t.Errorf("Disk = %+v", d)
	}
	// Back above the reserve, sessions run, and the next fall is told
	// again.
	free.Store(6 << 30)
	if out, code := runCmd(t, c, "echo hi"); code != 0 || out != "hi\n" {
		t.Fatalf("a session above the reserve = %q, %d", out, code)
	}
	free.Store(1 << 30)
	e.svc.CheckDisk(e.ctx)
	if n := countFeed(t, e, actionDiskLow); n != 2 {
		t.Errorf("%d disk_low entries after a second fall, want 2", n)
	}
}

func countFeed(t *testing.T, e *env, action string) int {
	t.Helper()
	var n int
	if err := e.st.ReadDB().QueryRow(`SELECT count(*) FROM activity_events WHERE action = ?`, action).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestDiskCriticalEndsRecordedSessions(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	bob := e.user("bob")
	e.server(bob, "brave-otter", PolicyOutput)
	var free atomic.Int64
	free.Store(10 << 30)
	e.withReserve(5<<30, &free)

	c := e.dial(bob, "brave-otter")
	s, err := c.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	in, _ := s.StdinPipe()
	stdout, _ := s.StdoutPipe()
	stderr, _ := s.StderrPipe()
	if err := s.Start("cat"); err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(in, "one\n")
	buf := make([]byte, 4)
	if _, err := io.ReadFull(stdout, buf); err != nil || string(buf) != "one\n" {
		t.Fatalf("echo = %q, %v", buf, err)
	}
	free.Store(512 << 20)
	if d := e.svc.CheckDisk(e.ctx); !d.Critical {
		t.Fatalf("Disk = %+v", d)
	}
	_, _ = io.WriteString(in, "two\n")
	msg, _ := io.ReadAll(stderr)
	if !strings.Contains(string(msg), "disk is almost full") {
		t.Errorf("stderr = %q", msg)
	}
	_ = s.Wait()
	id := e.waitEnded(1)[0]
	sess := e.session(id)
	if sess.EndReason != EndDiskFull || sess.Recording == nil || sess.Recording.State != StateLocal {
		t.Fatalf("session %+v, recording %+v", sess, sess.Recording)
	}
	_, evs := e.cast(sess.Recording)
	if got := lastMarker(evs); got != "session ended: the control server's disk is almost full" {
		t.Errorf("last marker %q", got)
	}
}

func TestDiskWatch(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	// Without a configuration there is no reserve.
	if d := e.svc.CheckDisk(e.ctx); d != (DiskStatus{}) {
		t.Errorf("CheckDisk without a reserve = %+v", d)
	}
	ctx, cancel := context.WithCancel(e.ctx)
	cancel()
	e.svc.RunDiskWatch(ctx)

	var free atomic.Int64
	free.Store(1 << 40)
	e.withReserve(5<<30, &free)
	e.svc.disk.free = func(string) (int64, error) { return 0, errors.New("no statfs") }
	if d := e.svc.CheckDisk(e.ctx); d.Low || d.Err != "no statfs" {
		t.Errorf("CheckDisk failing = %+v", d)
	}
	// The real statfs reads the data directory.
	e.svc.disk.free = statfsFree
	if d := e.svc.CheckDisk(e.ctx); d.Err != "" || d.Free <= 0 {
		t.Errorf("statfs = %+v", d)
	}
	if _, err := statfsFree("/no/such/dir"); err == nil {
		t.Error("statfs of a missing directory succeeded")
	}

	e.svc.disk.free = func(string) (int64, error) { return free.Load(), nil }
	ctx, cancel = context.WithCancel(e.ctx)
	done := make(chan struct{})
	go func() { e.svc.RunDiskWatch(ctx); close(done) }()
	if err := e.clock.BlockUntil(e.ctx, 1); err != nil {
		t.Fatal(err)
	}
	free.Store(1 << 20)
	e.clock.Advance(DiskCheckEvery)
	deadline := time.Now().Add(5 * time.Second)
	for !e.svc.Disk().Critical {
		if time.Now().After(deadline) {
			t.Fatal("the watch didn't look again")
		}
		time.Sleep(time.Millisecond)
	}
	cancel()
	<-done
}

func TestHumanBytes(t *testing.T) {
	t.Parallel()
	for n, want := range map[int64]string{0: "0 B", 1023: "1023 B", 1024: "1 KiB", 1536: "1.5 KiB", 5 << 30: "5 GiB",
		150 << 20: "150 MiB", 3 << 50: "3 PiB", 5000 << 50: "5000 PiB"} {
		if got := humanBytes(n); got != want {
			t.Errorf("humanBytes(%d) = %q, want %q", n, got, want)
		}
	}
}

func TestDiskCriticalHoldsDirectAppends(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	u := e.user("ada")
	vm := e.server(u, "box", PolicyOutput)
	s, err := e.svc.StartDirect(e.ctx, vmID(vm), DirectStart{Ref: "r1", Kind: KindSSH, Login: directLogin(u), PTY: true, StartedAt: start})
	if err != nil {
		t.Fatal(err)
	}
	var free atomic.Int64
	free.Store(1 << 20)
	e.withReserve(5<<30, &free)
	e.svc.CheckDisk(e.ctx)
	if _, err := e.svc.AppendDirect(e.ctx, vmID(vm), s.ID, 0, strings.NewReader("x"), 1); !errors.Is(err, ErrDiskFull) {
		t.Errorf("an append onto a full disk = %v", err)
	}
	free.Store(1 << 40)
	e.svc.CheckDisk(e.ctx)
	if _, err := e.svc.AppendDirect(e.ctx, vmID(vm), s.ID, 0, strings.NewReader("x"), 1); err != nil {
		t.Errorf("an append with room = %v", err)
	}
}
