package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/directsession"
	"github.com/josegonzalez/tidepool/internal/exectest"
	"github.com/josegonzalez/tidepool/internal/homesync"
	"github.com/josegonzalez/tidepool/internal/recording"
	"github.com/josegonzalez/tidepool/internal/server"
)

// stuckRecorder starts a session at the socket as a recorder does, sends
// output and never reads the answers, until the agent's are stuck. The
// channel is closed once the agent closed its connection.
func stuckRecorder(t *testing.T, socket string) <-chan struct{} {
	t.Helper()
	c, err := net.Dial("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	if err := directsession.WriteJSON(c, directsession.FrameHello, directsession.Hello{Request: directsession.RequestShell, PTY: true}); err != nil {
		t.Fatal(err)
	}
	if typ, b, err := directsession.ReadFrame(c); err != nil || typ != directsession.FrameAccept {
		t.Fatalf("frame = %q %s, %v", typ, b, err)
	}
	var sent atomic.Int64
	closed := make(chan struct{})
	go func() {
		defer close(closed)
		b := make([]byte, directsession.MaxFrame)
		for directsession.WriteFrame(c, directsession.FrameOutput, b) == nil {
			sent.Add(1)
		}
	}()
	t.Cleanup(func() { _ = c.Close(); <-closed })
	// It takes some hundred answers, one for every 256 KiB, which can be
	// long on a busy machine.
	deadline := time.Now().Add(time.Minute)
	for still, last := 0, int64(0); still <= 60; still++ {
		if n := sent.Load(); n == 0 || n != last {
			still, last = 0, n
		}
		if time.Now().After(deadline) {
			t.Fatal("the agent's answers aren't stuck")
		}
		time.Sleep(5 * time.Millisecond)
	}
	return closed
}

// TestStuckRecorderHoldsNothingUp: a process of the user's that sends as
// a recorder does and never reads holds up neither the revocation, whose
// connections end, nor the next plan, nor an upgrade, nor the agent's
// stop.
func TestStuckRecorderHoldsNothingUp(t *testing.T) {
	t.Parallel()
	uid := os.Getuid()
	if uid == 0 {
		t.Skip("nothing is ended for root")
	}
	f := newFakeSSHD(t)
	f.Write("/etc/passwd", fmt.Sprintf("root:x:0:0:root:/root:/bin/bash\nalice:x:%d:1000::/home/alice:/bin/bash\n", uid))
	state := t.TempDir()
	d := newDirectSessions(HostSystem{Root: f.Root, Command: f.Run, Kill: f.Kill}, state, "", filepath.Join(shortDir(t), "s.sock"), clock.New(),
		slog.New(slog.NewTextHandler(f.logs, nil)), Backoff{})
	k1, _ := authorizedKey(t)
	k2, _ := authorizedKey(t)
	_ = d.apply(plan(fakeLogin, uid, gen.AgentBootstrapRecordingOff, false, false, k1, k2), "vm-1")
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	stopped := make(chan struct{})
	go func() { d.run(ctx); close(stopped) }()
	eventually(t, "the socket", func() bool { d.mu.Lock(); defer d.mu.Unlock(); return d.srv != nil })

	login := func() int {
		monitor := f.titled("0B007BCB:C350")
		return f.process("sshd-session", monitor, uid, "sshd-session: alice@notty", -1)
	}
	revoke := func(keys ...string) {
		t.Helper()
		closed, user := stuckRecorder(t, d.socket), login()
		applied := make(chan struct{})
		go func() {
			_ = d.apply(plan(fakeLogin, uid, gen.AgentBootstrapRecordingOff, false, false, keys...), "vm-1")
			close(applied)
		}()
		waitFor(t, applied)
		waitFor(t, closed)
		if _, err := os.Stat(f.Path(fmt.Sprintf("/proc/%d", user))); !os.IsNotExist(err) {
			t.Errorf("the revoked connection is still there: %v", err)
		}
	}
	revoke(k2)
	revoke()

	// An upgrade, and then the stop, with another.
	stuckRecorder(t, d.socket)
	a := &Agent{direct: d}
	execed := make(chan struct{})
	a.up = &upgrader{exec: func(string, []string, []string) error { close(execed); return nil }}
	go func() { _ = a.replace() }()
	waitFor(t, execed)
	cancel()
	waitFor(t, stopped)
	d.ending.Wait()
	if strings.Contains(f.logs.String(), "restarting before") {
		t.Errorf("logged %s", f.logs)
	}
	if _, err := os.Stat(filepath.Join(state, revokingName)); !os.IsNotExist(err) {
		t.Errorf("the note is still there: %v", err)
	}
}

// killedSystem is a machine whose agent is killed once it has written the
// keys.
type killedSystem struct{ HostSystem }

func (s killedSystem) WriteFile(p string, data []byte, mode fs.FileMode) error {
	err := s.HostSystem.WriteFile(p, data, mode)
	if err == nil && strings.HasPrefix(p, AuthorizedKeysDir+"/") {
		runtime.Goexit()
	}
	return err
}

// TestRevocationCutShort: an agent finishes what one that was killed
// between writing the keys and ending the connections left, and only
// that.
func TestRevocationCutShort(t *testing.T) {
	t.Parallel()
	f := newFakeSSHD(t)
	f.Write("/etc/passwd", "root:x:0:0:root:/root:/bin/bash\nalice:x:1000:1000::/home/alice:/bin/bash\n")
	state := t.TempDir()
	note := filepath.Join(state, revokingName)
	sys := HostSystem{Root: f.Root, Command: f.Run, Kill: f.Kill}
	agent := func(sys System) *directSessions {
		d := newDirectSessions(sys, state, "", filepath.Join(shortDir(t), "s.sock"), f.clk,
			slog.New(slog.NewTextHandler(f.logs, nil)), Backoff{})
		// After the fake processes, which start 60 to 70 seconds after boot.
		d.uptime = func() time.Duration { return 70 * time.Second }
		return d
	}
	noNote := func() {
		t.Helper()
		if _, err := os.Stat(note); !os.IsNotExist(err) {
			t.Errorf("the note is there: %v", err)
		}
	}
	gone := func(pid int) bool {
		_, err := os.Stat(f.Path(fmt.Sprintf("/proc/%d", pid)))
		return os.IsNotExist(err)
	}
	k, _ := authorizedKey(t)
	_ = agent(sys).apply(plan(fakeLogin, fakeUID, "", false, false, k), "vm-1")
	noNote()
	user := f.logIn(f.accept("0B007BCB:C350"))
	// The next agent has nothing to end.
	d := agent(sys)
	d.finishRevoking()
	if d.ending.Wait(); gone(user) {
		t.Fatal("ended a connection whose access wasn't taken away")
	}

	killed := make(chan struct{})
	go func() {
		defer close(killed)
		_ = agent(killedSystem{sys}).apply(plan(fakeLogin, fakeUID, "", false, false), "vm-1")
		t.Error("the agent wasn't killed")
	}()
	waitFor(t, killed)
	if keys := f.Read(AuthorizedKeysDir + "/" + fakeLogin); strings.Contains(keys, "ssh-ed25519") || gone(user) {
		t.Fatalf("the keys are %q, connection gone: %v", keys, gone(user))
	}

	// It left a session its recorder could resume.
	e := recording.SpoolEntry{ID: "aaa", Kind: recording.KindExec, Login: fakeLogin, StartedAt: f.clk.Now(), Resume: &recording.SpoolResume{TokenHash: "x"}}
	b, _ := json.Marshal(e)
	if err := os.MkdirAll(filepath.Join(state, spoolDirName), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(state, spoolDirName, "aaa.json"), b, 0o600); err != nil {
		t.Fatal(err)
	}
	d = agent(sys)
	d.finishRevoking()
	d.ending.Wait()
	if !gone(user) {
		t.Error("the connection is still there")
	}
	// The account stays noted until that session has ended too.
	if _, err := os.Stat(note); err != nil {
		t.Errorf("the note: %v", err)
	}
	if err := d.openSpool(); err != nil {
		t.Fatal(err)
	}
	noNote()
	if list, err := d.spool.List(); err != nil || len(list) != 1 || list[0].End == nil {
		t.Errorf("spool = %+v, %v", list, err)
	}
	// The plan it reads then finds nothing taken away.
	user = f.logIn(f.accept("0B007BCB:C351"))
	_ = d.apply(plan(fakeLogin, fakeUID, "", false, false), "vm-1")
	if d.ending.Wait(); gone(user) {
		t.Error("ended a connection twice")
	}

	// A note that can't be read is taken for the last plan's account.
	if err := os.WriteFile(note, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	d = agent(sys)
	d.finishRevoking()
	if d.ending.Wait(); !gone(user) {
		t.Error("the connection is still there")
	}
	if err := d.openSpool(); err != nil {
		t.Fatal(err)
	}
	noNote()
	f.Write(bootIDFile, "this-boot\n")
	f.Write(pid1Stat, "1 (init) S 0"+strings.Repeat(" 0", 17)+" 7 0 0\n")
	boot := steps{sys: sys}.bootID()
	if boot == "" {
		t.Fatal("no boot id")
	}
	write := func(boot, login string, uid int, at moment) {
		t.Helper()
		b, _ := json.Marshal(revokingNote{Boot: boot, Accounts: []notedRevokee{{revokee: revokee{Login: login, UID: uid}, moment: at}}})
		if err := os.WriteFile(note, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	finish := func() {
		t.Helper()
		d := agent(sys)
		d.finishRevoking()
		d.ending.Wait()
		if err := d.openSpool(); err != nil {
			t.Fatal(err)
		}
		noNote()
	}
	// One that names no account the agent has made ends nothing, nor does
	// one of an earlier boot. The log says so.
	user = f.logIn(f.accept("0B007BCB:C352"))
	ago := moment{Uptime: 70 * time.Second, At: f.clk.Now()}
	for what, w := range map[string]func(){
		"it names no account of the agent's":     func() { write(boot, "../x", fakeUID, ago) },
		"it names no account of the agent's (0)": func() { write(boot, fakeLogin, 0, ago) },
		"the machine has restarted since":        func() { write("other", fakeLogin, fakeUID, ago) },
	} {
		w()
		if finish(); gone(user) {
			t.Fatalf("%s: ended a connection", what)
		}
		if why := strings.TrimSuffix(what, " (0)"); !strings.Contains(f.logs.String(), why) {
			t.Errorf("logged %s, want %q", f.logs, why)
		}
	}

	// However old a note is, and whatever the clock says, it ends the
	// connections from before it and leaves those made since: an agent that
	// knows no note leaves it there. A connection begins with its monitor.
	since := func(started string) int {
		monitor := f.accept("0B007BCB:C353")
		user := f.logIn(monitor)
		f.put(monitor, "sshd-session", f.listener, 0, started, "sshd-session: "+fakeLogin+" [priv]", -1)
		f.put(user, "sshd-session", monitor, fakeUID, "9000", "sshd-session: "+fakeLogin+"@notty", -1)
		return user
	}
	before, margin, after := since("6999"), since("8000"), since("8001")
	left := f.process("sshd-session", 1, fakeUID, "sshd-session: "+fakeLogin+"@notty", -1)
	f.put(left, "sshd-session", 1, fakeUID, "9000", "sshd-session: "+fakeLogin+"@notty", -1)
	write(boot, fakeLogin, fakeUID, moment{Uptime: 70 * time.Second, At: f.clk.Now().Add(-1000 * time.Hour)})
	finish()
	if !gone(user) || !gone(before) || !gone(margin) || gone(after) || gone(left) {
		t.Errorf("gone: %v %v %v, made since: %v %v", gone(user), gone(before), gone(margin), gone(after), gone(left))
	}
	// Without an uptime that can be compared it ends them all.
	write("", fakeLogin, fakeUID, moment{Uptime: 70 * time.Second, At: f.clk.Now()})
	if finish(); !gone(after) || !gone(left) {
		t.Errorf("gone: %v %v", gone(after), gone(left))
	}
}

// TestNoteMoment: an account whose access is taken away twice is noted
// with the later moment, or with none when one of them has no uptime.
func TestNoteMoment(t *testing.T) {
	t.Parallel()
	f := newFakeSSHD(t)
	d := newDirectSessions(HostSystem{Root: f.Root}, t.TempDir(), "", "", f.clk, slog.New(slog.NewTextHandler(f.logs, nil)), Backoff{})
	who := revokee{Login: fakeLogin, UID: fakeUID}
	for _, c := range []struct{ up, want time.Duration }{{5, 5}, {3, 5}, {9, 9}, {0, 0}, {11, 0}} {
		d.note(who, moment{Uptime: c.up, At: f.clk.Now()})
		if got := d.revoking[who].last.Uptime; got != c.want {
			t.Errorf("after %d: %d, want %d", c.up, got, c.want)
		}
	}
	if got := (moment{At: f.clk.Now()}).until(); got != 0 {
		t.Errorf("without an uptime: held sessions until %s", got)
	}
}

// slowDisk is a machine that takes long to write the keys, and whose
// agent is killed right before it ends the connections.
type slowDisk struct {
	HostSystem
	up *time.Duration
}

func (s slowDisk) WriteFile(p string, data []byte, mode fs.FileMode) error {
	if strings.HasPrefix(p, AuthorizedKeysDir+"/") {
		*s.up += time.Minute
	}
	return s.HostSystem.WriteFile(p, data, mode)
}

// TestRevocationSlowDisk: the note covers the connections made until the
// keys were written, however long that took.
func TestRevocationSlowDisk(t *testing.T) {
	t.Parallel()
	f := newFakeSSHD(t)
	f.Write("/etc/passwd", "root:x:0:0:root:/root:/bin/bash\nalice:x:1000:1000::/home/alice:/bin/bash\n")
	up := 70 * time.Second
	d := newDirectSessions(slowDisk{HostSystem{Root: f.Root, Command: f.Run, Kill: f.Kill}, &up}, t.TempDir(), "", "", f.clk,
		slog.New(slog.NewTextHandler(f.logs, nil)), Backoff{})
	d.uptime = func() time.Duration { return up }
	k, _ := authorizedKey(t)
	_ = d.apply(plan(fakeLogin, fakeUID, "", false, false, k), "vm-1")
	// The spool isn't open, so the account stays noted.
	_ = d.apply(plan(fakeLogin, fakeUID, "", false, false), "vm-1")
	d.ending.Wait()
	b, err := os.ReadFile(filepath.Join(d.stateDir, revokingName))
	if err != nil {
		t.Fatal(err)
	}
	var n revokingNote
	if err := json.Unmarshal(b, &n); err != nil || len(n.Accounts) != 1 || n.Accounts[0].Uptime != up {
		t.Errorf("noted %s, %v, want an uptime of %d", b, err, up)
	}
}

// TestHeldSessionsByUptime: an agent that finishes a revocation ends the
// held sessions from before it, whatever the clock says, and those whose
// uptime isn't known. Those that started after it stay.
func TestHeldSessionsByUptime(t *testing.T) {
	t.Parallel()
	f := newFakeSSHD(t)
	state := t.TempDir()
	d := newDirectSessions(HostSystem{Root: f.Root}, state, "", "", f.clk, slog.New(slog.NewTextHandler(f.logs, nil)), Backoff{})
	if err := os.MkdirAll(filepath.Join(state, spoolDirName), 0o700); err != nil {
		t.Fatal(err)
	}
	for id, up := range map[string]time.Duration{"before": 80 * time.Second, "after": 81 * time.Second, "unknown": 0} {
		// The clock was set back after they started.
		b, _ := json.Marshal(recording.SpoolEntry{ID: id, Kind: recording.KindExec, Login: fakeLogin, StartedAt: f.clk.Now().Add(time.Hour),
			Uptime: up, Resume: &recording.SpoolResume{TokenHash: "x"}})
		if err := os.WriteFile(filepath.Join(state, spoolDirName, id+".json"), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	at := moment{Uptime: 70 * time.Second, At: f.clk.Now()}
	who := revokee{Login: fakeLogin, UID: fakeUID}
	d.endHeld(who, at)
	if err := d.openSpool(); err != nil {
		t.Fatal(err)
	}
	list, err := d.spool.List()
	if err != nil || len(list) != 3 {
		t.Fatalf("spool = %+v, %v", list, err)
	}
	for _, e := range list {
		if ended := e.End != nil; ended != (e.ID != "after") {
			t.Errorf("%s: ended %v", e.ID, ended)
		}
	}
}

// TestHeldSessionHoldsNothingUp: a held session that takes long to end
// holds up neither the plan nor the end of the connections, and the
// account stays noted until it has ended.
func TestHeldSessionHoldsNothingUp(t *testing.T) {
	t.Parallel()
	f := newFakeSSHD(t)
	f.Write("/etc/passwd", "root:x:0:0:root:/root:/bin/bash\nalice:x:1000:1000::/home/alice:/bin/bash\n")
	ends := f.OnKill
	f.OnKill = func(pid int, sig syscall.Signal) {
		if sig == syscall.SIGKILL {
			ends(pid, sig)
		}
	}
	state := t.TempDir()
	d := newDirectSessions(HostSystem{Root: f.Root, Command: f.Run, Kill: f.Kill}, state, "", "", f.clk,
		slog.New(slog.NewTextHandler(f.logs, nil)), Backoff{})
	if err := d.openSpool(); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	b, _ := json.Marshal(recording.SpoolEntry{ID: "aaa", Kind: recording.KindExec, Login: fakeLogin, StartedAt: time.Now(),
		Resume: &recording.SpoolResume{TokenHash: "x"}})
	if err := os.WriteFile(filepath.Join(dir, "aaa.json"), b, 0o600); err != nil {
		t.Fatal(err)
	}
	ending, end := make(chan struct{}), make(chan struct{})
	sp, err := recording.NewSpool(recording.SpoolOptions{Dir: dir, Policy: func() string { return "off" }, ResumeWindow: time.Hour,
		Clock: clock.New(), Logger: d.log, Changed: func() { close(ending); <-end }})
	if err != nil {
		t.Fatal(err)
	}
	if err := sp.Recover(); err != nil {
		t.Fatal(err)
	}
	d.spool = sp

	k, _ := authorizedKey(t)
	_ = d.apply(plan(fakeLogin, fakeUID, "", false, false, k), "vm-1")
	user := f.logIn(f.accept("0B007BCB:C350"))
	_ = d.apply(plan(fakeLogin, fakeUID, "", false, false), "vm-1")
	waitFor(t, ending)
	f.waiting()
	f.clk.Advance(killAfter)
	eventually(t, "the connection's end", func() bool {
		_, err := os.Stat(f.Path(fmt.Sprintf("/proc/%d", user)))
		return os.IsNotExist(err)
	})
	f.waiting()
	f.clk.Advance(endMax)
	note := filepath.Join(state, revokingName)
	if _, err := os.Stat(note); err != nil {
		t.Errorf("the note, before the held session has ended: %v", err)
	}
	close(end)
	d.ending.Wait()
	if _, err := os.Stat(note); !os.IsNotExist(err) {
		t.Errorf("the note is still there: %v", err)
	}
	if !strings.Contains(f.logs.String(), "sessions=1") {
		t.Errorf("logged %s", f.logs)
	}
}

// TestRevocationWithoutNote: a revocation goes on when its note can't be
// written, and one whose keys can't be isn't one yet.
func TestRevocationWithoutNote(t *testing.T) {
	t.Parallel()
	f := newFakeSSHD(t)
	f.Write("/etc/passwd", "root:x:0:0:root:/root:/bin/bash\nalice:x:1000:1000::/home/alice:/bin/bash\n")
	state := t.TempDir()
	d := newDirectSessions(HostSystem{Root: f.Root, Command: f.Run, Kill: f.Kill}, state, "", "", f.clk,
		slog.New(slog.NewTextHandler(f.logs, nil)), Backoff{})
	k, _ := authorizedKey(t)
	_ = d.apply(plan(fakeLogin, fakeUID, "", false, false, k), "vm-1")
	user := f.logIn(f.accept("0B007BCB:C350"))
	there := func() bool { _, err := os.Stat(f.Path(fmt.Sprintf("/proc/%d", user))); return err == nil }

	d.sys = failingWrites{HostSystem: HostSystem{Root: f.Root, Command: f.Run, Kill: f.Kill}}
	_ = d.apply(plan(fakeLogin, fakeUID, "", false, false), "vm-1")
	d.ending.Wait()
	if _, err := os.Stat(filepath.Join(state, revokingName)); !there() || !os.IsNotExist(err) {
		t.Errorf("connection there: %v, note: %v", there(), err)
	}
	d.sys = HostSystem{Root: f.Root, Command: f.Run, Kill: f.Kill}
	d.stateDir = filepath.Join(state, "gone")
	_ = d.apply(plan(fakeLogin, fakeUID, "", false, false), "vm-1")
	d.ending.Wait()
	if there() || !strings.Contains(f.logs.String(), "noting which direct sessions") {
		t.Errorf("connection there: %v, logged %s", there(), f.logs)
	}
}

// failingWrites is a machine whose files can't be written.
type failingWrites struct{ HostSystem }

func (failingWrites) WriteFile(string, []byte, fs.FileMode) error { return fs.ErrPermission }

// TestEndStoppedConnection: a process of the account's that its user
// stopped takes no SIGTERM, so it is killed.
func TestEndStoppedConnection(t *testing.T) {
	t.Parallel()
	f := newFakeSSHD(t)
	ends := f.OnKill
	f.OnKill = func(pid int, sig syscall.Signal) {
		if sig == syscall.SIGKILL {
			ends(pid, sig)
		}
	}
	user := f.logIn(f.accept("0B007BCB:C350"))
	done := finishing(f.g.revoke(fakeLogin, fakeUID))
	f.waiting()
	f.clk.Advance(killAfter - time.Millisecond)
	f.waiting()
	kill := fmt.Sprintf("kill killed %d", user)
	if ran := f.Ran(); strings.Contains(strings.Join(ran, "\n"), kill) {
		t.Errorf("killed it early: %q", ran)
	}
	f.clk.Advance(endMax)
	f.waiting()
	f.clk.Advance(endMax)
	f.finished(done, endedConnections{ended: 1})
	if ran := f.Ran(); !strings.Contains(strings.Join(ran, "\n"), kill) {
		t.Errorf("ran %q, want %q", ran, kill)
	}
}

// leftProcess has TestLeftProcess be a sync worker that leaves a process
// running, whose pid it writes to that file.
const leftProcess = "TIDEPOOL_TEST_LEFT"

// TestLeftProcess is the worker of TestSyncWorkerDoesntHoldTheAgentUp:
// it never answers, and what it starts, in a session of its own, which
// the worker's group doesn't have, holds its output open, and its errors
// when LEFT_STDERR is set.
func TestLeftProcess(t *testing.T) { //nolint:paralleltest // a process of its own
	file := os.Getenv(leftProcess)
	if file == "" {
		t.Skip("started by TestSyncWorkerDoesntHoldTheAgentUp")
	}
	cmd := exec.Command("sleep", "600")
	cmd.Stdout = os.Stdout
	if os.Getenv("LEFT_STDERR") != "" {
		cmd.Stderr = os.Stderr
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file+".tmp", fmt.Appendf(nil, "%d %s", cmd.Process.Pid, os.Getenv("STARTED_IN")), 0o600); err != nil {
		t.Fatalf("in %s: %v", wd, err)
	}
	if err := os.Rename(file+".tmp", file); err != nil {
		t.Fatal(err)
	}
	_ = cmd.Wait()
}

// TestSyncWorkerDoesntHoldTheAgentUp: a sync worker that doesn't answer
// ends, and what it leaves running with its pipes open isn't waited for,
// when the run's context ends. The worker isn't started in the home,
// which can hold its start up.
func TestSyncWorkerDoesntHoldTheAgentUp(t *testing.T) {
	t.Parallel()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	// Go stops waiting for the pipes by itself only while it copies the
	// errors.
	for name, stderr := range map[string]string{"output and errors": "1", "output alone": ""} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			workerLeaves(t, exe, "LEFT_STDERR='"+stderr+"' ")
		})
	}
}

func workerLeaves(t *testing.T, exe, env string) {
	t.Helper()
	dir := t.TempDir()
	left := filepath.Join(dir, "left")
	worker := filepath.Join(dir, "worker")
	script := "#!/bin/sh\nSTARTED_IN=$(pwd) " + env + leftProcess + "='" + left + "' exec '" + exe + "' -test.run '^TestLeftProcess$'\n"
	exectest.Write(t, worker, script)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := ExecSyncRunner{Executable: worker}.Run(ctx, homesync.Job{Root: dir}, 0, 0, nil)
		done <- err
	}()
	var pid int
	var in string
	eventually(t, "the worker", func() bool {
		b, err := os.ReadFile(left) // #nosec G304 -- the test's own file.
		if err != nil {
			return false
		}
		p, at, _ := strings.Cut(string(b), " ")
		in = at
		pid, err = strconv.Atoi(p)
		return err == nil
	})
	defer func() { _ = syscall.Kill(pid, syscall.SIGKILL) }()
	if in != "/" {
		t.Errorf("the worker was started in %q, want /", in)
	}
	cancel()
	select {
	case err := <-done:
		if err == nil {
			t.Error("a worker without a result succeeded")
		}
	case <-time.After(20 * time.Second):
		t.Fatal("the run is still waiting for the worker")
	}
	if err := syscall.Kill(pid, 0); err != nil {
		t.Errorf("what the worker left had ended, so the run may have waited for it: %v", err)
	}
}

// TestSyncWorkerThatStays: a worker that goes on after its last answer is
// killed.
func TestSyncWorkerThatStays(t *testing.T) {
	t.Parallel()
	worker := filepath.Join(t.TempDir(), "worker")
	// Its output closes, so the agent has nothing more to read of it.
	exectest.Write(t, worker, "#!/bin/sh\nexec sleep 600 > /dev/null 2>&1\n")
	done := make(chan error, 1)
	go func() {
		_, err := ExecSyncRunner{Executable: worker}.Run(t.Context(), homesync.Job{Root: "/"}, 0, 0, nil)
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Error("a worker without a result succeeded")
		}
	case <-time.After(20 * time.Second):
		t.Fatal("the run is still waiting for the worker")
	}
}

// TestOwnerCommandStartsOutsideItsFolder: a command starts in /, and
// enters its folder itself, so a folder that can't be entered fails the
// command rather than its start.
func TestOwnerCommandStartsOutsideItsFolder(t *testing.T) {
	t.Parallel()
	me := gen.AgentAccount{Login: "me", Uid: os.Getuid(), Gid: os.Getgid()}
	run := execOwner(t.TempDir())
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for in, want := range map[string]string{"": "/", dir: dir} {
		var out strings.Builder
		if err := run(t.Context(), me, OwnerCommand{Name: "/bin/sh", Args: []string{"-c", "pwd -P"}, Dir: in}, &out); err != nil || strings.TrimSpace(out.String()) != want {
			t.Errorf("in %q: ran in %q, %v, want %s", in, out.String(), err, want)
		}
	}
	var exit *exec.ExitError
	if err := run(t.Context(), me, OwnerCommand{Name: "/bin/true", Dir: filepath.Join(dir, "none")}, io.Discard); !errors.As(err, &exit) {
		t.Errorf("a folder that isn't there: %v, want the shell's exit status", err)
	}
}

// deadlineSystem notes how long each command it runs may take.
type deadlineSystem struct {
	HostSystem
	limits map[string]time.Duration
}

func (s deadlineSystem) Run(ctx context.Context, out io.Writer, name string, args ...string) error {
	s.limits[filepath.Base(name)] = -1
	if by, ok := ctx.Deadline(); ok {
		s.limits[filepath.Base(name)] = time.Until(by)
	}
	return s.HostSystem.Run(ctx, out, name, args...)
}

// TestLoginShellHasALimit: setting the login shell for direct access
// can't hold the plan up for good.
func TestLoginShellHasALimit(t *testing.T) {
	t.Parallel()
	f := newFakeSSHD(t)
	f.Write("/etc/passwd", "root:x:0:0:root:/root:/bin/bash\nalice:x:1000:1000::/home/alice:/bin/bash\n")
	sys := deadlineSystem{HostSystem: HostSystem{Root: f.Root, Command: f.Run, Kill: f.Kill}, limits: map[string]time.Duration{}}
	d := newDirectSessions(sys, t.TempDir(), "", "", f.clk, slog.New(slog.NewTextHandler(f.logs, nil)), Backoff{})
	k, _ := authorizedKey(t)
	_ = d.apply(plan(fakeLogin, fakeUID, "", false, false, k), "vm-1")
	if len(sys.limits) == 0 {
		t.Fatal("ran nothing to set the shell")
	}
	for name, limit := range sys.limits {
		if limit <= 0 || limit > stepTimeout {
			t.Errorf("%s may take %s, want at most %s", name, limit, stepTimeout)
		}
	}
}

// TestAgentFinishesRevocation: an agent that starts ends the connections
// one before it noted.
func TestAgentFinishesRevocation(t *testing.T) {
	t.Parallel()
	e := newEnv(t, server.AgentLimits{})
	f := newFakeSSHD(t)
	user := f.logIn(f.accept("0B007BCB:C350"))
	dir := t.TempDir()
	note := filepath.Join(dir, revokingName)
	b, _ := json.Marshal(revokingNote{Accounts: []notedRevokee{{revokee: revokee{Login: fakeLogin, UID: fakeUID}, moment: moment{At: e.clock.Now()}}}})
	if err := os.WriteFile(note, b, 0o600); err != nil {
		t.Fatal(err)
	}
	run(t, e.newAgentOn(t, dir, HostSystem{Root: f.Root, Command: f.Run, Kill: f.Kill}))
	eventually(t, "the revocation's end", func() bool {
		_, err := os.Stat(note)
		return os.IsNotExist(err)
	})
	if ran := strings.Join(f.Ran(), "\n"); !strings.Contains(ran, fmt.Sprintf("kill terminated %d", user)) {
		t.Errorf("ran %s", ran)
	}
}
