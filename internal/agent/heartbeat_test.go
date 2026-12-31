package agent

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/agent/agenttest"
	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/clock"
)

// proc writes a process to the fake machine's /proc.
func proc(m *agenttest.Machine, pid, comm, cmdline string) {
	m.Write("/proc/"+pid+"/comm", comm+"\n")
	if cmdline != "" {
		m.Write("/proc/"+pid+"/cmdline", strings.ReplaceAll(cmdline, " ", "\x00")+"\x00")
	}
}

func TestProbe(t *testing.T) {
	t.Parallel()
	m := agenttest.New(t)
	proc(m, "1", "systemd", "/sbin/init")
	proc(m, "20", "sshd", "sshd: ada@pts/0")
	proc(m, "21", "sshd-session", "sshd-session: bob@notty")
	proc(m, "22", "sshd", "sshd: /usr/sbin/sshd -D [listener]")
	proc(m, "30", "mosh-server", "mosh-server new")
	proc(m, "40", "make", "make -j8")
	proc(m, "41", "make", "make test")
	proc(m, "50", "cargo", "")
	m.Write("/proc/self/comm", "x")
	if err := os.MkdirAll(m.Path("/proc/60"), 0o755); err != nil {
		t.Fatal(err)
	}
	m.Write("/proc/stat", "cpu  100 0 100 800 0 0 0 0 0 0\ncpu0 1 1 1 1\n")
	m.Write("/dev/pts/ptmx", "")
	m.Write("/dev/pts/0", "")
	m.Write("/dev/pts/1", "")
	input := time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC)
	if err := os.Chtimes(m.Path("/dev/pts/1"), input.Add(-time.Hour), input); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(m.Path("/dev/pts/0"), input.Add(-2*time.Hour), input.Add(-2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	c := clock.NewFake(input)
	p := &probe{sys: HostSystem{Root: m.Root}, now: c.Now}
	hp := gen.AgentHeartbeatPlan{Signals: []gen.AgentHeartbeatPlanSignals{gen.AgentHeartbeatPlanSignalsSessions,
		gen.AgentHeartbeatPlanSignalsInput, gen.AgentHeartbeatPlanSignalsAgentLoad}, Processes: []string{"make", "cargo", "go"},
		WindowSeconds: 60}

	hb := p.beat(hp)
	if hb.Sessions != 3 || hb.InputAt == nil || !hb.InputAt.Equal(input) || hb.CpuPercent != nil ||
		hb.Processes == nil || !slices.Equal(*hb.Processes, []string{"cargo", "make"}) && !slices.Equal(*hb.Processes, []string{"make", "cargo"}) {
		t.Fatalf("first beat = %+v", hb)
	}
	// The CPU's use over the window: 30s later half of the new time was
	// busy; at 60s the first sample is still the window's start, and at
	// 90s it left the window.
	c.Advance(30 * time.Second)
	m.Write("/proc/stat", "cpu  150 0 150 900 0 0 0 0 0 0\n")
	if pct, ok := p.cpuPercent(time.Minute); !ok || pct != 50 {
		t.Errorf("cpu = %v %v", pct, ok)
	}
	c.Advance(30 * time.Second)
	m.Write("/proc/stat", "cpu  150 0 150 1100 0 0 0 0 0 0\n")
	if pct, ok := p.cpuPercent(time.Minute); !ok || pct != 25 {
		t.Errorf("cpu = %v %v", pct, ok)
	}
	c.Advance(30 * time.Second)
	m.Write("/proc/stat", "cpu  150 0 150 1300 0 0 0 0 0 0\n")
	if pct, ok := p.cpuPercent(time.Minute); !ok || pct != 0 || len(p.cpu) != 3 {
		t.Errorf("cpu = %v %v, %d samples", pct, ok, len(p.cpu))
	}
	// A first sample, and counters that didn't move, give no use.
	fresh := &probe{sys: p.sys, now: c.Now}
	if _, ok := fresh.cpuPercent(time.Minute); ok {
		t.Error("a use from one sample")
	}
	if _, ok := fresh.cpuPercent(time.Minute); ok {
		t.Error("a use without time")
	}
	for _, bad := range []string{"intr 1 2 3 4 5\n", "cpu 1 2 x 4 5\n", "cpu 1\n"} {
		m.Write("/proc/stat", bad)
		if _, ok := p.cpuPercent(time.Minute); ok {
			t.Errorf("%q gave a use", bad)
		}
	}
	m.RemoveAll("/proc/stat")
	if _, ok := p.cpuPercent(time.Minute); ok {
		t.Error("no /proc/stat gave a use")
	}

	// Only the enabled signals are read, and sessions always.
	if hb := p.beat(gen.AgentHeartbeatPlan{}); hb.Sessions != 3 || hb.InputAt != nil || hb.Processes != nil {
		t.Errorf("sessions only = %+v", hb)
	}
	// Nothing to read.
	m.RemoveAll("/proc")
	m.RemoveAll("/dev/pts")
	if hb := p.beat(hp); hb.Sessions != 0 || hb.InputAt != nil || hb.Processes != nil || hb.CpuPercent != nil {
		t.Errorf("empty beat = %+v", hb)
	}
}

func TestProbeTerminalGone(t *testing.T) {
	t.Parallel()
	m := agenttest.New(t)
	m.Write("/dev/pts/0", "")
	p := &probe{sys: goneStat{HostSystem{Root: m.Root}}, now: time.Now}
	if at := p.lastInput(); !at.IsZero() {
		t.Errorf("lastInput = %v", at)
	}
	if got := matching([]process{{comm: "a"}, {comm: "b"}}, nil); got != nil {
		t.Errorf("matching = %v", got)
	}
}

// goneStat is a machine whose terminals end between the listing and the
// look.
type goneStat struct{ HostSystem }

func (goneStat) Stat(string) (fs.FileInfo, error) { return nil, fs.ErrNotExist }

func TestHostSystem(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	h := HostSystem{Root: root}
	if err := h.MkdirAll("/etc/x", 0o755); err != nil {
		t.Fatal(err)
	}
	if err := h.WriteFile("/etc/x/f", []byte("one"), 0o640); err != nil {
		t.Fatal(err)
	}
	// Paths can't leave the root.
	if b, err := h.ReadFile("/../../etc/x/f"); err != nil || string(b) != "one" {
		t.Errorf("read = %q %v", b, err)
	}
	if fi, err := h.Stat("/etc/x/f"); err != nil || fi.Mode().Perm() != 0o640 {
		t.Errorf("stat = %v %v", fi, err)
	}
	if es, err := h.ReadDir("/etc/x"); err != nil || len(es) != 1 {
		t.Errorf("readdir = %v %v", es, err)
	}
	if err := h.Remove("/etc/x/f"); err != nil {
		t.Error(err)
	}
	if err := h.Remove("/etc/x/f"); err != nil {
		t.Errorf("removing a file that's gone: %v", err)
	}
	if err := h.Remove("/etc"); err == nil {
		t.Error("removed a folder that isn't empty")
	}
	if err := h.WriteFile("/nope/f", nil, 0o600); err == nil {
		t.Error("wrote in a folder that doesn't exist")
	}
	if err := h.MkdirAll("/etc/x/d", 0o755); err != nil {
		t.Fatal(err)
	}
	if err := h.WriteFile("/etc/x/d", []byte("x"), 0o600); err == nil {
		t.Error("wrote over a folder")
	}
	// LookPath finds executable files only.
	if err := h.MkdirAll("/usr/bin/dir", 0o755); err != nil {
		t.Fatal(err)
	}
	_ = h.WriteFile("/usr/bin/plain", nil, 0o644)
	_ = h.MkdirAll("/bin", 0o755)
	_ = h.WriteFile("/bin/tool", nil, 0o755)
	if p, err := h.LookPath("tool"); err != nil || p != "/bin/tool" {
		t.Errorf("tool = %q %v", p, err)
	}
	for _, name := range []string{"plain", "dir", "none"} {
		if _, err := h.LookPath(name); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestRunCommand(t *testing.T) {
	t.Parallel()
	out := newTail(5)
	if err := (HostSystem{}).Run(t.Context(), out, "/bin/sh", "-c", "pwd; echo $HOME; printf 123456789"); err != nil {
		t.Fatal(err)
	}
	if got := out.String(); got != "...\n56789" {
		t.Errorf("output = %q", got)
	}
	dir := t.TempDir()
	full := newTail(100)
	if err := runCommand(t.Context(), full, dir, nil, writersWait, "/bin/sh", "-c", "pwd; echo $HOME"); err != nil || full.String() != "/\n/root\n" {
		t.Errorf("output = %q %v", full.String(), err)
	}
	// A canceled command is killed with its children.
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	err := runCommand(ctx, newTail(10), dir, nil, writersWait, "/bin/sh", "-c", "sleep 30 & sleep 30; wait")
	if err == nil || time.Since(start) > 4*time.Second {
		t.Errorf("canceled = %v after %s", err, time.Since(start))
	}
	if err := runCommand(t.Context(), newTail(10), dir, nil, writersWait, filepath.Join(t.TempDir(), "none")); err == nil {
		t.Error("ran a missing command")
	}
	// A command that succeeds but leaves a child running, as a script
	// starting a daemon, returns at once and succeeds, and the child
	// keeps running and writing; one that fails still fails.
	// The child writes only once the test opens its gate, after the
	// command returned: a child on a timer of its own can write before
	// the output is copied on a loaded machine. It gives up waiting
	// after 10 seconds, so a command that waited for it fails instead of
	// hanging.
	gate, mark := filepath.Join(t.TempDir(), "gate"), filepath.Join(t.TempDir(), "alive")
	bg := newTail(100)
	script := "(i=0; while [ ! -e " + gate + " ] && [ $i -lt 1000 ]; do sleep 0.01; i=$((i+1)); done; echo late; touch " +
		mark + ") & echo started"
	if err := runCommand(t.Context(), bg, dir, nil, writersWait, "/bin/sh", "-c", script); err != nil || bg.String() != "started\n" {
		t.Errorf("a background child failed the command, or the command waited for it: %v %q", err, bg.String())
	}
	if err := os.WriteFile(gate, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if _, err := os.Stat(mark); err == nil {
			break
		}
	}
	if _, err := os.Stat(mark); err != nil {
		t.Errorf("the background child died after writing: %v", err)
	}
	if err := runCommand(t.Context(), newTail(100), dir, nil, writersWait, "/bin/sh", "-c", "sleep 2 & exit 3"); err == nil {
		t.Error("a failed command with a background child succeeded")
	}
	// Output files are removed, and the copy keeps the end of a long
	// output.
	if left, _ := os.ReadDir(dir); len(left) != 0 {
		t.Errorf("left %d output files", len(left))
	}
	long := newTail(outputKeep * 2)
	if err := runCommand(t.Context(), long, "", nil, writersWait, "/bin/sh", "-c", "head -c 100000 /dev/zero; printf end"); err != nil ||
		len(long.String()) != outputKeep || !strings.HasSuffix(long.String(), "end") {
		t.Errorf("long output: %d bytes, %v", len(long.String()), err)
	}
	// An output directory that can't be made, or written, fails the
	// command before it runs.
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := runCommand(t.Context(), newTail(10), filepath.Join(file, "sub"), nil, writersWait, "/bin/true"); err == nil {
		t.Error("ran without an output directory")
	}
	ro := t.TempDir()
	if err := os.Chmod(ro, 0o500); err != nil {
		t.Fatal(err)
	}
	if err := runCommand(t.Context(), newTail(10), ro, nil, writersWait, "/bin/true"); err == nil && os.Geteuid() != 0 {
		t.Error("ran without an output file")
	}
	copyTail(newTail(10), filepath.Join(t.TempDir(), "none"), outputKeep)
}
