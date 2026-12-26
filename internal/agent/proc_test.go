package agent

import (
	"context"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/agent/agenttest"
	"github.com/josegonzalez/tidepool/internal/api/gen"
)

// ownersFile is a process's file whose size its owner has a say in.
var ownersFile = regexp.MustCompile(`^/proc/[0-9]+/(cmdline|comm|environ|status)$`)

// limitedSystem fails the test when a process's file is read whole, and
// notes how much each read of one gave.
type limitedSystem struct {
	HostSystem
	t    *testing.T
	read map[string]int
}

func (s limitedSystem) ReadFile(p string) ([]byte, error) {
	if ownersFile.MatchString(p) {
		s.t.Errorf("read %s without a limit", p)
		return nil, os.ErrInvalid
	}
	return s.HostSystem.ReadFile(p)
}

func (s limitedSystem) ReadFileMax(p string, limit int64) ([]byte, error) {
	b, err := s.HostSystem.ReadFileMax(p, limit)
	s.read[p] = len(b)
	return b, err
}

// TestReadFileMax reads the start of a file, and all of one that is no
// longer than the limit.
func TestReadFileMax(t *testing.T) {
	t.Parallel()
	m := agenttest.New(t)
	m.Write("/some/file", "0123456789")
	sys := HostSystem{Root: m.Root}
	for limit, want := range map[int64]string{0: "", 4: "0123", 10: "0123456789", 11: "0123456789"} {
		if b, err := sys.ReadFileMax("/some/file", limit); err != nil || string(b) != want {
			t.Errorf("with a limit of %d: %q, %v, want %q", limit, b, err, want)
		}
	}
	if _, err := sys.ReadFileMax("/some/other", 4); !os.IsNotExist(err) {
		t.Errorf("reading a missing file: %v", err)
	}
}

// TestHeartbeatHugeCommandLine: a process whose command line is a huge
// range of its memory costs a heartbeat no more than the limit, and the
// others are read as ever.
func TestHeartbeatHugeCommandLine(t *testing.T) {
	t.Parallel()
	m := agenttest.New(t)
	proc(m, "10", "sshd", "sshd")
	proc(m, "11", "sshd-session", "sshd-session: dev@pts/0 ")
	proc(m, "12", "node", "node "+strings.Repeat("--flag ", 2000))
	// A sparse file: 64 MiB of zeros that take no room.
	if err := os.Truncate(m.Path("/proc/10/cmdline"), 64<<20); err != nil {
		t.Fatal(err)
	}
	sys := limitedSystem{HostSystem: HostSystem{Root: m.Root}, t: t, read: map[string]int{}}
	p := &probe{sys: sys, now: time.Now}
	b := p.beat(gen.AgentHeartbeatPlan{Processes: []string{"node", "sshd"},
		Signals: []gen.AgentHeartbeatPlanSignals{gen.AgentHeartbeatPlanSignalsAgentLoad}})
	if b.Sessions != 1 || b.Processes == nil || !slices.Equal(*b.Processes, []string{"sshd", "node"}) {
		t.Errorf("the heartbeat is %+v", b)
	}
	// Only sshd's have theirs read.
	for pid, want := range map[string]int{"10": maxProcRead, "12": 0} {
		if n := sys.read["/proc/"+pid+"/cmdline"]; n != want {
			t.Errorf("read %d bytes of %s's command line, want %d", n, pid, want)
		}
	}
}

// TestReadUIDsManyGroups: a process with many groups has a long status,
// whose start names its uids.
func TestReadUIDsManyGroups(t *testing.T) {
	t.Parallel()
	m := agenttest.New(t)
	m.Write("/proc/10/status", "Name:\tsleep\nUmask:\t0022\nState:\tS (sleeping)\nUid:\t1000\t1001\t1002\t1003\nGid:\t1000\t1000\t1000\t1000\nGroups:\t"+
		strings.Repeat("4294967294 ", 65536)+"\nUid:\t0\t0\t0\t0\n")
	sys := limitedSystem{HostSystem: HostSystem{Root: m.Root}, t: t, read: map[string]int{}}
	ps, gone, err := uidProcesses(sys)
	if err != nil || gone || len(ps) != 1 || !slices.Equal(ps[0].uids, []int{1000, 1001, 1002, 1003}) {
		t.Errorf("read %+v, %v, %v", ps, gone, err)
	}
	if n := sys.read["/proc/10/status"]; n != maxProcRead {
		t.Errorf("read %d bytes, want %d", n, maxProcRead)
	}
	if _, err := readProc(sys, "11", "status"); !os.IsNotExist(err) {
		t.Errorf("reading a process that is gone: %v", err)
	}
}

// stuckSystem has the reads of some processes' command lines wait.
type stuckSystem struct {
	HostSystem
	until chan struct{}
	pids  []string
	began chan string
}

func (s stuckSystem) ReadFileMax(p string, limit int64) ([]byte, error) {
	if pid, ok := strings.CutSuffix(strings.TrimPrefix(p, procDir+"/"), "/cmdline"); ok && slices.Contains(s.pids, pid) {
		s.began <- pid
		<-s.until
	}
	return s.HostSystem.ReadFileMax(p, limit)
}

// TestHeartbeatStuckCommandLine: processes whose command lines can't be
// read in time hold a heartbeat up for one wait together, and aren't read
// again while a read of theirs waits. Meanwhile no session is lost from
// the count, and no other process's memory is read.
func TestHeartbeatStuckCommandLine(t *testing.T) {
	t.Parallel()
	m := agenttest.New(t)
	sys := stuckSystem{HostSystem: HostSystem{Root: m.Root}, until: make(chan struct{}), began: make(chan string, 100)}
	proc(m, "10", "sshd", "sshd: dev@pts/0")
	proc(m, "11", "sshd-session", "sshd-session: ann@pts/1")
	proc(m, "12", "sleep", "sleep 60")
	const wait = 300 * time.Millisecond
	p := &probe{sys: &sys, now: time.Now, wait: wait}
	beat := func(want int) {
		t.Helper()
		if n := p.beat(gen.AgentHeartbeatPlan{}).Sessions; n != want {
			t.Errorf("counted %d sessions, want %d", n, want)
		}
	}
	beat(2)
	m.RemoveAll("/proc/11")
	sys.pids = append(sys.pids, "12")
	for i := range maxStuckReads + 1 {
		pid := strconv.Itoa(20 + i)
		sys.pids = append(sys.pids, pid)
		proc(m, pid, "sshd", "sshd: eve@pts/"+pid)
	}
	// The first one takes the whole wait, and each heartbeat finds one
	// more, until as many wait as may.
	for i := range maxStuckReads + 2 {
		beat(2)
		if n := len(sys.began); n != min(i+1, maxStuckReads) {
			t.Errorf("%d reads wait after %d heartbeats", n, i+1)
		}
	}
	// An agent that starts then doesn't know the count.
	fresh := &probe{sys: &sys, now: time.Now, wait: wait}
	m.RemoveAll("/proc/10")
	if n := fresh.beat(gen.AgentHeartbeatPlan{}).Sessions; n != 1 {
		t.Errorf("counted %d sessions without a count from before, want 1", n)
	}
	close(sys.until)
	for _, p := range []*probe{p, fresh} {
		eventually(t, "the reads' end", func() bool { p.cmdlines.mu.Lock(); defer p.cmdlines.mu.Unlock(); return len(p.cmdlines.stuck) == 0 })
	}
	beat(maxStuckReads + 1)
}

// lateSystem has a read end just as ctx does.
type lateSystem struct {
	HostSystem
	ctx context.Context
}

func (s lateSystem) ReadFileMax(string, int64) ([]byte, error) {
	<-s.ctx.Done()
	return []byte("sshd: dev@pts/0"), nil
}

// TestCommandLineReadAtTheLimit: a read that ends as the time runs out is
// returned whole or not at all. The race detector sees one that is still
// being written.
func TestCommandLineReadAtTheLimit(t *testing.T) {
	t.Parallel()
	for range 200 {
		ctx, cancel := context.WithCancel(t.Context())
		c := &cmdlines{}
		time.AfterFunc(0, cancel)
		line, ok := c.read(ctx, lateSystem{ctx: ctx}, "10")
		if got := string(line); (ok && got != "sshd: dev@pts/0") || (!ok && got != "") {
			t.Fatalf("read %q, %v", got, ok)
		}
		eventually(t, "the read's end", func() bool { c.mu.Lock(); defer c.mu.Unlock(); return len(c.stuck) == 0 })
	}
}

// TestReadSSHDReadsNoUsersMemory: a user's process named sshd can't have
// a revocation wait for its memory.
func TestReadSSHDReadsNoUsersMemory(t *testing.T) {
	t.Parallel()
	f := newFakeSSHD(t)
	user := f.process("sshd", 1, fakeUID, "sshd: alice@notty", -1)
	sys := limitedSystem{HostSystem: HostSystem{Root: f.Root}, t: t, read: map[string]int{}}
	if p, ok := readSSHD(sys, user); !ok || p.uid != fakeUID {
		t.Errorf("read %+v, %v", p, ok)
	}
	if _, read := sys.read["/proc/"+strconv.Itoa(user)+"/cmdline"]; read {
		t.Error("read a user's command line")
	}
}
