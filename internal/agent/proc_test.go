package agent

import (
	"os"
	"regexp"
	"slices"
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
	proc(m, "10", "sleep", "sleep")
	proc(m, "11", "sshd-session", "sshd-session: dev@pts/0 ")
	proc(m, "12", "node", "node "+strings.Repeat("--flag ", 2000))
	// A sparse file: 64 MiB of zeros that take no room.
	if err := os.Truncate(m.Path("/proc/10/cmdline"), 64<<20); err != nil {
		t.Fatal(err)
	}
	sys := limitedSystem{HostSystem: HostSystem{Root: m.Root}, t: t, read: map[string]int{}}
	p := &probe{sys: sys, now: time.Now}
	b := p.beat(gen.AgentHeartbeatPlan{Processes: []string{"node", "sleep"},
		Signals: []gen.AgentHeartbeatPlanSignals{gen.AgentHeartbeatPlanSignalsAgentLoad}})
	if b.Sessions != 1 || b.Processes == nil || !slices.Equal(*b.Processes, []string{"sleep", "node"}) {
		t.Errorf("the heartbeat is %+v", b)
	}
	for _, pid := range []string{"10", "12"} {
		if n := sys.read["/proc/"+pid+"/cmdline"]; n != maxProcRead {
			t.Errorf("read %d bytes of %s's command line, want %d", n, pid, maxProcRead)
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
