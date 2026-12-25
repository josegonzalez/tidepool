package agent

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

// holdUIDs is the variable that has TestHoldUIDs hold uids.
const holdUIDs = "TIDEPOOL_TEST_HOLD_UIDS"

// noRaceSleep has a process built with the race detector end at once,
// where it otherwise waits a second first.
const noRaceSleep = "GORACE=atexit_sleep_ms=0"

// TestHoldUIDs is the process TestKillUnreachedAsRoot starts: it takes
// the real, effective and saved uids and waits.
func TestHoldUIDs(t *testing.T) {
	f := strings.Fields(os.Getenv(holdUIDs))
	if len(f) != 3 {
		t.Skip("run by TestKillUnreachedAsRoot")
	}
	var ids [3]int
	for i := range f {
		ids[i], _ = strconv.Atoi(f[i])
	}
	if err := syscall.Setresuid(ids[0], ids[1], ids[2]); err != nil {
		t.Fatal(err)
	}
	_, _ = os.Stdout.WriteString("held\n")
	_, _ = io.Copy(io.Discard, os.Stdin)
}

// TestKillUnreachedAsRoot kills, on the system itself, a process that
// holds a uid only as its effective uid, and not one of root's that does,
// nor one without the uid. Only root can start them (mise run test:root).
func TestKillUnreachedAsRoot(t *testing.T) {
	t.Parallel()
	if os.Geteuid() != 0 {
		t.Skip("only root can start processes of other uids")
	}
	const uid = 2147480011
	s, mark := steps{sys: HostSystem{}}, guestMark{uid: uid}
	for uids, want := range map[string]bool{
		"2147480012 2147480011 2147480012": true,
		"0 2147480011 0":                   false,
		"2147480012 2147480012 2147480012": false,
	} {
		cmd := exec.Command("/proc/self/exe", "-test.run=^TestHoldUIDs$")
		cmd.Env = []string{holdUIDs + "=" + uids, noRaceSleep}
		in, _ := cmd.StdinPipe()
		out, _ := cmd.StdoutPipe()
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		if line, err := bufio.NewReader(out).ReadString('\n'); err != nil || line != "held\n" {
			t.Fatalf("%s: %q, %v", uids, line, err)
		}
		p, err := readUIDs(s.sys, cmd.Process.Pid)
		if err != nil {
			t.Fatal(err)
		}
		if got := s.killUnreached(p, mark); got != want {
			t.Errorf("%s: killed = %v, want %v", uids, got, want)
		}
		_ = in.Close()
		_ = cmd.Wait()
		ws, _ := cmd.ProcessState.Sys().(syscall.WaitStatus)
		if got := ws.Signaled() && ws.Signal() == syscall.SIGKILL; got != want {
			t.Errorf("%s: %v", uids, cmd.ProcessState)
		}
	}
}

// attackKiller has TestAttackKiller attack the processes it is told to,
// and killerUIDs has TestKillerRun be the kill helper for the uids.
const (
	attackKiller = "TIDEPOOL_TEST_ATTACK_KILLER"
	killerUIDs   = "TIDEPOOL_TEST_KILLER_UIDS"
)

// The gid and spare uid of TestKillAccountAsRoot's helper.
const (
	killerGID = 2147480100
	killerAs  = 2147480101
)

// TestAttackKiller is a guest's process in TestKillAccountAsRoot: for
// each pid it reads it tries to trace, stop and kill that process and
// each thread of it, and says how many of them it reached.
func TestAttackKiller(t *testing.T) {
	if os.Getenv(attackKiller) == "" {
		t.Skip("run by TestKillAccountAsRoot")
	}
	in := bufio.NewReader(os.Stdin)
	_, _ = os.Stdout.WriteString("held\n")
	for {
		line, err := in.ReadString('\n')
		if err != nil {
			return
		}
		pid, _ := strconv.Atoi(strings.TrimSpace(line))
		tasks, _ := os.ReadDir("/proc/" + strconv.Itoa(pid) + "/task")
		reached := 0
		try := func(err error) {
			if err == nil {
				reached++
			}
		}
		for _, task := range tasks {
			tid, _ := strconv.Atoi(task.Name())
			try(unix.PtraceSeize(tid))
			try(unix.Tgkill(pid, tid, syscall.SIGSTOP))
			try(unix.Tgkill(pid, tid, syscall.SIGKILL))
		}
		try(syscall.Kill(pid, syscall.SIGSTOP))
		try(syscall.Kill(pid, syscall.SIGKILL))
		_, _ = fmt.Fprintf(os.Stdout, "reached %d, threads seen %v\n", reached, len(tasks) > 1)
	}
}

// TestKillerRun is the helper in TestKillAccountAsRoot. Once it has a uid
// it says so and waits before it signals, and it refuses the uids that
// aren't in the ranges the test uses for the guest.
func TestKillerRun(t *testing.T) {
	list := os.Getenv(killerUIDs)
	if list == "" {
		t.Skip("run by TestKillAccountAsRoot")
	}
	var uids []int
	for f := range strings.SplitSeq(list, ",") {
		uid, _ := strconv.Atoi(f)
		uids = append(uids, uid)
	}
	in := bufio.NewReader(os.Stdin)
	k := hostKiller
	k.guests = func() (func(int) bool, error) {
		return guestMark{uid: 2147480200, sub: []idRange{{2147480201, 50}}}.holds, nil
	}
	k.kill = func(pid int, sig syscall.Signal) error {
		if sig == syscall.SIGSTOP {
			_, _ = fmt.Fprintf(os.Stdout, "as %d\n", syscall.Geteuid())
			_, _ = in.ReadString('\n')
		}
		return syscall.Kill(pid, sig)
	}
	_, _ = fmt.Fprintf(os.Stdout, "ended: %v\n", k.run(uids, killerGID, killerAs))
}

// TestKillAccountAsRoot runs the helper on the system itself for many
// uids, each with a process that tries to kill, stop and trace it while
// it has that uid: it kills every one of them, and neither root's
// processes, nor one that holds a uid of another account's, nor one of a
// uid that isn't the guest's though the helper was given it. Only root
// can start them (mise run test:root, and CI's test job).
func TestKillAccountAsRoot(t *testing.T) {
	t.Parallel()
	if os.Geteuid() != 0 {
		t.Skip("only root can start processes of other uids")
	}
	type proc struct {
		*exec.Cmd
		in  io.WriteCloser
		out *bufio.Reader
	}
	start := func(test, env string, uid uint32) proc {
		cmd := exec.Command("/proc/self/exe", "-test.run=^"+test+"$")
		cmd.Env = []string{env, noRaceSleep}
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uid, Gid: uid}}
		in, _ := cmd.StdinPipe()
		out, _ := cmd.StdoutPipe()
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		return proc{cmd, in, bufio.NewReader(out)}
	}
	expect := func(p proc, want string) {
		t.Helper()
		if line, err := p.out.ReadString('\n'); err != nil || line != want+"\n" {
			t.Errorf("read %q, %v; want %q", line, err, want)
		}
	}
	const notGuests = 2147480300
	var list []string
	var guests, others []proc
	for uid := 2147480200; uid < 2147480210; uid++ {
		list = append(list, strconv.Itoa(uid))
		guests = append(guests, start("TestAttackKiller", attackKiller+"=1", uint32(uid)))
	}
	given := slices.Insert(slices.Clone(list), 5, strconv.Itoa(notGuests))
	for _, uid := range []uint32{0, notGuests, notGuests + 1} {
		others = append(others, start("TestAttackKiller", attackKiller+"=1", uid))
	}
	for _, p := range append(slices.Clone(guests), others...) {
		expect(p, "held")
	}
	helper := start("TestKillerRun", killerUIDs+"="+strings.Join(given, ","), 0)
	for i, p := range guests {
		expect(helper, "as "+list[i])
		_, _ = io.WriteString(p.in, strconv.Itoa(helper.Process.Pid)+"\n")
		expect(p, "reached 0, threads seen true")
		_, _ = io.WriteString(helper.in, "go\n")
	}
	// It fails for the uid that isn't the guest's, and for that alone.
	expect(helper, fmt.Sprintf("ended: the uid %d isn't a guest account's", notGuests))
	rest, _ := io.ReadAll(helper.out)
	if err := helper.Wait(); err != nil {
		t.Errorf("the helper: %v, after %s", err, rest)
	}
	// One that is left ends as its input does.
	killed := func(p proc) bool {
		_ = p.in.Close()
		_ = p.Wait()
		ws, _ := p.ProcessState.Sys().(syscall.WaitStatus)
		return ws.Signaled() && ws.Signal() == syscall.SIGKILL
	}
	for i, p := range guests {
		if !killed(p) {
			t.Errorf("the guest's process %d: %v", i, p.ProcessState)
		}
	}
	for i, p := range others {
		if killed(p) || !p.ProcessState.Success() {
			t.Errorf("the other process %d: %v", i, p.ProcessState)
		}
	}
}

// TestResetScheduling: a thread that was pinned to one CPU and made idle
// is scheduled as before. Only a process with CAP_SYS_NICE, as root on the
// system itself, gets its policy and nice value back.
func TestResetScheduling(t *testing.T) {
	t.Parallel()
	// The thread ends with the test: it isn't unlocked.
	runtime.LockOSThread()
	read := func() (unix.SchedAttr, unix.CPUSet) {
		t.Helper()
		attr, err := unix.SchedGetAttr(0, 0)
		var cpus unix.CPUSet
		if err := errors.Join(err, unix.SchedGetaffinity(0, &cpus)); err != nil {
			t.Fatal(err)
		}
		return *attr, cpus
	}
	attr, cpus := read()
	var one unix.CPUSet
	for cpu := range 1024 {
		if cpus.IsSet(cpu) {
			one.Set(cpu)
			break
		}
	}
	reset := scheduling()
	if err := errors.Join(unix.SchedSetaffinity(0, &one), unix.Setpriority(unix.PRIO_PROCESS, 0, 19),
		unix.SchedSetAttr(0, &unix.SchedAttr{Size: unix.SizeofSchedAttr, Policy: unix.SCHED_IDLE, Nice: 19}, 0)); err != nil {
		t.Fatal(err)
	}
	may := unix.Setpriority(unix.PRIO_PROCESS, 0, 18) == nil
	// Another thread resets it, as in the helper.
	done := make(chan struct{})
	go func() { defer close(done); reset() }()
	<-done
	gotAttr, gotCPUs := read()
	if gotCPUs != cpus {
		t.Errorf("CPUs = %v, want %v", gotCPUs, cpus)
	}
	if may && (gotAttr.Policy != attr.Policy || gotAttr.Nice != attr.Nice) {
		t.Errorf("scheduling = %+v, want %+v", gotAttr, attr)
	}
}
