package agent

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

// holdUIDs is the variable that has TestHoldUIDs hold uids.
const holdUIDs = "TIDEPOOL_TEST_HOLD_UIDS"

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
		cmd.Env = []string{holdUIDs + "=" + uids}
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

// attackKiller has TestAttackKiller attack the process of the pid read
// from its input, and killerUIDs has TestKillerRun be the kill helper for
// the uids.
const (
	attackKiller = "TIDEPOOL_TEST_ATTACK_KILLER"
	killerUIDs   = "TIDEPOOL_TEST_KILLER_UIDS"
)

// The gid and spare uid of TestKillAccountAsRoot's helper.
const (
	killerGID = 2147480100
	killerAs  = 2147480101
)

// TestAttackKiller is a guest's process in TestKillAccountAsRoot: it
// tries to kill, stop and trace the helper until it is killed itself.
func TestAttackKiller(t *testing.T) {
	if os.Getenv(attackKiller) == "" {
		t.Skip("run by TestKillAccountAsRoot")
	}
	in := bufio.NewReader(os.Stdin)
	_, _ = os.Stdout.WriteString("held\n")
	line, err := in.ReadString('\n')
	if err != nil {
		return
	}
	pid, _ := strconv.Atoi(strings.TrimSpace(line))
	_, _ = os.Stdout.WriteString("attacking\n")
	for {
		for _, sig := range []syscall.Signal{syscall.SIGKILL, syscall.SIGSTOP} {
			_ = syscall.Kill(pid, sig)
			_ = unix.Tgkill(pid, pid, sig)
		}
		if unix.PtraceSeize(pid) == nil {
			_ = unix.PtraceInterrupt(pid)
		}
	}
}

// TestKillerRun is the helper in TestKillAccountAsRoot: it kills once it
// is told to, and refuses the uids that aren't in the ranges the test
// uses for the guest.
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
	_, _ = bufio.NewReader(os.Stdin).ReadString('\n')
	k := hostKiller
	k.guests = func() (func(int) bool, error) {
		return guestMark{uid: 2147480200, sub: []idRange{{2147480201, 50}}}.holds, nil
	}
	_, _ = fmt.Fprintf(os.Stdout, "ended: %v\n", k.run(uids, killerGID, killerAs))
}

// TestKillAccountAsRoot runs the helper on the system itself for many
// uids whose processes all try to kill, stop and trace it: it kills every
// one of them, and neither root's processes, nor one that holds a uid of
// another account's, nor one of a uid that isn't the guest's though the
// helper was given it. Only root can start them (mise run test:root).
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
		cmd.Env = []string{env, "GOMAXPROCS=1"}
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
			t.Fatalf("read %q, %v; want %q", line, err, want)
		}
	}
	const notGuests = 2147480300
	var list []string
	var guests, others []proc
	for uid := 2147480200; uid < 2147480220; uid++ {
		list = append(list, strconv.Itoa(uid))
		guests = append(guests, start("TestAttackKiller", attackKiller+"=1", uint32(uid)))
	}
	list = slices.Insert(list, 10, strconv.Itoa(notGuests))
	for _, uid := range []uint32{0, notGuests, notGuests + 1} {
		others = append(others, start("TestAttackKiller", attackKiller+"=1", uid))
	}
	for _, p := range append(slices.Clone(guests), others...) {
		expect(p, "held")
	}
	helper := start("TestKillerRun", killerUIDs+"="+strings.Join(list, ","), 0)
	for _, p := range guests {
		_, _ = io.WriteString(p.in, strconv.Itoa(helper.Process.Pid)+"\n")
		expect(p, "attacking")
	}
	_, _ = io.WriteString(helper.in, "go\n")
	said, _ := io.ReadAll(helper.out)
	_ = helper.Wait()
	// It fails for the uid that isn't the guest's, and for that alone.
	if want := fmt.Sprintf("ended: the uid %d isn't a guest account's\n", notGuests); !helper.ProcessState.Success() || !strings.HasPrefix(string(said), want) {
		t.Errorf("the helper: %v, %q", helper.ProcessState, said)
	}
	killed := func(p proc) bool {
		_ = p.in.Close()
		_ = p.Wait()
		ws, _ := p.ProcessState.Sys().(syscall.WaitStatus)
		return ws.Signaled() && ws.Signal() == syscall.SIGKILL
	}
	for i, p := range guests {
		// One the helper killed is past this; another ends by it.
		_ = p.Process.Signal(syscall.SIGTERM)
		_ = p.Process.Signal(syscall.SIGCONT)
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
