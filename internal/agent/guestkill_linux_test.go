package agent

import (
	"bufio"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"testing"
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
