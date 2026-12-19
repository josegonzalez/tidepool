package agenttest

import (
	"context"
	"io"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// TestMachineSSHD: sshd -o PidFile starts a fake daemon that Exit ends,
// and a package manager installs what Installs names, also through env.
func TestMachineSSHD(t *testing.T) {
	t.Parallel()
	m := New(t)
	ctx := context.Background()
	if err := m.Run(ctx, io.Discard, "/usr/sbin/sshd", "-o", "PidFile=/run/sshd.pid"); err != nil {
		t.Fatal(err)
	}
	pid := strings.TrimSpace(m.Read("/run/sshd.pid"))
	if got := m.Read("/proc/" + pid + "/stat"); !strings.HasPrefix(got, pid+" (sshd) S ") {
		t.Errorf("stat = %q", got)
	}
	n, _ := strconv.Atoi(pid)
	m.Exit(n)
	if m.Read("/proc/"+pid+"/stat") != "" || m.Read("/run/sshd.pid") == "" {
		t.Error("Exit")
	}
	if p := m.Process("x", "Z"); p == n {
		t.Error("reused a pid")
	}
	m.Installs("apt-get", "/usr/sbin/sshd2")
	if err := m.Run(ctx, io.Discard, "/usr/bin/env", "A=b", "apt-get", "install"); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(m.Path("/usr/sbin/sshd2")); err != nil || fi.Mode().Perm()&0o111 == 0 {
		t.Errorf("installed: %v", err)
	}
	if got := m.Ran(); !slices.Contains(got, "apt-get install") || !slices.Contains(got, "env A=b apt-get install") {
		t.Errorf("ran %q", got)
	}
	// env without a command does nothing.
	if err := m.Run(ctx, io.Discard, "/usr/bin/env", "A=b"); err != nil {
		t.Error(err)
	}
}
