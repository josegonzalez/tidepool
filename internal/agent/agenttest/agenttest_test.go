package agenttest

import (
	"context"
	"errors"
	"io"
	"os"
	"slices"
	"strings"
	"syscall"
	"testing"
)

func TestMachine(t *testing.T) {
	t.Parallel()
	m := New(t)
	if !strings.Contains(m.Read("/etc/ssh/sshd_config"), "Include") || m.Read("/nope") != "" {
		t.Error("the image's files")
	}
	if fi, err := os.Stat(m.Path("/usr/sbin/useradd")); err != nil || fi.Mode().Perm()&0o111 == 0 {
		t.Errorf("useradd: %v", err)
	}
	ctx := context.Background()
	var out strings.Builder
	for _, cmd := range [][]string{
		{"/usr/sbin/groupadd", "-g", "10000", "ada"},
		{"/usr/sbin/useradd", "-m", "-d", "/home/ada", "-u", "10000", "-g", "10000", "-s", "/bin/bash", "ada"},
		{"/usr/sbin/addgroup", "-g", "10001", "bob"},
		{"/usr/sbin/adduser", "-D", "-h", "/home/bob", "-u", "10001", "-G", "bob", "-s", "/bin/sh", "bob"},
		{"/usr/sbin/sshd", "-t"},
	} {
		if err := m.Run(ctx, &out, cmd[0], cmd[1:]...); err != nil {
			t.Fatal(err)
		}
	}
	if got := m.Read("/etc/passwd"); !strings.Contains(got, "ada:x:10000:10000::/home/ada:/bin/bash\n") ||
		!strings.Contains(got, "bob:x:10001:10001::/home/bob:/bin/sh\n") {
		t.Errorf("passwd = %q", got)
	}
	if got := m.Read("/etc/group"); !strings.Contains(got, "ada:x:10000:\n") || !strings.Contains(got, "bob:x:10001:\n") {
		t.Errorf("group = %q", got)
	}
	if got := m.Ran(); len(got) != 5 || got[4] != "sshd -t" {
		t.Errorf("ran %q", got)
	}

	m.Fail("sshd", errors.New("boom"), "bad config\n")
	if err := m.Run(ctx, &out, "/usr/sbin/sshd", "-t"); err == nil || out.String() != "bad config\n" {
		t.Errorf("failed sshd = %v %q", err, out.String())
	}
	m.Fail("sshd", nil, "")
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if err := m.Run(canceled, io.Discard, "/usr/sbin/sshd"); !errors.Is(err, context.Canceled) {
		t.Errorf("canceled = %v", err)
	}
	// usermod sets a password in /etc/shadow.
	if err := m.Run(ctx, io.Discard, "/usr/sbin/usermod", "-p", "*", "ada"); err != nil ||
		!strings.Contains(m.Read("/etc/shadow"), "ada:*:19000:") || !strings.Contains(m.Read("/etc/shadow"), "bob:!:19000:") {
		t.Errorf("usermod = %v, shadow %q", err, m.Read("/etc/shadow"))
	}
	// ssh-keygen makes the host key; sshd -f checks its file.
	m.RemoveAll(HostKey)
	if err := m.Run(ctx, io.Discard, "/usr/bin/ssh-keygen", "-A"); err != nil || m.Read(HostKey) == "" {
		t.Errorf("ssh-keygen = %v", err)
	}
	if err := m.Run(ctx, io.Discard, "/usr/sbin/sshd", "-t", "-f", "/etc/ssh/sshd_config"); err != nil {
		t.Error(err)
	}
	if err := m.Run(ctx, io.Discard, "/usr/sbin/sshd", "-t", "-f", "/etc/ssh/none"); err == nil {
		t.Error("checked a missing file")
	}
	// Kill is recorded, and fails as Fail says.
	if err := m.Kill(42, syscall.SIGHUP); err != nil || !slices.Contains(m.Ran(), "kill hangup 42") {
		t.Errorf("kill = %v, ran %q", err, m.Ran())
	}
	m.Fail("kill", errors.New("no such process"), "")
	if err := m.Kill(42, syscall.SIGHUP); err == nil {
		t.Error("kill didn't fail")
	}
	m.RemoveAll("/etc/passwd")
	if err := m.Run(ctx, io.Discard, "/usr/sbin/useradd", "-m", "-d", "/h", "-u", "1", "-g", "1", "-s", "/bin/sh", "x"); err == nil {
		t.Error("added to a missing passwd")
	}
	if got := m.Ran(); !slices.Contains(got, "useradd -m -d /h -u 1 -g 1 -s /bin/sh x") {
		t.Errorf("ran %q", got)
	}
}

// failTB records failures instead of ending the test.
type failTB struct {
	testing.TB
	fails int
}

func (f *failTB) Fatal(...any) { f.fails++ }

func TestMachineFailures(t *testing.T) {
	t.Parallel()
	m := New(t)
	f := &failTB{TB: t}
	m.t = f
	m.Write("/etc/passwd/x", "")
	m.Write("/etc/ssh", "")
	m.Exec("/missing/z/../../etc/passwd/y")
	if err := os.Chmod(m.Path("/etc"), 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(m.Path("/etc"), 0o755) })
	m.RemoveAll("/etc/group")
	if want := 6; f.fails < want && os.Geteuid() != 0 {
		t.Errorf("%d failures, want %d", f.fails, want)
	}
}
