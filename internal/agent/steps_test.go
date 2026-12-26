package agent

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/josegonzalez/tidepool/internal/agent/agenttest"
	"github.com/josegonzalez/tidepool/internal/api/gen"
)

const testCAKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl tidepool-ssh-ca"

// newSteps returns steps on a fake machine, with the state folder in a
// temporary folder.
func newSteps(t *testing.T) (steps, *agenttest.Machine) {
	t.Helper()
	m := agenttest.New(t)
	return steps{records: &devcontainerRecords{}, sys: HostSystem{Root: m.Root, Command: m.Run, Kill: m.Kill}, stateDir: filepath.Join(t.TempDir(), "state")}, m
}

func TestSSHDStepDropIn(t *testing.T) {
	t.Parallel()
	s, m := newSteps(t)
	m.Write(SSHDConfig, "Include /etc/ssh/sshd_config.d/*.conf\n"+sshdBlockBegin+"\nold\n"+sshdBlockEnd+"\nPort 22\n")
	out, err := s.sshd(t.Context(), []string{testCAKey})
	if err != nil {
		t.Fatal(err)
	}
	if out != "sshd trusts the SSH CA ("+SSHDDropIn+"); reloaded sshd" {
		t.Errorf("out = %q", out)
	}
	if got := m.Read(SSHCAFile); got != testCAKey+"\n" {
		t.Errorf("CA = %q", got)
	}
	if got := m.Read(SSHDDropIn); got != SSHDDirectives {
		t.Errorf("drop-in = %q", got)
	}
	// An old block at the top is taken out.
	if got := m.Read(SSHDConfig); got != "Include /etc/ssh/sshd_config.d/*.conf\nPort 22\n" {
		t.Errorf("sshd_config = %q", got)
	}
	if fi, err := os.Stat(m.Path(PrincipalsDir)); err != nil || !fi.IsDir() {
		t.Errorf("principals folder: %v", err)
	}
	want := []string{"sshd -T -f /dev/null", "sshd -t -f " + sshdCandidate, "sshd -t", "systemctl is-active --quiet ssh.service", "systemctl show --property=MainPID ssh.service", "sshd -T", "sshd -T",
		"systemctl try-reload-or-restart ssh.service", "systemctl is-active --quiet ssh.service", "systemctl is-active --quiet sshd.service",
		"systemctl show --property=MainPID sshd.service", "sshd -T", "sshd -T", "systemctl try-reload-or-restart sshd.service",
		"systemctl is-active --quiet sshd.service"}
	if got := m.Ran(); !slices.Equal(got, want) {
		t.Errorf("ran %q", got)
	}
}

func TestSSHDStepInConfig(t *testing.T) {
	t.Parallel()
	s, m := newSteps(t)
	m.Write(SSHDConfig, "Port 22\nMatch User git\n  X11Forwarding no\n")
	m.RemoveAll("/usr/bin/systemctl")
	m.Write("/run/sshd.pid", strconv.Itoa(m.SSHD(22))+"\n")
	for _, did := range []string{reloadedSSHD, knownSSHD} {
		out, err := s.sshd(t.Context(), []string{testCAKey})
		if err != nil {
			t.Fatal(err)
		}
		if out != "sshd trusts the SSH CA ("+SSHDConfig+"); "+did {
			t.Errorf("out = %q", out)
		}
	}
	// The block is at the top, once.
	want := sshdBlockBegin + "\n" + SSHDDirectives + sshdBlockEnd + "\nPort 22\nMatch User git\n  X11Forwarding no\n"
	if got := m.Read(SSHDConfig); got != want {
		t.Errorf("sshd_config = %q", got)
	}
	if got := m.Ran(); !slices.Contains(got, "kill hangup "+strings.TrimSpace(m.Read("/run/sshd.pid"))) {
		t.Errorf("ran %q", got)
	}
}

func TestSSHDStepReload(t *testing.T) {
	t.Parallel()
	s, m := newSteps(t)
	// systemd that has no sshd unit, a bad pid file and a good one.
	m.Fail("systemctl", errors.New("exit status 5"), "")
	m.Write("/run/sshd.pid", "nope")
	pid := m.SSHD(22)
	m.Write("/var/run/sshd.pid", strconv.Itoa(pid))
	if got, _, err := s.reloadSSHD(t.Context()); err != nil || got != "reloaded sshd" || !slices.Contains(m.Ran(), "kill hangup "+strconv.Itoa(pid)) {
		t.Errorf("reload = %q %v, ran %q", got, err, m.Ran())
	}
	if err := s.dropTold(); err != nil {
		t.Fatal(err)
	}
	m.Fail("kill", errors.New("no such process"), "")
	if got, _, err := s.reloadSSHD(t.Context()); err == nil {
		t.Errorf("reload of an sshd that takes no signal = %q", got)
	}
	m.Fail("kill", nil, "")
	// One that couldn't start again isn't told to.
	m.Handle("sshd", func(context.Context, io.Writer, []string) error { return errors.New("exit status 1") })
	n := len(m.Ran())
	if got, _, err := s.reloadSSHD(t.Context()); err == nil || slices.Contains(m.Ran()[n:], "kill hangup "+strconv.Itoa(pid)) {
		t.Errorf("reload of an sshd that can't start = %q, %v, ran %q", got, err, m.Ran()[n:])
	}
	m.Handle("sshd", func(context.Context, io.Writer, []string) error { return agenttest.ErrDefault })
	// A pid file whose pid is gone, a zombie or another program, as a
	// restarted container's stale pid file names, isn't signalled.
	m.Exit(pid)
	for _, p := range []int{pid + 1000, m.Process("sshd", "Z"), m.Process("tidepool", "S")} {
		m.Write("/var/run/sshd.pid", strconv.Itoa(p))
		if got, state, _ := s.reloadSSHD(t.Context()); state != sshdStopped || got != "sshd wasn't seen running; it reads the settings when it starts" {
			t.Errorf("pid %d: reload = %q", p, got)
		}
	}
}

func TestSSHDStepFailures(t *testing.T) {
	t.Parallel()
	s, m := newSteps(t)
	if _, err := s.sshd(t.Context(), []string{"not a key"}); err == nil || !strings.Contains(err.Error(), "isn't valid") {
		t.Errorf("bad key: %v", err)
	}
	m.Fail("sshd", errors.New("exit status 255"), "line 3: Bad configuration option: Nope\n")
	_, err := s.sshd(t.Context(), []string{testCAKey})
	if err == nil || !strings.Contains(detail(err), "Bad configuration option") {
		t.Errorf("sshd -t: %v", err)
	}
	m.Fail("sshd", nil, "")
	// sshd that isn't installed gets the CA's key only; without sshd
	// itself the configuration isn't checked.
	m.RemoveAll("/usr/sbin/sshd")
	if _, err := s.sshd(t.Context(), []string{testCAKey}); err != nil {
		t.Error(err)
	}
	m.RemoveAll(SSHDConfig)
	if out, err := s.sshd(t.Context(), []string{testCAKey}); err != nil || out != "sshd isn't installed; wrote the SSH CA's key only" {
		t.Errorf("no sshd = %q %v", out, err)
	}
	// Files that can't be written fail the step.
	m.RemoveAll("/etc/ssh")
	m.Write("/etc/ssh", "a file")
	if _, err := s.sshd(t.Context(), []string{testCAKey}); err == nil {
		t.Error("no folder for the principals")
	}
	s2, m2 := newSteps(t)
	m2.RemoveAll(SSHCAFile)
	if err := os.Mkdir(m2.Path(SSHCAFile), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := s2.sshd(t.Context(), []string{testCAKey}); err == nil {
		t.Error("wrote the CA over a folder")
	}
	s3, m3 := newSteps(t)
	m3.RemoveAll(SSHDConfig)
	if err := os.Mkdir(m3.Path(SSHDConfig), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := s3.sshd(t.Context(), []string{testCAKey}); err == nil {
		t.Error("read a folder as sshd_config")
	}
	s4, m4 := newSteps(t)
	m4.Write("/etc/ssh/sshd_config.d", "a file")
	if _, err := s4.sshd(t.Context(), []string{testCAKey}); err == nil {
		t.Error("no folder for the drop-in")
	}
	s5, m5 := newSteps(t)
	if err := os.MkdirAll(m5.Path(SSHDDropIn), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := s5.sshd(t.Context(), []string{testCAKey}); err == nil {
		t.Error("wrote the drop-in over a folder")
	}
	s6, m6 := newSteps(t)
	m6.Write(SSHDConfig, "Port 22\n")
	if err := os.Chmod(m6.Path("/etc/ssh"), 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(m6.Path("/etc/ssh"), 0o755) })
	if _, err := s6.sshd(t.Context(), []string{testCAKey}); err == nil && os.Geteuid() != 0 {
		t.Error("wrote sshd_config in a read-only folder")
	}
}

func TestWithoutBlock(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{
		"Port 22\n":                    "Port 22\n",
		sshdBlockBegin + "\nunended\n": sshdBlockBegin + "\nunended\n",
		"a\n" + sshdBlockBegin + "\nx\n" + sshdBlockEnd + "\nb\n": "a\nb\n",
	} {
		if got := string(withoutBlock([]byte(in))); got != want {
			t.Errorf("withoutBlock(%q) = %q", in, got)
		}
	}
}

func TestSetupScriptStep(t *testing.T) {
	t.Parallel()
	s, m := newSteps(t)
	var script string
	var mode os.FileMode
	s.sys = HostSystem{Root: m.Root, Command: func(ctx context.Context, out io.Writer, name string, args ...string) error {
		b, _ := os.ReadFile(args[0])
		fi, _ := os.Stat(args[0])
		script, mode = string(b), fi.Mode().Perm()
		return m.Run(ctx, out, name, args...)
	}}
	out, err := s.setupScript(t.Context(), "echo hi\n")
	if err != nil || out.own != "the setup script ran" || script != "echo hi\n" || mode != 0o700 {
		t.Fatalf("setup = %q %v, script %q %v", out, err, script, mode)
	}
	if _, err := os.Stat(filepath.Join(s.stateDir, setupScriptName)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the script is left: %v", err)
	}
	// It runs once per server.
	if out, err := s.setupScript(t.Context(), "echo hi\n"); err != nil || out.own != "the setup script already ran on this server" {
		t.Errorf("again = %q %v", out, err)
	}
	if n := strings.Count(strings.Join(m.Ran(), "\n"), "sh /"); n != 1 {
		t.Errorf("ran the script %d times", n)
	}
}

func TestSetupScriptStepOutput(t *testing.T) {
	t.Parallel()
	s, m := newSteps(t)
	m.Fail("sh", errors.New("exit status 1"), strings.Repeat("x", maxStepOutput)+"\nbroke\n")
	_, err := s.setupScript(t.Context(), "false")
	if err == nil || err.Error() != "the setup script failed: exit status 1" {
		t.Fatalf("err = %v", err)
	}
	d := detail(err)
	if !strings.HasPrefix(d, "the setup script failed: exit status 1\n...\n") || !strings.HasSuffix(d, "\nbroke\n") ||
		len(d) > maxStepOutput+100 {
		t.Errorf("detail = %q...", d[:80])
	}
	if !errors.Is(err, err.(*outputError).err) {
		t.Error("the error doesn't unwrap")
	}
	if _, err := os.Stat(filepath.Join(s.stateDir, setupScriptDone)); !errors.Is(err, os.ErrNotExist) {
		t.Error("a failed script is marked as run")
	}
	// Its output is the step's detail.
	m.Fail("sh", nil, "")
	s2, m2 := newSteps(t)
	s2.sys = HostSystem{Root: m2.Root, Command: func(_ context.Context, out io.Writer, _ string, _ ...string) error {
		_, _ = io.WriteString(out, "installed go\n")
		return nil
	}}
	if out, err := s2.setupScript(t.Context(), "x"); err != nil || out.own != "" || out.printed != "installed go\n" {
		t.Errorf("output = %q %v", out, err)
	}
	// Out of time.
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	m.Fail("sh", context.Canceled, "")
	if _, err := s.setupScript(ctx, "sleep 1"); err == nil || !strings.Contains(err.Error(), "ran out of time") {
		t.Errorf("canceled: %v", err)
	}
	if detail(errors.New("plain")) != "plain" {
		t.Error("a plain error's detail")
	}
	// What was said around a command's failure is said, and its output once.
	err = fmt.Errorf("the step ran out of time after 2m0s: %w", fmt.Errorf("setting the account's login shell: %w",
		&outputError{err: errors.New("usermod failed: exit status 1"), output: "locked"}))
	if msg, output := details(err); msg != "the step ran out of time after 2m0s: setting the account's login shell: usermod failed: exit status 1" || output != "locked" {
		t.Errorf("details = %q, %q", msg, output)
	}
}

func TestSetupScriptStepFiles(t *testing.T) {
	t.Parallel()
	s, m := newSteps(t)
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	s.stateDir = filepath.Join(file, "state")
	if _, err := s.setupScript(t.Context(), "x"); err == nil {
		t.Error("no state folder")
	}
	// A state folder the script can't be written in.
	s.stateDir = t.TempDir()
	if err := os.Chmod(s.stateDir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(s.stateDir, 0o700) })
	if _, err := s.setupScript(t.Context(), "x"); err == nil && os.Geteuid() != 0 {
		t.Error("wrote the script in a read-only folder")
	}
	// The marker can't be written: the script made its folder read-only.
	dir := t.TempDir()
	s.stateDir = dir
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	s.sys = HostSystem{Root: m.Root, Command: func(context.Context, io.Writer, string, ...string) error {
		return os.Chmod(dir, 0o500)
	}}
	if _, err := s.setupScript(t.Context(), "x"); err == nil && os.Geteuid() != 0 {
		t.Error("marked the script as run in a read-only folder")
	}
}

func ada(sudo bool) gen.AgentAccount {
	return gen.AgentAccount{Login: "ada", Uid: 10000, Gid: 10000, Principal: "tidepool:vm1:ada", Sudo: sudo}
}

func TestAccountStep(t *testing.T) {
	t.Parallel()
	s, m := newSteps(t)
	m.Write(SudoersFile, "bob"+sudoersLineSufix+"\n")
	out, err := s.account(t.Context(), ada(true))
	if err != nil || out != "account ada (uid 10000, gid 10000) made; passwordless sudo; login shell /bin/bash (the default)" {
		t.Fatalf("account = %q %v", out, err)
	}
	want := []string{"groupadd -g 10000 ada", "useradd -m -d /home/ada -u 10000 -g 10000 -s /usr/local/bin/tidepool-shell ada",
		"usermod -p * ada", "visudo -cf " + SudoersFile + ".check"}
	if got := m.Ran(); !slices.Equal(got, want) {
		t.Errorf("ran %q", got)
	}
	if got := m.Read(PrincipalsDir + "/ada"); got != "tidepool:vm1:ada\n" {
		t.Errorf("principals = %q", got)
	}
	if got := m.Read(SudoersFile); got != "bob"+sudoersLineSufix+"\nada"+sudoersLineSufix+"\n" {
		t.Errorf("sudoers = %q", got)
	}
	if fi, _ := os.Stat(m.Path(SudoersFile)); fi.Mode().Perm() != 0o440 {
		t.Errorf("sudoers mode = %v", fi.Mode())
	}
	if _, err := os.Stat(m.Path(SudoersFile + ".check")); !errors.Is(err, os.ErrNotExist) {
		t.Error("the check's copy is left")
	}
	// Again: nothing to do.
	if out, err := s.account(t.Context(), ada(true)); err != nil || out != "account ada (uid 10000, gid 10000) exists; passwordless sudo; login shell /bin/bash (the default)" {
		t.Errorf("again = %q %v", out, err)
	}
	// The account's password is "*", not locked, so sshd without PAM
	// takes its certificate.
	if got := m.Read("/etc/shadow"); !strings.Contains(got, "\nada:*:") {
		t.Errorf("shadow = %q", got)
	}
	if n := len(m.Ran()); n != 4 {
		t.Errorf("ran %d commands", n)
	}
	// Without sudo, the line goes; the last line takes the file.
	if out, err := s.account(t.Context(), ada(false)); err != nil || !strings.Contains(out, "; no sudo;") {
		t.Errorf("no sudo = %q %v", out, err)
	}
	if got := m.Read(SudoersFile); got != "bob"+sudoersLineSufix+"\n" {
		t.Errorf("sudoers = %q", got)
	}
	m.RemoveAll(SudoersFile)
	m.Write(SudoersFile, "ada"+sudoersLineSufix+"\n")
	if _, err := s.account(t.Context(), ada(false)); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(m.Path(SudoersFile)); !errors.Is(err, os.ErrNotExist) {
		t.Error("an empty sudoers file is left")
	}
}

func TestAccountStepBusybox(t *testing.T) {
	t.Parallel()
	s, m := newSteps(t)
	for _, c := range []string{"/usr/sbin/groupadd", "/usr/sbin/useradd", "/usr/sbin/usermod", "/bin/bash", "/usr/sbin/visudo"} {
		m.RemoveAll(c)
	}
	m.Exec("/usr/sbin/addgroup")
	m.Exec("/usr/sbin/adduser")
	if _, err := s.account(t.Context(), ada(true)); err != nil {
		t.Fatal(err)
	}
	want := []string{"addgroup -g 10000 ada", "adduser -D -h /home/ada -u 10000 -G ada -s /usr/local/bin/tidepool-shell ada"}
	if got := m.Ran(); !slices.Equal(got, want) {
		t.Errorf("ran %q", got)
	}
	// Without usermod the agent unlocks the account in /etc/shadow
	// itself, keeping the file's mode.
	if got := m.Read("/etc/shadow"); got != "root:*:19000:0:99999:7:::\nada:*:19000:0:99999:7:::\n" {
		t.Errorf("shadow = %q", got)
	}
	// No sudo installed.
	m.RemoveAll("/usr/bin/sudo")
	if out, err := s.account(t.Context(), ada(true)); err != nil || !strings.Contains(out, "; sudo isn't installed;") {
		t.Errorf("no sudo = %q %v", out, err)
	}
	// Neither tool.
	s2, m2 := newSteps(t)
	m2.RemoveAll("/usr/sbin/groupadd")
	if _, err := s2.account(t.Context(), ada(true)); err == nil || !strings.Contains(err.Error(), "neither groupadd") {
		t.Errorf("no groupadd: %v", err)
	}
	m2.RemoveAll("/usr/sbin/useradd")
	m2.Write("/etc/group", "ada:x:10000:\n")
	if _, err := s2.account(t.Context(), ada(true)); err == nil || !strings.Contains(err.Error(), "neither useradd") {
		t.Errorf("no useradd: %v", err)
	}
}

func TestAccountStepRefuses(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		passwd, group string
		account       gen.AgentAccount
		want          string
	}{
		"bad login":     {account: gen.AgentAccount{Login: "../x", Uid: 1, Gid: 1}, want: "isn't one the agent makes"},
		"root uid":      {account: gen.AgentAccount{Login: "ada", Uid: 0, Gid: 1}, want: "isn't one the agent makes"},
		"principal":     {account: gen.AgentAccount{Login: "ada", Uid: 1, Gid: 1, Principal: "a\nb"}, want: "isn't one the agent makes"},
		"group id":      {group: "ada:x:5:\n", account: ada(true), want: "the group ada exists with id 5, not 10000"},
		"group taken":   {group: "# c\nbad\nx:x:y:\nstaff:x:10000:\n", account: ada(true), want: "id 10000 belongs to the group staff"},
		"user id":       {passwd: "ada:x:5:5::/home/ada:/bin/sh\n", account: ada(true), want: "the account ada exists with id 5"},
		"user taken":    {passwd: "bob:x:10000:10000::/home/bob:/bin/sh\n", account: ada(true), want: "id 10000 belongs to the account bob"},
		"no group file": {group: "-", account: ada(true), want: "reading /etc/group"},
		"no passwd":     {passwd: "-", account: ada(true), want: "reading /etc/passwd"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s, m := newSteps(t)
			for f, content := range map[string]string{passwdFile: c.passwd, groupFile: c.group} {
				switch content {
				case "":
				case "-":
					m.RemoveAll(f)
				default:
					m.Write(f, "root:x:0:0::/root:/bin/sh\n"+content)
				}
			}
			if _, err := s.account(t.Context(), c.account); err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("err = %v, want %q", err, c.want)
			}
		})
	}
}

func TestAccountStepCommandFailures(t *testing.T) {
	t.Parallel()
	for _, cmd := range []string{"groupadd", "useradd", "visudo"} {
		t.Run(cmd, func(t *testing.T) {
			t.Parallel()
			s, m := newSteps(t)
			m.Fail(cmd, errors.New("exit status 1"), cmd+": nope\n")
			_, err := s.account(t.Context(), ada(true))
			if err == nil || !strings.Contains(detail(err), cmd+": nope") {
				t.Errorf("err = %v", err)
			}
		})
	}
	// Files in the way.
	for name, path := range map[string]string{"home": "/home", "principals": PrincipalsDir, "principal": PrincipalsDir + "/ada/x",
		"sudoers.d": "/etc/sudoers.d", "sudoers": SudoersFile + "/x", "check": SudoersFile + ".check/x"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s, m := newSteps(t)
			if strings.HasSuffix(path, "/x") {
				m.Write(path, "")
			} else {
				m.Write(path, "a file")
			}
			if _, err := s.account(t.Context(), ada(true)); err == nil {
				t.Error("made the account")
			}
		})
	}
	// An empty sudoers file that can't be removed.
	s, m := newSteps(t)
	m.Write(SudoersFile+"/x", "")
	if _, err := s.sudoers(t.Context(), "ada", false); err == nil {
		t.Error("removed a folder")
	}
}
