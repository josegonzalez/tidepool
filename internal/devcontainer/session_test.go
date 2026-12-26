package devcontainer

import (
	"bufio"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/josegonzalez/tidepool/internal/exectest"
)

// running is docker inspect's answer for testID running.
const running = "0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f true false false 4242\n"

// session is a record written to a folder, a docker binary and options
// that read them.
func session(t *testing.T, rec *Record) (Options, *[]string) {
	t.Helper()
	dir := t.TempDir()
	if rec != nil {
		b, err := Marshal(*rec)
		if err != nil {
			t.Fatal(err)
		}
		_ = os.WriteFile(File(dir, rec.UID), b, 0o440)
	}
	docker := filepath.Join(t.TempDir(), "docker")
	exectest.Write(t, docker, "")
	var ran []string
	o := Options{Dir: dir, UID: 1000, Trusted: trustAll, Docker: []string{"/nonexistent/docker", docker},
		Inspect: func(_ context.Context, d string, args ...string) ([]byte, error) {
			ran = append(ran, d+" "+strings.Join(args, " "))
			return []byte(running), nil
		}}
	return o, &ran
}

func TestEnter(t *testing.T) {
	t.Parallel()
	rec := good()
	o, ran := session(t, &rec)
	env := []string{"PATH=/usr/bin", "HOME=/home/ada", "USER=ada", "TERM=xterm", "LC_ALL=C", "SECRET=s",
		"OTHER=o", "DOCKER_HOST=tcp://x", "LD_PRELOAD=/tmp/x.so", "SSH_USER_AUTH=/tmp/x", "PEM=a\nb", "LATIN=\xe9", tokenVar + "=mine"}
	p := Enter(t.Context(), o, Request{Kind: KindShell, TTY: true, Env: env, Pass: []string{"SECRET", "DOCKER_HOST", "PEM", "LATIN", tokenVar}})
	if !p.Enter || p.Path != o.Docker[1] || p.Container != testID || p.User != "vscode" || len(p.Token) != 32 {
		t.Fatalf("plan = %+v", p)
	}
	want := []string{"docker", "--config", DockerConfigDir, "--host", DockerSocket, "exec", "-i", "-t", "--detach-keys", DetachKeys,
		"-u", "vscode", "--env-file", "/dev/fd/3", "--", testID, "/bin/sh", "-c", loginScript, "sh", "/workspaces/api"}
	if !slices.Equal(p.Argv, want) {
		t.Errorf("argv = %q", p.Argv)
	}
	// The docker CLI's environment is its own, whatever the session's.
	if !slices.Equal(p.Env, DockerEnv("")) {
		t.Errorf("env = %q", p.Env)
	}
	// The variables go into the container through the env file, Docker's
	// own among them, and those that can't be written in it are named.
	// The session's token is its own, whatever the session says.
	if got := string(p.EnvFile); got != "A=1\nB=\nDOCKER_HOST=tcp://x\nLC_ALL=C\nSECRET=s\nTERM=xterm\n"+tokenVar+"="+p.Token+"\n" {
		t.Errorf("env file = %q", got)
	}
	if p.Notice != strings.Replace(NoticeSkipped, "%s", "LATIN, PEM", 1) {
		t.Errorf("notice = %q", p.Notice)
	}
	if !slices.Equal(*ran, []string{o.Docker[1] + " --config " + DockerConfigDir + " --host " + DockerSocket +
		" inspect --type container --format " + stateFormat + " " + testID}) {
		t.Errorf("inspect = %q", *ran)
	}
	// A command reaches the remote user's shell as an argument.
	p = Enter(t.Context(), o, Request{Kind: KindCommand, Command: "ls; id", Env: env[:3]})
	if tail := p.Argv[len(p.Argv)-5:]; !slices.Equal(tail, []string{"-c", readLead + commandScript, "sh", "/workspaces/api", "ls; id"}) || string(p.Lead) != "\n" ||
		slices.Contains(p.Argv, "-t") || p.Notice != "" {
		t.Errorf("command = %q, %q", p.Argv, p.Notice)
	}
	// With a terminal its script's shell stays to lead the session.
	p = Enter(t.Context(), o, Request{Kind: KindCommand, Command: "ls", TTY: true})
	if tail := p.Argv[len(p.Argv)-5:]; !slices.Equal(tail, []string{"-c", terminalScript, "sh", "/workspaces/api", "ls"}) || len(p.Lead) != 0 {
		t.Errorf("terminal command = %q", p.Argv)
	}
	// sftp runs the container's own sftp-server, from its places.
	p = Enter(t.Context(), o, Request{Kind: KindSFTP, Env: env})
	if i := slices.Index(p.Argv, readLead+sftpScript); i < 0 || !slices.Equal(p.Argv[i+3:], SFTPServers) {
		t.Errorf("sftp = %q", p.Argv)
	}
	// Another configuration folder, as tests use.
	o.ConfigDir = "/cfg"
	p = Enter(t.Context(), o, Request{})
	if p.Argv[2] != "/cfg" || !slices.Contains(p.Env, "DOCKER_CONFIG=/cfg") || p.CleanupArgs()[1] != "/cfg" {
		t.Errorf("config = %q, %q", p.Argv, p.Env)
	}
}

func TestEnterStaysOnTheServer(t *testing.T) {
	t.Parallel()
	// No record: no notice.
	o, _ := session(t, nil)
	if p := Enter(t.Context(), o, Request{}); p.Enter || p.Notice != "" {
		t.Errorf("none = %+v", p)
	}
	// A record that can't be read.
	_ = os.WriteFile(File(o.Dir, 1000), []byte("junk"), 0o644)
	if p := Enter(t.Context(), o, Request{}); p.Enter || p.Notice != NoticeUnreadable {
		t.Errorf("unreadable = %+v", p)
	}
	// A devcontainer that couldn't start.
	failed := Record{UID: 1000, Error: "its build failed\nmore"}
	o, _ = session(t, &failed)
	if p := Enter(t.Context(), o, Request{}); p.Enter || p.Notice != "the devcontainer can't be used (its build failed), so this session is on the server itself; "+
		"fix it and run `devcontainer up` in the repository, and new sessions enter it" {
		t.Errorf("failed = %+v", p)
	}
	rec := good()
	o, _ = session(t, &rec)
	for name, c := range map[string]struct {
		out    string
		err    error
		notice string
	}{
		"stopped":    {testID + " false false false 0\n", nil, NoticeNotRunning},
		"paused":     {testID + " true true false 9\n", nil, NoticeNotRunning},
		"restarting": {testID + " true false true 9\n", nil, NoticeNotRunning},
		"another":    {strings.Repeat("1", 64) + " true false false 9\n", nil, NoticeNotRunning},
		"garbage":    {"", nil, NoticeNoDocker},
		"bad pid":    {testID + " true false false x\n", nil, NoticeNoDocker},
		"huge pid":   {testID + " true false false 12345678901\n", nil, NoticeNoDocker},
		"gone":       {"", ErrNoContainer, NoticeNotRunning},
		"no daemon":  {"", errors.New("exit status 1"), NoticeNoDocker},
	} {
		o.Inspect = func(context.Context, string, ...string) ([]byte, error) { return []byte(c.out), c.err }
		if p := Enter(t.Context(), o, Request{}); p.Enter || p.Notice != c.notice {
			t.Errorf("%s = %+v", name, p)
		}
	}
	o.Docker = []string{"/nonexistent/docker"}
	if p := Enter(t.Context(), o, Request{}); p.Enter || p.Notice != NoticeNoDocker {
		t.Errorf("no docker = %+v", p)
	}
	if FindDocker(nil) != FindDocker(DockerPaths) {
		t.Error("the default places")
	}
	if (State{ID: testID, Running: true}).Usable("") {
		t.Error("no id is usable")
	}
}

func TestRunDocker(t *testing.T) {
	t.Parallel()
	// The default folder holds no test's record.
	if p := Enter(t.Context(), Options{UID: -5}, Request{}); p.Enter || p.Notice != "" {
		t.Errorf("default folder = %+v", p)
	}
	// RunDocker runs docker with its own environment, reads stdout
	// alone, and names a missing container.
	docker := filepath.Join(t.TempDir(), "docker")
	exectest.Write(t, docker, `#!/bin/sh
case "$5" in
inspect) echo "WARNING: something" >&2; echo "`+strings.TrimSpace(running)+`" ;;
env) env | sort ;;
*) echo "Error response from daemon: No such container: x" >&2; exit 1 ;;
esac
`)
	out, err := RunDocker(t.Context(), docker, "--config", "/cfg", "--host", DockerSocket, "inspect")
	if err != nil || string(out) != running {
		t.Errorf("inspect = %q, %v", out, err)
	}
	out, err = RunDocker(t.Context(), docker, "--config", "/cfg", "--host", DockerSocket, "env")
	if err != nil || !strings.Contains(string(out), "DOCKER_CONFIG=/cfg\n") || strings.Contains(string(out), "LANG") {
		t.Errorf("env = %q, %v", out, err)
	}
	if _, err := RunDocker(t.Context(), docker, "x", "x", "x", "x", "gone"); !errors.Is(err, ErrNoContainer) {
		t.Errorf("gone = %v", err)
	}
	var ee *exec.ExitError
	if _, err := RunDocker(t.Context(), "/bin/sh", "-c", "exit 3"); !errors.As(err, &ee) || errors.Is(err, ErrNoContainer) {
		t.Errorf("failed = %v", err)
	}
	// No more than so much is read of one that never stops.
	if out, err := RunDocker(t.Context(), "/bin/sh", "-c", "while :; do echo yyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyy; done"); err == nil ||
		len(out) > maxDockerOutput {
		t.Errorf("an endless answer = %d bytes, %v", len(out), err)
	}
	// The default inspect is RunDocker, warnings and all.
	rec := good()
	o, _ := session(t, &rec)
	o.Docker, o.Inspect, o.ConfigDir = []string{docker}, nil, "/cfg"
	if p := Enter(t.Context(), o, Request{}); !p.Enter {
		t.Errorf("a warning kept the session out: %+v", p)
	}
}

func TestCleanup(t *testing.T) {
	t.Parallel()
	var ran []string
	run := func(_ context.Context, d string, args ...string) ([]byte, error) {
		ran = append(ran, d+" "+strings.Join(args, " "))
		return nil, nil
	}
	Plan{}.Cleanup(t.Context(), run)
	if len(ran) != 0 {
		t.Errorf("a plan on the server cleaned up: %q", ran)
	}
	p := Plan{Enter: true, Path: "/usr/bin/docker", Container: testID, User: "vscode", Token: "abc"}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	p.Cleanup(ctx, run)
	want := "/usr/bin/docker --config " + DockerConfigDir + " --host " + DockerSocket + " exec -u vscode -- " + testID +
		" /bin/sh -c " + cleanupScript + " sh abc"
	if len(ran) != 1 || ran[0] != want {
		t.Errorf("cleanup = %q", ran)
	}
	// The default runner runs docker.
	p.Path = "/nonexistent/docker"
	p.Cleanup(t.Context(), nil)
}

// TestScripts runs the session and cleanup scripts with the system's
// sh: a session starts in the workspace, or home when that is gone, and
// cleanup ends what it left, found by its token.
func TestScripts(t *testing.T) {
	t.Parallel()
	if _, err := os.Stat("/proc/self/stat"); err != nil {
		t.Skip("cleanup reads /proc")
	}
	home, ws := t.TempDir(), t.TempDir()
	out, err := exec.Command("/bin/sh", "-c", commandScript, "sh", ws, "pwd").Output()
	if err != nil || strings.TrimSpace(string(out)) != ws {
		t.Errorf("pwd = %q, %v", out, err)
	}
	cmd := exec.Command("/bin/sh", "-c", commandScript, "sh", "/nonexistent", "pwd")
	cmd.Env = []string{"HOME=" + home, "PATH=/usr/bin:/bin"}
	if out, err := cmd.Output(); err != nil || strings.TrimSpace(string(out)) != home {
		t.Errorf("home = %q, %v", out, err)
	}
	// The shell that leads a terminal's session passes the command's end
	// on, by a signal too.
	for command, want := range map[string]int{"exit 5": 5, "kill -TERM $$": 128 + 15, "true": 0} {
		cmd := exec.Command("/bin/sh", "-c", terminalScript, "sh", ws, command) // #nosec G204 -- the test's own.
		_ = cmd.Run()
		if got := cmd.ProcessState.ExitCode(); got != want {
			t.Errorf("%q exits %d, want %d", command, got, want)
		}
	}

	token := "t" + filepath.Base(filepath.Dir(home)) + filepath.Base(home)
	// start runs a session that leaves processes behind, and waits
	// until it has: it prints their ids.
	start := func(token, command string) (*exec.Cmd, []string) {
		t.Helper()
		cmd := exec.Command("/bin/sh", "-c", commandScript, "sh", ws, command) // #nosec G204 -- the test's own.
		cmd.Env = append(os.Environ(), tokenVar+"="+token)
		cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
		out, _ := cmd.StdoutPipe()
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		line, err := bufio.NewReader(out).ReadString('\n')
		if err != nil {
			t.Fatalf("the session printed %q, %v", line, err)
		}
		return cmd, strings.Fields(line)
	}
	alive := func(pid string) bool {
		b, err := os.ReadFile("/proc/" + pid + "/cmdline")
		return err == nil && len(b) > 0
	}
	// A child that ignores SIGHUP, a job whose parent ended, and one
	// that left for a session of its own, as tmux's server does.
	mine, pids := start(token, `trap "" HUP; sleep 300 & a=$!; trap - HUP
b=$(sh -c 'sleep 300 >/dev/null & echo $!'); setsid sleep 300 >/dev/null & c=$!
until [ "$(cut -d' ' -f6 /proc/$c/stat)" = "$c" ]; do sleep 0.01; done; echo $a $b $c; wait`)
	other, others := start(token+"x", `sleep 300 & echo $!; wait`)
	defer func() {
		for _, pid := range append(others, pids[2]) {
			_ = exec.Command("kill", "-KILL", pid).Run() // #nosec G204 -- the test's own.
		}
		_ = other.Wait()
	}()
	if out, err := exec.Command("/bin/sh", "-c", cleanupScript, "sh", token).CombinedOutput(); err != nil || len(out) > 0 {
		t.Errorf("cleanup = %q, %v", out, err)
	}
	if err := mine.Wait(); err == nil {
		t.Error("the session wasn't ended")
	}
	if alive(pids[0]) || alive(pids[1]) {
		t.Error("the session's processes are still there")
	}
	if !alive(pids[2]) {
		t.Error("a process in a session of its own was ended")
	}
	if !alive(others[0]) {
		t.Error("another session's process was ended")
	}
	// Nothing to clean.
	if err := exec.Command("/bin/sh", "-c", cleanupScript, "sh", token).Run(); err != nil {
		t.Errorf("nothing = %v", err)
	}
}
