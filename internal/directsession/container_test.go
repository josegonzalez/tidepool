package directsession

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/josegonzalez/tidepool/internal/devcontainer"
	"github.com/josegonzalez/tidepool/internal/exectest"
	"github.com/josegonzalez/tidepool/internal/gateway"
)

var containerID = strings.Repeat("c0", 32)

// fakeDocker prints the arguments it was run with, its environment and
// the env file on descriptor 3, then exits with 7; or, with SLEEP among
// its arguments, waits to be ended, or with KILLED, hangs up on itself.
const fakeDocker = `#!/bin/sh
echo "argv: $*"
echo "env: $(env | grep -v '^PWD=' | grep -v '^SHLVL=' | grep -v '^_=' | sort | tr '\n' ' ')"
echo "envfile: $(cat /dev/fd/3 | tr '\n' ' ')"
case "$*" in *SLEEP*) echo ready; exec sleep 30 ;; *KILLED*) kill -HUP $$ ;; esac
exit 7
`

// dockerCalls records the docker commands the options' Inspect ran.
type dockerCalls struct {
	mu    sync.Mutex
	calls []string
}

func (d *dockerCalls) add(args []string) {
	d.mu.Lock()
	d.calls = append(d.calls, strings.Join(args, " "))
	d.mu.Unlock()
}

func (d *dockerCalls) seen() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return slices.Clone(d.calls)
}

// containerSetup writes the process's account a devcontainer record
// (none when rec is nil) and a docker that runs fakeDocker, and returns
// options that read them, with docker inspect answering running, what
// was written on stdout and stderr, and the docker commands run.
func containerSetup(t *testing.T, rec *devcontainer.Record, env map[string]string) (WrapOptions, func() (string, string), *dockerCalls) {
	t.Helper()
	dir := t.TempDir()
	if rec != nil {
		rec.UID = os.Getuid()
		b, err := devcontainer.Marshal(*rec)
		if err != nil {
			t.Fatal(err)
		}
		_ = os.WriteFile(devcontainer.File(dir, rec.UID), b, 0o440)
	}
	docker := filepath.Join(t.TempDir(), "docker")
	exectest.Write(t, docker, fakeDocker)
	secrets := t.TempDir()
	_ = os.WriteFile(SecretEnvFile(secrets, os.Getuid()), EncodeSecretEnv(map[string]string{"NPM_TOKEN": "s"}), 0o640)
	outFile, _ := os.Create(filepath.Join(t.TempDir(), "out"))
	errFile, _ := os.Create(filepath.Join(t.TempDir(), "err"))
	t.Cleanup(func() { _ = outFile.Close(); _ = errFile.Close() })
	calls := &dockerCalls{}
	o := WrapOptions{Shell: "/bin/zsh", Environ: []string{"PATH=/usr/bin", "TERM=xterm", "A=1", "LD_PRELOAD=/x.so"},
		Stdout: outFile, Stderr: errFile, SecretEnvDir: secrets, DevcontainerDir: dir, DockerPaths: []string{docker},
		trusted: func(os.FileInfo) bool { return true }, DockerConfigDir: "/cfg", Login: "ada",
		UserCAFile: filepath.Join(t.TempDir(), "none"),
		Inspect: func(_ context.Context, _ string, args ...string) ([]byte, error) {
			calls.add(args)
			return []byte(containerID + " true false false 42\n"), nil
		},
		Getenv: func(name string) string { return env[name] },
	}
	read := func(f *os.File) string {
		b, _ := os.ReadFile(f.Name())
		return string(b)
	}
	return o, func() (string, string) { return read(outFile), read(errFile) }, calls
}

func goodRecord() *devcontainer.Record {
	return &devcontainer.Record{Container: containerID, RemoteUser: "vscode", Workspace: "/workspaces/api", Env: []string{"EDITOR=vim"}}
}

// shellRun runs the login shell with args and returns what it ran on
// the server, if anything, and its exit status.
func shellRun(t *testing.T, o WrapOptions, args ...string) ([]string, int) {
	t.Helper()
	var ran []string
	exec := func(argv0 string, argv, _ []string) error {
		ran = append([]string{argv0}, argv...)
		return errors.New("no exec in tests")
	}
	inR, inW, _ := os.Pipe()
	t.Cleanup(func() { _ = inR.Close(); _ = inW.Close() })
	o.Stdin = inR
	code := Shell(context.Background(), ShellOptions{Args: args, Wrap: o, Exec: exec})
	return ran, code
}

func TestShellEntersTheDevcontainer(t *testing.T) {
	t.Parallel()
	ssh := map[string]string{"SSH_CONNECTION": "127.0.0.1 1 127.0.0.1 22"}
	o, output, _ := containerSetup(t, goodRecord(), ssh)
	ran, code := shellRun(t, o, "-tidepool-shell")
	out, _ := output()
	// docker runs as the shell's child, with an environment of its own,
	// and the variables reach it on descriptor 3; its status is the
	// session's.
	if ran != nil || code != 7 {
		t.Errorf("ran %q, code %d", ran, code)
	}
	for _, want := range []string{"argv: --config /cfg --host " + devcontainer.DockerSocket + " exec -i --detach-keys",
		"-u vscode --env-file /dev/fd/3 -- " + containerID + " /bin/sh -c", "/workspaces/api",
		"env: DOCKER_CONFIG=/cfg HOME=/cfg PATH=/usr/sbin:/usr/bin:/sbin:/bin \n",
		"envfile: EDITOR=vim NPM_TOKEN=s TERM=xterm TIDEPOOL_SESSION="} {
		if !strings.Contains(out, want) {
			t.Errorf("docker printed %q, without %q", out, want)
		}
	}
	if strings.Contains(out, " -t ") {
		t.Errorf("a terminal without one: %q", out)
	}
	// A command reaches the container's shell as an argument.
	o, output, _ = containerSetup(t, goodRecord(), ssh)
	shellRun(t, o, "tidepool-shell", "-c", "ls; id")
	if out, _ := output(); !strings.Contains(out, " ls; id\n") {
		t.Errorf("command ran %q", out)
	}
	// sshd's sftp subsystem runs the container's sftp-server.
	o, output, _ = containerSetup(t, goodRecord(), ssh)
	shellRun(t, o, "tidepool-shell", "-c", "/usr/lib/openssh/sftp-server")
	if out, _ := output(); !strings.Contains(out, "/usr/libexec/openssh/sftp-server") {
		t.Errorf("sftp ran %q", out)
	}
	// Other arguments aren't a session's.
	if ran, _ := shellRun(t, o, "tidepool-shell", "-x", "y", "z"); ran[0] != "/bin/zsh" {
		t.Errorf("other ran %q", ran)
	}
	// An interactive session with agent forwarding is told it stops at
	// the server.
	o, output, _ = containerSetup(t, goodRecord(), map[string]string{"SSH_CONNECTION": "x", "SSH_AUTH_SOCK": "/tmp/a"})
	shellRun(t, o, "-tidepool-shell")
	if _, errOut := output(); !strings.Contains(errOut, devcontainer.NoticeAgent) {
		t.Errorf("stderr = %q", errOut)
	}
	// docker that can't start.
	o, output, _ = containerSetup(t, goodRecord(), ssh)
	exectest.Write(t, o.DockerPaths[0], "")
	if _, code := shellRun(t, o, "-tidepool-shell"); code != 1 {
		t.Errorf("code = %d", code)
	}
	if _, errOut := output(); !strings.Contains(errOut, "docker couldn't start") {
		t.Errorf("stderr = %q", errOut)
	}
}

// TestSuperviseEndsTheSession: when the client goes away, what the
// session left running in the container is ended, and docker with it.
func TestSuperviseEndsTheSession(t *testing.T) {
	t.Parallel()
	hows := []string{"context"}
	if runtime.GOOS == "linux" {
		// Linux, which servers run, reports a pipe whose reader went.
		hows = append(hows, "pipe")
	}
	for _, how := range hows {
		o, _, calls := containerSetup(t, goodRecord(), nil)
		outR, outW, _ := os.Pipe()
		o.Stdout = outW
		w := &wrapper{o: o}
		p := devcontainer.Enter(context.Background(), o.devcontainerOptions(), devcontainer.Request{Kind: devcontainer.KindCommand,
			Command: "SLEEP"})
		ctx, cancel := context.WithCancel(context.Background())
		status := make(chan int, 1)
		go func() { status <- w.supervise(ctx, &p) }()
		// Read until docker is ready, then the client goes.
		buf := make([]byte, 4096)
		var got string
		for !strings.Contains(got, "ready") {
			n, err := outR.Read(buf)
			if err != nil {
				t.Fatal(err)
			}
			got += string(buf[:n])
		}
		if how == "context" {
			cancel()
		} else {
			_ = outR.Close()
		}
		select {
		case code := <-status:
			if code == 0 {
				t.Errorf("%s: code %d", how, code)
			}
		case <-time.After(20 * time.Second):
			t.Fatalf("%s: the session wasn't ended", how)
		}
		cancel()
		_ = outW.Close()
		_ = outR.Close()
		want := "--config /cfg --host " + devcontainer.DockerSocket + " exec -u vscode -- " + containerID + " /bin/sh -c "
		seen := calls.seen()
		if len(seen) != 2 || !strings.HasPrefix(seen[1], want) || !strings.HasSuffix(seen[1], " sh "+p.Token) {
			t.Errorf("%s: docker ran %q", how, seen)
		}
	}
}

// TestSuperviseCleansUpAfterDocker: docker ending first, by a signal or
// as the client went, is cleaned up after; one that ended by itself has
// nothing left to end.
func TestSuperviseCleansUpAfterDocker(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		command     string
		gone, clean bool
		code        int
	}{
		"by itself":   {command: "true", code: 7},
		"by a signal": {command: "KILLED", clean: true, code: 128 + int(syscall.SIGHUP)},
		"client gone": {command: "true", gone: true, clean: true, code: 7},
	} {
		o, _, calls := containerSetup(t, goodRecord(), nil)
		ctx, cancel := context.WithCancel(context.Background())
		p := devcontainer.Enter(ctx, o.devcontainerOptions(), devcontainer.Request{Kind: devcontainer.KindCommand, Command: c.command})
		if c.gone {
			// The client is gone by the time docker ends, which nothing
			// else tells of here: its wait is over at once.
			cancel()
		}
		code := (&wrapper{o: o}).supervise(ctx, &p)
		cancel()
		if seen := calls.seen(); (len(seen) == 2) != c.clean {
			t.Errorf("%s: docker ran %q", name, seen)
		}
		if code != c.code && !c.gone {
			t.Errorf("%s: code %d", name, code)
		}
	}
	sigs := make(chan os.Signal, 2)
	sigs <- syscall.SIGINT
	if ending(sigs) || len(sigs) != 0 {
		t.Error("an interrupt ends the session")
	}
	sigs <- syscall.SIGHUP
	sigs <- syscall.SIGQUIT
	if !ending(sigs) {
		t.Error("a hang-up behind a quit wasn't seen")
	}
	r, wr, _ := os.Pipe()
	if hungUp(wr, nil) {
		t.Error("an open pipe is hung up")
	}
	gone, stop := watchGone(wr)
	_ = r.Close()
	if runtime.GOOS == "linux" {
		// A process that another test starts has the pipe's reading end
		// too, until it runs its program.
		select {
		case <-gone:
		case <-time.After(20 * time.Second):
		}
		if !hungUp(wr) {
			t.Error("a pipe whose reader went isn't hung up")
		}
	}
	stop()
	_ = wr.Close()
}

func TestShellStaysOnTheServer(t *testing.T) {
	t.Parallel()
	ssh := map[string]string{"SSH_CONNECTION": "127.0.0.1 1 127.0.0.1 22"}
	// Not a session sshd started, such as su or cron.
	o, _, _ := containerSetup(t, goodRecord(), nil)
	if ran, _ := shellRun(t, o, "-tidepool-shell"); ran[0] != "/bin/zsh" {
		t.Errorf("su ran %q", ran)
	}
	// No record.
	o, output, _ := containerSetup(t, nil, ssh)
	if ran, _ := shellRun(t, o, "-tidepool-shell"); ran[0] != "/bin/zsh" {
		t.Errorf("no record ran %q", ran)
	}
	if _, errOut := output(); strings.Contains(errOut, "devcontainer") {
		t.Errorf("stderr = %q", errOut)
	}
	// A devcontainer that isn't running: the server, with a notice.
	o, output, _ = containerSetup(t, goodRecord(), ssh)
	o.Inspect = func(context.Context, string, ...string) ([]byte, error) {
		return []byte(containerID + " false false false 0\n"), nil
	}
	if ran, _ := shellRun(t, o, "-tidepool-shell"); ran[0] != "/bin/zsh" {
		t.Errorf("stopped ran %q", ran)
	}
	if _, errOut := output(); !strings.Contains(errOut, "tidepool: "+devcontainer.NoticeNotRunning) {
		t.Errorf("stderr = %q", errOut)
	}
}

// hostCert writes a CA's key, ada's principals and an SSH_USER_AUTH
// file whose login presented a certificate for them, from the loopback,
// with the host extension when host is set, signed by another key when
// forged is, and expired when expired is.
func hostCert(t *testing.T, host, forged, expired bool) (caFile, principals, authFile string) {
	t.Helper()
	gen := func() ssh.Signer {
		_, priv, _ := ed25519.GenerateKey(rand.Reader)
		s, _ := ssh.NewSignerFromSigner(priv)
		return s
	}
	ca, key := gen(), gen()
	signer := ca
	if forged {
		signer = gen()
	}
	ext := map[string]string{"permit-pty": ""}
	if host {
		ext[devcontainer.HostExtension] = ""
	}
	now := time.Now()
	if expired {
		now = now.Add(-2 * time.Hour)
	}
	c := &ssh.Certificate{Key: key.PublicKey(), CertType: ssh.UserCert, ValidPrincipals: []string{"tidepool:vm:ada"},
		ValidAfter: uint64(now.Add(-time.Minute).Unix()), ValidBefore: uint64(now.Add(time.Hour).Unix()), // #nosec G115 -- a time fits.
		Permissions: ssh.Permissions{Extensions: ext, CriticalOptions: map[string]string{"source-address": "127.0.0.1/32"}}}
	if err := c.SignCert(rand.Reader, signer); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	caFile, authFile = filepath.Join(dir, "ca.pub"), filepath.Join(dir, "auth")
	principals = filepath.Join(dir, "principals")
	_ = os.Mkdir(principals, 0o755)
	_ = os.WriteFile(filepath.Join(principals, "ada"), []byte("tidepool:vm:ada\n"), 0o644)
	_ = os.WriteFile(caFile, ssh.MarshalAuthorizedKey(ca.PublicKey()), 0o644)
	_ = os.WriteFile(authFile, append([]byte("publickey "), ssh.MarshalAuthorizedKey(c)...), 0o600)
	return caFile, principals, authFile
}

func TestShellHostConnection(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		host, forged, expired bool
		want                  string
	}{
		"host":         {true, false, false, "host"},
		"no extension": {false, false, false, "container"},
		"forged":       {true, true, false, "container"},
		"expired":      {true, false, true, "refused"},
	} {
		caFile, principals, authFile := hostCert(t, c.host, c.forged, c.expired)
		env := map[string]string{"SSH_CONNECTION": "127.0.0.1 1 127.0.0.1 22", "SSH_USER_AUTH": authFile}
		o, output, _ := containerSetup(t, goodRecord(), env)
		o.UserCAFile, o.PrincipalsDir = caFile, principals
		ran, code := shellRun(t, o, "-tidepool-shell")
		_, errOut := output()
		got := "container"
		switch {
		case ran != nil && ran[0] == "/bin/zsh":
			got = "host"
		case code == 1 && strings.Contains(errOut, msgHostExpired):
			got = "refused"
		}
		if got != c.want {
			t.Errorf("%s: %s, ran %q, code %d, stderr %q", name, got, ran, code, errOut)
		}
	}
}

func TestEnterDirect(t *testing.T) {
	t.Parallel()
	o, _, _ := containerSetup(t, goodRecord(), nil)
	w := &wrapper{o: o}
	for name, h := range map[string]Hello{
		"shell":   {Request: RequestShell, PTY: true},
		"command": {Request: RequestExec, Command: "make"},
		"sftp":    {Request: RequestSubsystem, Command: "sftp"},
	} {
		p := w.enterDirect(context.Background(), h)
		if p == nil || p.Path != o.DockerPaths[0] || p.Argv[0] != "docker" {
			t.Fatalf("%s = %+v", name, p)
		}
		if h.PTY != slices.Contains(p.Argv, "-t") {
			t.Errorf("%s terminal = %q", name, p.Argv)
		}
		if name == "command" && p.Argv[len(p.Argv)-1] != "make" {
			t.Errorf("command = %q", p.Argv)
		}
	}
	// A direct session ignores a host certificate, and stays on the
	// server when the container isn't running.
	o.Inspect = func(context.Context, string, ...string) ([]byte, error) { return nil, errors.New("exit status 1") }
	w = &wrapper{o: o}
	if p := w.enterDirect(context.Background(), Hello{Request: RequestShell}); p != nil {
		t.Errorf("stopped = %+v", p)
	}
	w.cleanup(context.Background(), nil)
	// Defaults: the process's environment and the real CA file.
	w = &wrapper{o: WrapOptions{}}
	if w.getenv("NO_SUCH_VARIABLE_260") != "" || w.hostState() != devcontainer.HostNone {
		t.Error("defaults")
	}
	if names := (WrapOptions{SecretEnvDir: t.TempDir()}).secretNames(); len(names) != 0 {
		t.Errorf("names = %q", names)
	}
	if w.after(0) == nil {
		t.Error("after")
	}
}

// TestWrapDevcontainer: a direct session runs in the devcontainer once
// the agent records it, and one the agent ends leaves nothing running
// there.
func TestWrapDevcontainer(t *testing.T) {
	t.Parallel()
	h := newHarness(t, 1000)
	s := newSession(t, h.path, map[string]string{"SSH_ORIGINAL_COMMAND": "make"})
	c, _, calls := containerSetup(t, goodRecord(), nil)
	s.o.DevcontainerDir, s.o.DockerPaths, s.o.trusted, s.o.Inspect = c.DevcontainerDir, c.DockerPaths, c.trusted, c.Inspect
	s.o.DockerConfigDir, s.o.SecretEnvDir = c.DockerConfigDir, c.SecretEnvDir
	_ = s.stdin.Close()
	if code := s.run(); code != 7 {
		t.Fatalf("code = %d, stderr %q", code, s.stderr.String())
	}
	if out := s.stdout.String(); !strings.Contains(out, "-- "+containerID+" /bin/sh -c") || !strings.HasSuffix(strings.Split(out, "\n")[0], " make") ||
		!strings.Contains(out, "envfile: EDITOR=vim NPM_TOKEN=s TIDEPOOL_SESSION=") {
		t.Errorf("stdout = %q", out)
	}
	tap := <-h.taps.taps
	if r := <-tap.closed; r != gateway.EndTarget {
		t.Errorf("reason = %q", r)
	}
	if got := calls.seen(); len(got) != 1 {
		t.Errorf("docker ran %q", got)
	}

	s = newSession(t, h.path, map[string]string{"SSH_ORIGINAL_COMMAND": "SLEEP"})
	c, _, calls = containerSetup(t, goodRecord(), nil)
	s.o.DevcontainerDir, s.o.DockerPaths, s.o.trusted, s.o.Inspect = c.DevcontainerDir, c.DockerPaths, c.trusted, c.Inspect
	done := make(chan int)
	go func() { done <- s.run() }()
	if !s.stdout.waitFor("ready") {
		t.Fatalf("docker didn't start: %q %q", s.stdout.String(), s.stderr.String())
	}
	for h.srv.End(1000, "access went away") == 0 {
		select {
		case code := <-done:
			t.Fatalf("ended early: %d", code)
		default:
		}
	}
	if code := <-done; code != 1 {
		t.Errorf("ended: %d %q", code, s.stderr.String())
	}
	if got := calls.seen(); len(got) != 2 || !strings.Contains(got[1], " exec -u vscode -- "+containerID) {
		t.Errorf("docker ran %q", got)
	}
	_ = s.stdin.Close()
}
