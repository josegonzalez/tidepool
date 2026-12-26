//go:build e2e

package e2e

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

// dockerCLIImage holds the docker CLI the suite copies onto its server.
const dockerCLIImage = "docker:29.10.2-cli@sha256:cc8dfc3346c62e18fef4a763004e6a4a09edbe23c2796b5a531bc416fea27439"

// relayLife is how long the suite's relays run at most.
const relayLife = "15m"

// bridgeIP is a container's address on Docker's default bridge, for
// docker inspect.
const bridgeIP = "{{.NetworkSettings.Networks.bridge.IPAddress}}"

// devcontainer is a real container standing in for the one `devcontainer
// up` would start, run from the suite's server image, which has an
// sftp-server.
type devcontainer struct {
	name, id string
}

// startDevcontainer gives the suite's server the local Docker and a
// devcontainer the owner's sessions enter (§7.20.3), as the
// devcontainer step leaves them: the docker CLI where the login shell
// looks for it, Docker's socket at /var/run/docker.sock, which the
// owner's group docker may use, and the owner's record, root's and
// readable by their group alone. The provider mounts no socket, so a
// relay beside the server passes the local Docker's socket on over the
// network, to the server alone, and one on the server serves it there.
// It is all removed afterwards.
func startDevcontainer(t *testing.T, s *suite) devcontainer {
	t.Helper()
	server := s.container(t)
	arch := dockerArch(t)
	dir := t.TempDir()
	relay := filepath.Join(dir, "relay")
	runEnv(t, []string{"CGO_ENABLED=0", "GOOS=linux", "GOARCH=" + arch}, "go", "build", "-trimpath", "-o", relay, "./testdata/relay")

	// The docker CLI, copied out of its image.
	run(t, "docker", "pull", "--quiet", "--platform", "linux/"+arch, dockerCLIImage)
	cli := "tidepool-e2e-cli-" + s.vm.Id
	near := "tidepool-e2e-relay-" + s.vm.Id
	dc := devcontainer{name: "tidepool-e2e-dc-" + s.vm.Id}
	t.Cleanup(func() {
		_ = exec.Command("docker", "rm", "--force", cli, near, dc.name).Run()
	})
	run(t, "docker", "create", "--name", cli, "--platform", "linux/"+arch, dockerCLIImage)
	run(t, "docker", "cp", cli+":/usr/local/bin/docker", filepath.Join(dir, "docker"))
	run(t, "docker", "rm", cli)

	// The relay beside the server, on Docker's bridge with it. Its
	// connections carry Docker's socket, so it ends by itself after
	// relayLife, and is removed then, even when this run is killed.
	run(t, "docker", "create", "--rm", "--name", near, "--mount", "type=bind,src=/var/run/docker.sock,dst=/var/run/docker.sock",
		"--entrypoint", "/relay", image, relayLife, "tcp", ":2375", "unix", "/var/run/docker.sock", dockerInspect(t, server, bridgeIP))
	run(t, "docker", "cp", relay, near+":/relay")
	run(t, "docker", "start", near)
	ip := dockerInspect(t, near, bridgeIP)

	// The devcontainer: the remote user and the workspace are its own.
	// Its init reaps the processes a session leaves behind.
	dc.id = run(t, "docker", "run", "--detach", "--init", "--name", dc.name, "--label", "devcontainer.local_folder=/workspace/api",
		"--entrypoint", "sleep", image, "infinity")
	dockerExec(t, dc.name, "sh", "-c", "useradd --create-home --shell /bin/sh vscode && mkdir -p /workspaces/api && chown vscode /workspaces/api && echo 'vscode ALL=(ALL) NOPASSWD:ALL' > /etc/sudoers.d/vscode")

	// The server's side: the CLI, the socket and the record.
	run(t, "docker", "cp", filepath.Join(dir, "docker"), server+":/usr/bin/docker")
	run(t, "docker", "cp", relay, server+":/usr/local/bin/tidepool-e2e-relay")
	run(t, "docker", "exec", "--detach", server, "/usr/local/bin/tidepool-e2e-relay", relayLife, "unix", "/var/run/docker.sock", "tcp", ip+":2375")
	uid := dockerExec(t, server, "id", "-u", s.login)
	gid := dockerExec(t, server, "id", "-g", s.login)
	record := `{"uid":` + uid + `,"container":"` + dc.id + `","remote_user":"vscode","workspace":"/workspaces/api",` +
		`"local_folder":"/workspace/api","env":["EDITOR=vim"]}`
	dockerExec(t, server, "sh", "-c", `set -e
for i in $(seq 50); do [ -S /var/run/docker.sock ] && break; sleep 0.1; done
groupadd --system --force docker && usermod -aG docker "$1" && chgrp docker /var/run/docker.sock && chmod 660 /var/run/docker.sock
mkdir -p -m 755 /etc/tidepool/devcontainers /etc/tidepool/docker-config
printf '%s\n' "$2" > /etc/tidepool/devcontainers/"$3"
chown 0:"$4" /etc/tidepool/devcontainers/"$3" && chmod 440 /etc/tidepool/devcontainers/"$3"`, "sh", s.login, record, uid, gid)
	t.Cleanup(func() {
		_ = exec.Command("docker", "exec", server, "sh", "-c", `pkill -f tidepool-e2e-relay
rm -f /etc/tidepool/devcontainers/"$1" /usr/bin/docker /usr/local/bin/tidepool-e2e-relay /var/run/docker.sock`, "sh", uid).Run()
	})
	return dc
}

// gatewayClient is a Go SSH client of the gateway, for what the OpenSSH
// client can't do without a terminal of its own: a terminal of a given
// size that changes.
func gatewayClient(t *testing.T, s *suite, target string) *ssh.Client {
	t.Helper()
	b, err := os.ReadFile(s.ssh.key)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.ParsePrivateKey(b)
	if err != nil {
		t.Fatal(err)
	}
	hostKeys, err := knownhosts.New(s.ssh.knownHosts)
	if err != nil {
		t.Fatal(err)
	}
	c, err := ssh.Dial("tcp", net.JoinHostPort("127.0.0.1", s.ssh.port), &ssh.ClientConfig{User: target,
		Auth: []ssh.AuthMethod{ssh.PublicKeys(signer)}, HostKeyCallback: hostKeys, Timeout: 30 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// waitOutput waits for buf, written by a session, to hold want.
func waitOutput(t *testing.T, buf *syncBuffer, want string) {
	t.Helper()
	eventually(t, 30*time.Second, fmt.Sprintf("the session printing %q", want), func() (bool, string) {
		return strings.Contains(buf.String(), want), buf.String()
	})
}

// stepDevcontainer: the owner's sessions through the gateway run in the
// devcontainer as its remote user (§7.20.3), through Tidepool's login
// shell and sshd: with the command's exit status, the terminal's size
// and its changes, sftp in the workspace, and nothing left running in
// the container once the client is gone. One to <server>~host, which
// the admin may ask for, stays on the server, its hop certificate
// checked against the SSH CA, and a stopped devcontainer leaves
// sessions on the server, saying so.
func stepDevcontainer(t *testing.T, s *suite) {
	dc := startDevcontainer(t, s)
	tmpFiles := dockerExec(t, dc.name, "ls", "-A", "/tmp")

	// A command, its environment and its exit status.
	stdout, stderr, err := s.ssh.run(s.vm.Name, `id -un; pwd; echo "$EDITOR"; hostname; exit 3`)
	s.sessions++
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 3 {
		t.Fatalf("ssh %s: %v\nstdout:\n%s\nstderr:\n%s", s.vm.Name, err, stdout, stderr)
	}
	if want := "vscode\n/workspaces/api\nvim\n" + dc.id[:12] + "\n"; stdout != want {
		t.Errorf("the session printed %q, want %q\nstderr:\n%s", stdout, want, stderr)
	}

	// The input and its end, also of one that is empty.
	checkInput(t, s)

	// A terminal: its size, and a change of it.
	c := gatewayClient(t, s, s.vm.Name)
	sess, err := c.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	out := &syncBuffer{}
	sess.Stdout = out
	in, err := sess.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := sess.RequestPty("xterm", 30, 100, ssh.TerminalModes{ssh.ECHO: 0}); err != nil {
		t.Fatal(err)
	}
	// The change reaches the container some time after it was asked for,
	// so the command prints the size again until its input ends.
	if err := sess.Start(`echo "size $(stty size)"; while read x; do echo "size $(stty size)"; done`); err != nil {
		t.Fatal(err)
	}
	s.sessions++
	waitOutput(t, out, "size 30 100")
	if err := sess.WindowChange(40, 120); err != nil {
		t.Fatal(err)
	}
	eventually(t, 30*time.Second, "the terminal's new size", func() (bool, string) {
		_, _ = in.Write([]byte("\n"))
		return strings.Contains(out.String(), "size 40 120"), out.String()
	})
	_, _ = in.Write([]byte("\x04"))
	if err := sess.Wait(); err != nil {
		t.Errorf("the terminal session: %v\n%s", err, out.String())
	}

	// The client going away ends what its sessions left running in the
	// container, with a terminal and without one, a job whose parent
	// ended among them, and leaves what went to a session of its own,
	// as tmux's server does.
	for _, pty := range []bool{true, false} {
		sess, err := c.NewSession()
		if err != nil {
			t.Fatal(err)
		}
		out := &syncBuffer{}
		sess.Stdout = out
		if pty {
			if err := sess.RequestPty("xterm", 24, 80, ssh.TerminalModes{}); err != nil {
				t.Fatal(err)
			}
		}
		if err := sess.Start(`sleep 600 & sh -c "sleep 601 &"; setsid sleep 602 & sleep 1; echo started; wait`); err != nil {
			t.Fatal(err)
		}
		s.sessions++
		waitOutput(t, out, "started")
	}
	// A program running as root on a terminal is hung up with it.
	root, err := c.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	if err := root.RequestPty("xterm", 24, 80, ssh.TerminalModes{}); err != nil {
		t.Fatal(err)
	}
	if err := root.Start("sudo sleep 603"); err != nil {
		t.Fatal(err)
	}
	s.sessions++
	eventually(t, 30*time.Second, "sudo running", func() (bool, string) {
		got := dockerExec(t, dc.name, "sh", "-c", "ps -o user=,args= -C sleep")
		return strings.Contains(got, "sleep 603"), got
	})
	if got := dockerExec(t, dc.name, "sh", "-c", "pgrep -c sleep || true"); got != "8" {
		t.Errorf("%s sleeps running in the container, want 8 (its own and the sessions')", got)
	}
	_ = c.Close()
	eventually(t, 30*time.Second, "the sessions' processes ending", func() (bool, string) {
		got := dockerExec(t, dc.name, "sh", "-c", "ps -o args= -C sleep | sort")
		return got == "sleep 602\nsleep 602\nsleep infinity", got
	})

	// The sessions left no files of theirs behind.
	if got := dockerExec(t, dc.name, "ls", "-A", "/tmp"); got != tmpFiles {
		t.Errorf("/tmp holds %q, held %q", got, tmpFiles)
	}

	// sftp, in the workspace.
	local := filepath.Join(s.dir, "dc-upload.txt")
	if err := os.WriteFile(local, []byte("tidepool-dc-sftp\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	batch := filepath.Join(s.dir, "dc-batch")
	if err := os.WriteFile(batch, []byte("put "+local+" upload.txt\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("sftp", "-F", "none", "-P", s.ssh.port, "-i", s.ssh.key, "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes",
		"-o", "UserKnownHostsFile="+s.ssh.knownHosts, "-o", "LogLevel=ERROR", "-b", batch, s.vm.Name+"@127.0.0.1")
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("sftp: %v\n%s", err, b)
	}
	s.sessions++
	if got := dockerExec(t, dc.name, "cat", "/workspaces/api/upload.txt"); got != "tidepool-dc-sftp" {
		t.Errorf("the uploaded file holds %q", got)
	}

	// The server itself.
	stdout, stderr, err = s.ssh.run(s.vm.Name+"~host", markerCommand)
	if err != nil {
		t.Fatalf("ssh %s~host: %v\nstdout:\n%s\nstderr:\n%s", s.vm.Name, err, stdout, stderr)
	}
	s.sessions++
	if lines := strings.Split(strings.TrimSpace(stdout), "\n"); len(lines) != 2 || lines[0] != marker || lines[1] != s.login {
		t.Errorf("the host session printed %q\nstderr:\n%s", stdout, stderr)
	}

	// A devcontainer that isn't running leaves the session on the
	// server, saying so.
	run(t, "docker", "stop", "--time", "1", dc.name)
	stdout, stderr, err = s.ssh.run(s.vm.Name, markerCommand)
	if err != nil {
		t.Fatalf("ssh %s: %v\nstdout:\n%s\nstderr:\n%s", s.vm.Name, err, stdout, stderr)
	}
	s.sessions++
	if !strings.HasPrefix(stdout, marker) || !strings.Contains(stderr, "the devcontainer isn't running") {
		t.Errorf("the fallback printed %q, stderr %q", stdout, stderr)
	}
}

// syncBuffer is a buffer a session writes while the test reads it.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.String()
}
