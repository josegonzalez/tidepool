//go:build e2e

package e2e

import (
	"cmp"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// stepConnections runs the agent's TestEndConnectionsWithSSHD, as root
// and beside a real sshd, in containers of the servers' image: with
// Docker's default capabilities, as the Docker example provider's
// servers have, and with SYS_PTRACE too, as root on a virtual machine
// has. In others it runs TestPenaltiesWithSSHD, TestHostPenaltiesWithSSHD
// and TestGatewaySSHDWithSSHD, the last also with systemd as PID 1, and
// the control server's TestClientLeftUnreachable, which needs root too.
func stepConnections(t *testing.T) {
	// In a folder of the module's, which a Docker in a virtual machine
	// can mount, as it may not the system's temporary one.
	dir, err := filepath.Abs(filepath.Join("..", "..", "tmp"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if dir, err = os.MkdirTemp(dir, "e2e-conns-"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	bin, serverBin := filepath.Join(dir, "agent.test"), filepath.Join(dir, "server.test")
	for out, pkg := range map[string]string{bin: "../../internal/agent", serverBin: "../../internal/server"} {
		runEnv(t, []string{"CGO_ENABLED=0", "GOOS=linux", "GOARCH=" + dockerArch(t)}, "go", "test", "-c", "-o", out, pkg)
	}
	const ends, penalties = "TestEndConnectionsWithSSHD", "TestPenaltiesWithSSHD"
	const own = "TestGatewaySSHDWithSSHD"
	// Docker passes a variable named without a value on when it is set. CI
	// sets this one, for fewer logins than the test's default.
	const logins = "TIDEPOOL_TEST_REAL_SSHD_LOGINS"
	for name, c := range map[string]struct {
		test, env string
		args      []string
		bin       string // agent.test when empty
	}{
		"default":   {test: ends, env: "TIDEPOOL_TEST_REAL_SSHD=1", args: []string{"--env", logins}},
		"ptrace":    {test: ends, env: "TIDEPOOL_TEST_REAL_SSHD=1", args: []string{"--cap-add", "SYS_PTRACE", "--env", logins}},
		"penalties": {test: penalties, env: "TIDEPOOL_TEST_REAL_SSHD_PENALTIES=1"},
		"own":       {test: own, env: "TIDEPOOL_TEST_REAL_SSHD_OWN=1"},
		// Docker lets every user bind every port, which a host doesn't.
		"host_penalties": {test: "TestHostPenaltiesWithSSHD", env: "TIDEPOOL_TEST_REAL_SSHD_PENALTIES=1",
			args: []string{"--sysctl", "net.ipv4.ip_unprivileged_port_start=1024"}},
		"unreachable": {test: "TestClientLeftUnreachable", env: "TIDEPOOL_TEST_UNREACHABLE=1", bin: serverBin},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			container := fmt.Sprintf("tidepool-e2e-conns-%s-%d", name, os.Getpid())
			t.Cleanup(func() { _ = exec.Command("docker", "container", "rm", "--force", container).Run() })
			args := append([]string{"run", "--rm", "--init", "--name", container, "--pids-limit", "512",
				// The test connects from ::1 too, which Docker can turn off.
				"--sysctl", "net.ipv6.conf.lo.disable_ipv6=0"}, c.args...)
			args = append(args, "--env", c.env, "--volume", cmp.Or(c.bin, bin)+":/unit.test:ro", "--entrypoint", "/unit.test", image,
				"-test.run", "^"+c.test+"$", "-test.v", "-test.timeout", "2m")
			out, err := exec.Command("docker", args...).CombinedOutput()
			if err != nil {
				t.Fatalf("%v\n%s", err, out)
			}
			t.Logf("%s", out)
		})
	}
	t.Run("own_systemd", func(t *testing.T) {
		t.Parallel()
		container := fmt.Sprintf("tidepool-e2e-conns-systemd-%d", os.Getpid())
		t.Cleanup(func() { _ = exec.Command("docker", "container", "rm", "--force", container).Run() })
		docker := func(args ...string) string {
			t.Helper()
			out, err := exec.Command("docker", args...).CombinedOutput()
			if err != nil {
				t.Fatalf("docker %q: %v\n%s", args, err, out)
			}
			return string(out)
		}
		docker("run", "--detach", "--name", container, "--privileged", "--cgroupns", "private", "--tmpfs", "/run", "--tmpfs", "/tmp",
			"--sysctl", "net.ipv6.conf.lo.disable_ipv6=0", "--volume", bin+":/agent.test:ro", "--entrypoint", "/lib/systemd/systemd", image)
		// Until it is up, systemd still starts and stops the image's units.
		for deadline := time.Now().Add(time.Minute); ; time.Sleep(200 * time.Millisecond) {
			state, _ := exec.Command("docker", "exec", container, "systemctl", "is-system-running").Output()
			if s := strings.TrimSpace(string(state)); s == "running" || s == "degraded" {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("systemd is %q", state)
			}
		}
		// The test starts the image's sshd itself, with options of its own.
		docker("exec", container, "sh", "-c", "systemctl stop ssh.socket ssh.service; systemctl reset-failed")
		t.Log(docker("exec", "--env", "TIDEPOOL_TEST_REAL_SSHD_OWN=1", container, "/agent.test", "-test.run", "^"+own+"$", "-test.v", "-test.timeout", "2m"))
	})
}
