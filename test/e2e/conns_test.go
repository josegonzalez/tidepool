//go:build e2e

package e2e

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// stepConnections runs the agent's TestEndConnectionsWithSSHD, as root
// and beside a real sshd, in containers of the servers' image: with
// Docker's default capabilities, as the Docker example provider's
// servers have, and with SYS_PTRACE too, as root on a virtual machine
// has. In others it runs TestPenaltiesWithSSHD and TestHostPenaltiesWithSSHD.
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
	bin := filepath.Join(dir, "agent.test")
	runEnv(t, []string{"CGO_ENABLED=0", "GOOS=linux", "GOARCH=" + dockerArch(t)}, "go", "test", "-c", "-trimpath", "-o", bin, "../../internal/agent")
	const ends, penalties = "TestEndConnectionsWithSSHD", "TestPenaltiesWithSSHD"
	for name, c := range map[string]struct {
		test, env string
		args      []string
	}{
		"default":   {test: ends, env: "TIDEPOOL_TEST_REAL_SSHD=1"},
		"ptrace":    {test: ends, env: "TIDEPOOL_TEST_REAL_SSHD=1", args: []string{"--cap-add", "SYS_PTRACE"}},
		"penalties": {test: penalties, env: "TIDEPOOL_TEST_REAL_SSHD_PENALTIES=1"},
		// Docker lets every user bind every port, which a host doesn't.
		"host_penalties": {test: "TestHostPenaltiesWithSSHD", env: "TIDEPOOL_TEST_REAL_SSHD_PENALTIES=1",
			args: []string{"--sysctl", "net.ipv4.ip_unprivileged_port_start=1024"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			container := fmt.Sprintf("tidepool-e2e-conns-%s-%d", name, os.Getpid())
			t.Cleanup(func() { _ = exec.Command("docker", "container", "rm", "--force", container).Run() })
			args := append([]string{"run", "--rm", "--init", "--name", container, "--pids-limit", "512",
				// The test connects from ::1 too, which Docker can turn off.
				"--sysctl", "net.ipv6.conf.lo.disable_ipv6=0"}, c.args...)
			args = append(args, "--env", c.env, "--volume", bin+":/agent.test:ro", "--entrypoint", "/agent.test", image,
				"-test.run", "^"+c.test+"$", "-test.v", "-test.timeout", "2m")
			out, err := exec.Command("docker", args...).CombinedOutput()
			if err != nil {
				t.Fatalf("%v\n%s", err, out)
			}
			t.Logf("%s", out)
		})
	}
}
