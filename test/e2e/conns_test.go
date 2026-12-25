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
// has.
func stepConnections(t *testing.T, _ *suite, placed func()) {
	placed()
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
	for name, args := range map[string][]string{"default": nil, "ptrace": {"--cap-add", "SYS_PTRACE"}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			container := fmt.Sprintf("tidepool-e2e-conns-%s-%d", name, os.Getpid())
			t.Cleanup(func() { _ = exec.Command("docker", "container", "rm", "--force", container).Run() })
			args := append([]string{"run", "--rm", "--init", "--name", container, "--pids-limit", "512",
				// The test connects from ::1 too, which Docker can turn off.
				"--sysctl", "net.ipv6.conf.lo.disable_ipv6=0"}, args...)
			args = append(args, "--env", "TIDEPOOL_TEST_REAL_SSHD=1", "--volume", bin+":/agent.test:ro", "--entrypoint", "/agent.test", image,
				"-test.run", "^TestEndConnectionsWithSSHD$", "-test.v", "-test.timeout", "2m")
			out, err := exec.Command("docker", args...).CombinedOutput()
			if err != nil {
				t.Fatalf("%v\n%s", err, out)
			}
			t.Logf("%s", out)
		})
	}
}
