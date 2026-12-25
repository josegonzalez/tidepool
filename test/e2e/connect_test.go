//go:build e2e

package e2e

import (
	"bytes"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/josegonzalez/tidepool/internal/api/gen"
)

// stepConnectCLI runs the marker command on the server through the
// gateway with `tidepool connect`, which finds the gateway through the
// API and runs the OpenSSH client with the options after "--".
func stepConnectCLI(t *testing.T, s *suite) {
	var created gen.TokenCreated
	s.api.do(t, http.MethodPost, "/api/me/tokens", map[string]any{"name": "e2e connect", "scope": "read", "expires_in_days": 1},
		http.StatusCreated, &created)
	token := filepath.Join(s.dir, "connect-token")
	if err := os.WriteFile(token, []byte(created.Value), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(s.bin, "connect", s.vm.Name, "--", "-F", "none", "-i", s.ssh.key,
		"-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes", "-o", "ConnectTimeout=30",
		"-o", "UserKnownHostsFile="+s.ssh.knownHosts, "-o", "StrictHostKeyChecking=accept-new",
		"-o", "LogLevel=ERROR", markerCommand)
	cmd.Env = append(os.Environ(), "TIDEPOOL_SERVER="+s.srv.base, "TIDEPOOL_TOKEN_FILE="+token)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("tidepool connect %s: %v\nstdout:\n%s\nstderr:\n%s", s.vm.Name, err, stdout.String(), stderr.String())
	}
	s.sessions++
	lines := strings.Split(strings.TrimSpace(stdout.String()), "\n")
	if len(lines) != 2 || lines[0] != marker || lines[1] != s.login {
		t.Fatalf("tidepool connect printed %q, want %s and %s\nstderr:\n%s", stdout.String(), marker, s.login, stderr.String())
	}
}
