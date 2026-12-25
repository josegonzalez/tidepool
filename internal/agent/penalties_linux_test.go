package agent

import (
	"bufio"
	"crypto/ed25519"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/josegonzalez/tidepool/internal/clock"
)

// realPenalties is the variable that has TestPenaltiesWithSSHD run: it
// changes the system's sshd settings and starts its sshd, so only a
// container of its own sets it (test/e2e).
const realPenalties = "TIDEPOOL_TEST_REAL_SSHD_PENALTIES"

// TestPenaltiesWithSSHD: failed logins from the loopback, and connections
// that never log in, don't keep the next one from there out of a server
// set up by the sshd step, with the system's sshd, which also starts when
// it is too old to know the option.
func TestPenaltiesWithSSHD(t *testing.T) { //nolint:paralleltest // it is alone in its container
	if os.Getenv(realPenalties) == "" {
		t.Skip("set " + realPenalties + " in a container of its own")
	}
	dir := t.TempDir()
	sys := HostSystem{}
	sup := newSSHDSupervisor(sys, dir, clock.New(), slog.New(slog.DiscardHandler), testSSHDBackoff)
	s := steps{sys: sys, stateDir: dir, sup: sup}
	did, err := s.sshd(t.Context(), []string{testCAKey})
	if err != nil {
		t.Fatal(detail(err))
	}
	version, _ := exec.Command("ssh", "-V").CombinedOutput()
	conf, _ := os.ReadFile(SSHDDropIn)
	t.Logf("%s%s\nexempt: %v", version, did, strings.Contains(string(conf), penaltyExemption))
	greets := func() string {
		c, err := net.DialTimeout("tcp", "127.0.0.1:22", 5*time.Second)
		if err != nil {
			return err.Error()
		}
		defer func() { _ = c.Close() }()
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		line, err := bufio.NewReader(c).ReadString('\n')
		if err != nil && line == "" {
			return err.Error()
		}
		return line
	}
	_, priv, _ := ed25519.GenerateKey(nil)
	key, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	for range 10 {
		c, err := ssh.Dial("tcp", "127.0.0.1:22", &ssh.ClientConfig{User: "root", Auth: []ssh.AuthMethod{ssh.PublicKeys(key)},
			HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 10 * time.Second}) // #nosec G106 -- the test's own sshd.
		if err == nil {
			_ = c.Close()
			t.Fatal("logged in with an unknown key")
		}
		if !strings.Contains(err.Error(), "unable to authenticate") {
			t.Fatalf("a failed login = %v, then %q", err, greets())
		}
	}
	for i := range 25 {
		if got := greets(); !strings.HasPrefix(got, "SSH-") {
			t.Fatalf("connection %d that doesn't log in = %q", i, got)
		}
	}
}
