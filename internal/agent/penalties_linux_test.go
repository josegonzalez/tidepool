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
	manyStartups(t)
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
	t.Logf("%s%s\nexempt: %v", version, did, strings.Contains(string(conf), exemptOption))
	hammer(t)
}

// TestHostPenaltiesWithSSHD: the same of a registered host that followed
// the SSH CA before, closed or not, whose own sshd runs.
func TestHostPenaltiesWithSSHD(t *testing.T) { //nolint:paralleltest // it is alone in its container
	if os.Getenv(realPenalties) == "" {
		t.Skip("set " + realPenalties + " in a container of its own")
	}
	manyStartups(t)
	s := steps{sys: HostSystem{}, stateDir: t.TempDir(), clock: clock.New()}
	if out, err := exec.Command("sh", "-c", "ssh-keygen -A && mkdir -p /run/sshd && rm -f "+SSHDDropIn+" && /usr/sbin/sshd").CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	if err := os.WriteFile(SSHDDropIn, []byte(hostDirective), 0o644); err != nil { // #nosec G306 -- as the agent writes it.
		t.Fatal(err)
	}
	if err := os.MkdirAll(PrincipalsDir, 0o755); err != nil { // #nosec G301 -- as the agent makes it.
		t.Fatal(err)
	}
	did, err := s.hostTrust(t.Context(), []string{testCAKey})
	if err != nil {
		t.Fatal(detail(err))
	}
	exempted, warning := s.hostExempt(t.Context())
	conf, _ := os.ReadFile(SSHDDropIn)
	t.Logf("%s\n%s\n%s\n%s", did, exempted, warning, conf)
	// One too old to know the option has nothing new to read.
	if warning != "" || exempted != "" && !s.loaded() {
		t.Fatalf("warned %q, sshd read its settings: %v", warning, s.loaded())
	}
	hammer(t)
	if did, warning := s.hostExempt(t.Context()); did != "" || warning != "" {
		t.Errorf("again: did %q, warned %q", did, warning)
	}
	if exempted == "" {
		return // It is too old to know the option.
	}
	// The host gets a list of its own, whose fix nobody has sshd read.
	own := "/etc/ssh/sshd_config.d/50-own.conf"
	for _, tc := range []struct{ list, warns string }{{"10.0.0.0/8", "leaves out 127.0.0.1"}, {"10.0.0.0/8,127.0.0.1", ""}} {
		if err := os.WriteFile(own, []byte(exemptOption+" "+tc.list+"\n"), 0o644); err != nil { // #nosec G306 -- as an admin's file is.
			t.Fatal(err)
		}
		did, warning := s.hostExempt(t.Context())
		if did == "" || (warning == "") != (tc.warns == "") || !strings.Contains(warning, tc.warns) || !s.loaded() {
			t.Errorf("%s: did %q, warned %q, sshd read its settings: %v", tc.list, did, warning, s.loaded())
		}
	}
	hammer(t)
}

// manyStartups has the sshd that starts next take more connections at once
// that haven't logged in than hammer makes in all. It answers one too many
// (MaxStartups) as it does an address with a penalty, and one that was
// closed counts until its process ends. The image doesn't set it itself:
// which of two counts depends on sshd's version.
func manyStartups(t *testing.T) {
	t.Helper()
	if err := os.WriteFile("/etc/ssh/sshd_config.d/startups.conf", []byte("MaxStartups 500\n"), 0o644); err != nil { // #nosec G306 -- as an admin's file is.
		t.Fatal(err)
	}
}

// hammer has logins from the loopback fail, and connections there never
// log in, and checks that sshd still answers the next.
func hammer(t *testing.T) {
	t.Helper()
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
