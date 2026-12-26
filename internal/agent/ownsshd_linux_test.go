package agent

import (
	"context"
	"io"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/josegonzalez/tidepool/internal/clock"
)

// realSSHDOwn has TestGatewaySSHDWithSSHD run, in a container of its own,
// with systemd as its PID 1 or without.
const realSSHDOwn = "TIDEPOOL_TEST_REAL_SSHD_OWN"

// TestGatewaySSHDWithSSHD logs in as the gateway while others hold as many
// connections as sshd takes without a login.
func TestGatewaySSHDWithSSHD(t *testing.T) { //nolint:paralleltest // one sshd, one account
	if os.Getenv(realSSHDOwn) == "" {
		t.Skip("run in a container of its own, by the e2e suite")
	}
	uid, key, _ := startRealSSHD(t, "-o", "MaxStartups=10", "-o", "PerSourceMaxStartups=none", "-o", "SetEnv=TIDEPOOL_OPTION=a%h$b")
	logs := &syncLog{}
	log := slog.New(slog.NewTextHandler(io.MultiWriter(logs, t.Output()), nil))
	g := newGatewayConns(HostSystem{}, clock.New(), log)
	g.own = newOwnSSHD(HostSystem{}, t.TempDir(), clock.New(), log, func() bool { return false })
	listener := dialFunc((&net.Dialer{}).DialContext)
	direct := hold(t, listener, key, false)

	var held []net.Conn
	for range 300 {
		if c, err := net.Dial("tcp", sshdAddr); err == nil {
			held = append(held, c)
		}
	}
	eventually(t, "sshd turning others away", func() bool {
		c, err := login(listener, key)
		if err == nil {
			_ = c.Close()
		}
		return err != nil
	})

	session := hold(t, g.dial, key, false)
	for i := range 20 {
		start := time.Now()
		c, err := login(g.dial, key)
		if err != nil {
			t.Fatalf("login %d: %v", i, err)
		}
		if err := command(c); err != nil {
			t.Errorf("command %d: %v", i, err)
		}
		_ = c.Close()
		if i == 0 {
			t.Logf("a login and a command took %s", time.Since(start))
		}
	}
	// The listener's options hold there too, word for word.
	if got := output(t, session.Client, "echo $TIDEPOOL_OPTION"); got != "a%h$b" {
		t.Errorf("the option of sshd's command line gave %q", got)
	}
	if got := output(t, session.Client, "echo $SSH_CONNECTION"); !strings.HasPrefix(got, "127.0.0.1 ") {
		t.Errorf("sshd sees the gateway come from %q", got)
	}
	if n := own(logs.String()); n != 0 {
		t.Fatalf("the gateway went to the listener:\n%s", logs)
	}

	// A revocation tells them apart.
	if r := g.revoke(sshdLogin, uid).finish(); r.unsure > 0 || r.left > 0 {
		t.Errorf("the revocation did %+v", r)
	}
	if n := outlives([]*ssh.Client{direct.Client}); n > 0 {
		t.Error("the direct connection wasn't ended")
	}
	if err := session.ping(); err != nil {
		t.Errorf("the gateway's session ended with the direct one: %v", err)
	}

	// A session's sshd isn't in the agent's session, or in its cgroup with
	// systemd, so ending the agent's processes doesn't reach it.
	for id := range g.monitors {
		stat, err := os.ReadFile(procPath(id.pid, "stat"))
		if err != nil {
			continue
		}
		f := strings.Fields(string(stat[strings.LastIndexByte(string(stat), ')')+1:]))
		if f[3] != strconv.Itoa(id.pid) {
			t.Errorf("the session of the gateway's sshd %d is %s", id.pid, f[3])
		}
	}

	for _, c := range held {
		_ = c.Close()
	}
	// Broken settings don't end the listener, which the gateway then uses.
	broken := filepath.Join("/etc/ssh", "sshd_config")
	old, err := os.ReadFile(broken)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(broken, append([]byte("NoSuchOption yes\n"), old...), 0o600); err != nil {
		t.Fatal(err)
	}
	eventually(t, "a login through the listener", func() bool {
		c, err := login(g.dial, key)
		if err == nil {
			_ = c.Close()
		}
		return err == nil
	})
	if n := own(logs.String()); n != 1 || !strings.Contains(logs.String(), "NoSuchOption") {
		t.Errorf("%d warnings:\n%s", n, logs)
	}
	if err := os.WriteFile(broken, old, 0o600); err != nil {
		t.Fatal(err)
	}
	if c, err := g.own.dial(context.Background()); err != nil {
		t.Errorf("with the settings mended: %v", err)
	} else {
		_ = c.Close()
	}

	// The next agent, and one that finds the namespace gone.
	if _, err := os.Stat("/run/systemd/system"); err == nil {
		next := newOwnSSHD(HostSystem{}, t.TempDir(), clock.New(), log, func() bool { return false })
		for _, change := range []string{"none", "umount"} {
			if change == "umount" {
				if out, err := exec.Command("umount", "--lazy", ownNet).CombinedOutput(); err != nil {
					t.Fatalf("%v: %s", err, out)
				}
				if c, err := next.dial(context.Background()); err == nil {
					_ = c.Close()
					t.Error("connected without the namespace")
				}
			}
			c, err := next.dial(context.Background())
			if err != nil {
				t.Fatalf("after %s: %v", change, err)
			}
			_ = c.Close()
		}
	}
	if err := session.ping(); err != nil {
		t.Errorf("the gateway's session ended: %v", err)
	}
}

// own counts the warnings that the gateway's own way isn't there.
func own(log string) int { return strings.Count(log, "through its listener") }

func output(t *testing.T, c *ssh.Client, cmd string) string {
	t.Helper()
	s, err := c.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	out, err := s.Output(cmd)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(out))
}
