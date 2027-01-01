package agent

import (
	"context"
	"fmt"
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
	uid, key, _ := startRealSSHD(t, "-o", "MaxStartups=10", "-o", "PerSourceMaxStartups=none", "-o", "SetEnv=TIDEPOOL_OPTION=\"a%h$b\tc\\\\jos\u00e9\"")
	logs := &syncLog{}
	log := slog.New(slog.NewTextHandler(io.MultiWriter(logs, t.Output()), nil))
	g := newGatewayConns(HostSystem{}, clock.New(), log)
	g.own = newOwnSSHD(HostSystem{}, t.TempDir(), clock.New(), log, func() bool { return false })
	g.own.leftFor = time.Second
	_, err := os.Stat("/run/systemd/system")
	systemd := err == nil
	if systemd {
		// An admin's own settings for the gateway's sshd.
		if err := os.MkdirAll("/etc/systemd/system/"+ownService+".d", 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile("/etc/systemd/system/"+ownService+".d/limits.conf", []byte("[Service]\nLimitNOFILE=777\n"), 0o644); err != nil { //nolint:gosec // G306: systemd's own mode
			t.Fatal(err)
		}
	}
	network, _ := os.Readlink("/proc/self/ns/net")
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
	if got := output(t, session.Client, `printf %s "$TIDEPOOL_OPTION"`); got != "a%h$b\tc\\jos\u00e9" {
		t.Errorf("the option of sshd's command line gave %q", got)
	}
	if got := output(t, session.Client, "echo $SSH_CONNECTION"); !strings.HasPrefix(got, "127.0.0.1 ") {
		t.Errorf("sshd sees the gateway come from %q", got)
	}
	if got := output(t, session.Client, "ulimit -n"); systemd && got != "777" {
		t.Errorf("the limit of a drop-in is %q", got)
	}
	if now, _ := os.Readlink("/proc/self/ns/net"); now != network {
		t.Errorf("the agent's network is %q, was %q", now, network)
	}
	endsLeft(t, g, key, systemd)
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
	if systemd {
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

// endsLeft has users stop their own sshd process and disconnect, which has
// root's wait for it for ever, and wants it to end all the same, while what
// a session left running goes on.
func endsLeft(t *testing.T, g *gatewayConns, key ssh.Signer, systemd bool) {
	t.Helper()
	count := func() int {
		if systemd {
			out, err := exec.Command("systemctl", "show", "--property=NConnections", "--value", ownSocket).Output()
			if err != nil {
				t.Fatal(err)
			}
			n, _ := strconv.Atoi(strings.TrimSpace(string(out)))
			return n
		}
		n := 0
		for _, p := range sshdProcesses(g.sys) {
			if p.ppid == os.Getpid() {
				n++
			}
		}
		return n
	}
	// The session that the test holds is the one that stays.
	eventually(t, "earlier logins to end", func() bool { return count() == 1 })
	var running int
	for i := range 5 {
		c, err := login(g.dial, key)
		if err != nil {
			t.Fatal(err)
		}
		s, err := c.NewSession()
		if err != nil {
			t.Fatal(err)
		}
		out, err := s.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := s.Start("setsid sleep 600 > /dev/null 2>&1 < /dev/null & echo $PPID $!; sleep 0.1; kill -STOP $PPID"); err != nil {
			t.Fatal(err)
		}
		var sshd int
		if _, err := fmt.Fscan(out, &sshd, &running); err != nil {
			t.Fatal(err)
		}
		eventually(t, "a stopped sshd", func() bool {
			_, state, _ := procStat(g.sys, sshd)
			return state == "T"
		})
		// Without a word to sshd, as when the tunnel ends.
		_ = c.Close()
		if i == 0 && count() < 2 {
			t.Error("a stopped sshd doesn't keep root's")
		}
	}
	eventually(t, "what is left to end", func() bool { return count() == 1 })
	if _, err := os.Stat(procPath(running, "stat")); err != nil {
		t.Errorf("what a session left running is gone: %v", err)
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
