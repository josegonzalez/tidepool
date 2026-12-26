package agent

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/josegonzalez/tidepool/internal/agent/agenttest"
	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/server"
	"github.com/josegonzalez/tidepool/internal/tunnel"
)

const (
	ecdsaPub = "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBLDsTV7g1JX3SXbONBhSd+EuOagO7aOBphM5qJ7PFqAXTPL8i4AgPJbAeCYHQemtLr2jtPuPMC2EMTzfC7z03NY="
	otherEd  = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIB4c+VYQAy7+pD+PQCeyTKGpMKOZiTwGYrJXCvkJqgzt"
)

func hostKeysOf(t *testing.T, body string) []string {
	t.Helper()
	var m gen.AgentHostKeysMessage
	if err := json.Unmarshal([]byte(body), &m); err != nil {
		t.Fatal(err)
	}
	return m.Keys
}

func TestReadHostKeys(t *testing.T) {
	t.Parallel()
	m := agenttest.New(t)
	sys := HostSystem{Root: m.Root}
	if got := readHostKeys(sys); got != nil {
		t.Errorf("keys without .pub files = %q", got)
	}
	m.Write(SSHHostKeyDir+"/ssh_host_ed25519_key.pub", agenttest.PublicHostKey+" root@machine\n")
	m.Write(SSHHostKeyDir+"/ssh_host_ecdsa_key.pub", ecdsaPub+"\n")
	// Not a host key, not a key, a type the control server doesn't pin
	// and a copy are left out.
	m.Write(SSHHostKeyDir+"/authorized.pub", otherEd+"\n")
	m.Write(SSHHostKeyDir+"/ssh_host_broken_key.pub", "nonsense\n")
	m.Write(SSHHostKeyDir+"/ssh_host_dsa_key.pub", "ssh-dss AAAAB3NzaC1kc3M= old\n")
	m.Write(SSHHostKeyDir+"/ssh_host_copy_key.pub", agenttest.PublicHostKey+"\n")
	if err := os.Mkdir(m.Path(SSHHostKeyDir+"/ssh_host_dir_key.pub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if got := readHostKeys(sys); !slices.Equal(got, []string{ecdsaPub, agenttest.PublicHostKey}) {
		t.Errorf("keys = %q", got)
	}
	if got := readHostKeys(HostSystem{Root: m.Path("/nowhere")}); got != nil {
		t.Errorf("keys of no folder = %q", got)
	}
}

// TestSSHDKeyFiles: a registered host's keys are those its sshd's settings
// name, wherever they are. Those left in /etc/ssh aren't reported in their
// place, also when sshd can't say or none it names can be read.
func TestSSHDKeyFiles(t *testing.T) {
	t.Parallel()
	s, m := newSteps(t)
	m.Write(SSHHostKeyDir+"/ssh_host_ed25519_key.pub", agenttest.PublicHostKey+"\n")
	m.Write("/srv/ssh/key.pub", otherEd+"\n")
	bare := privateKey(t, m, "/srv/ssh/bare", "")
	locked := privateKey(t, m, "/srv/ssh/locked", "secret")
	// With HostKeyAgent the setting can name a public key.
	m.Write("/srv/ssh/public", ecdsaPub+"\n")
	m.Write("/srv/ssh/broken", "nonsense\n")
	var settings string
	var broken bool
	m.Handle("sshd", func(_ context.Context, out io.Writer, _ []string) error {
		if broken {
			return errors.New("exit status 255")
		}
		_, err := io.WriteString(out, settings)
		return err
	})
	for name, c := range map[string]struct {
		settings string
		want     []string
		broken   bool
		fails    bool
	}{
		"named elsewhere":     {settings: "port 22\nhostkey /srv/ssh/key\nhostkey /srv/ssh/gone\nhostkeyalgorithms x\n", want: []string{otherEd}},
		"without .pub":        {settings: "hostkey /srv/ssh/bare\n", want: []string{bare}},
		"with a passphrase":   {settings: "hostkey /srv/ssh/locked\n", want: []string{locked}},
		"a public key":        {settings: "hostkey /srv/ssh/public\n", want: []string{ecdsaPub}},
		"none readable":       {settings: "HostKey /srv/ssh/gone\nHostKey /srv/ssh/broken\n"},
		"sshd can't say":      {broken: true, fails: true},
		"the agent's own":     {settings: "hostkey /srv/ssh/key\nhostkey " + filepath.Join(s.stateDir, checkKeyName) + "\n", want: []string{otherEd}},
		"only the agent's":    {settings: "hostkey " + filepath.Join(s.stateDir, checkKeyName) + "\n", fails: true},
		"sshd names no files": {settings: "port 22\n", fails: true},
	} {
		settings, broken = c.settings, c.broken
		files, err := s.sshdKeyFiles(t.Context())
		if (err != nil) != c.fails {
			t.Errorf("%s: %v", name, err)
		}
		if got := namedHostKeys(s.sys, files); !slices.Equal(got, c.want) {
			t.Errorf("%s: keys = %q", name, got)
		}
	}
	own, err := filepath.Abs(filepath.Join("state", checkKeyName))
	if err != nil {
		t.Fatal(err)
	}
	if got := (steps{stateDir: "state"}).keyFiles("hostkey " + own + "\nhostkey /srv/ssh/key\n"); !slices.Equal(got, []string{"/srv/ssh/key"}) {
		t.Errorf("with a relative state directory: %q", got)
	}
	if got, err := (steps{sys: noSSHD{s.sys}}).sshdKeyFiles(t.Context()); got != nil || err == nil {
		t.Errorf("without sshd: %q, %v", got, err)
	}
}

// privateKey writes a new host key without its public half, which it
// returns.
func privateKey(t *testing.T, m *agenttest.Machine, file, passphrase string) string {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(key, "")
	if passphrase != "" {
		block, err = ssh.MarshalPrivateKeyWithPassphrase(key, "", []byte(passphrase))
	}
	if err != nil {
		t.Fatal(err)
	}
	m.Write(file, string(pem.EncodeToMemory(block)))
	k, _ := ssh.NewPublicKey(pub)
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k)))
}

// TestHostKeyReporterOfAHost: a registered host reports nothing until sshd
// could say which keys it uses, and goes on with those when it can't, also
// over a new tunnel.
func TestHostKeyReporterOfAHost(t *testing.T) {
	t.Parallel()
	m := agenttest.New(t)
	m.Write(SSHHostKeyDir+"/ssh_host_ed25519_key.pub", agenttest.PublicHostKey+"\n")
	m.Write("/srv/ssh/key.pub", otherEd+"\n")
	w := newWire()
	out := &sender{}
	out.use(w)
	r := &hostKeyReporter{sys: HostSystem{Root: m.Root}, out: out}
	r.use(nil)
	r.heartbeat()
	if got := w.of(tunnel.MessageHostKeys); len(got) != 0 {
		t.Fatalf("sent %q before sshd could say", got)
	}
	r.use([]string{"/srv/ssh/key"})
	r.use(nil)
	r.reset(false)
	r.heartbeat()
	r.use(nil)
	got := w.waitFor(t, tunnel.MessageHostKeys, 2)
	if len(got) != 2 || !slices.Equal(hostKeysOf(t, got[0]), []string{otherEd}) || got[1] != got[0] {
		t.Errorf("sent %q", got)
	}
}

// TestHostAsksSSHDAgain: an sshd that can't say which host keys it uses is
// asked again soon, and nothing is reported until it can.
func TestHostAsksSSHDAgain(t *testing.T) {
	t.Parallel()
	e := newEnv(t, server.AgentLimits{})
	e.mu.Lock()
	e.version = "test"
	e.mu.Unlock()
	e.setHostPlan(testCAKey)
	m := agenttest.New(t)
	m.Write(agenttest.HostKeyPub, agenttest.PublicHostKey+"\n")
	var works atomic.Bool
	m.Handle("sshd", func(_ context.Context, out io.Writer, args []string) error {
		if !works.Load() {
			return errors.New("exit status 255")
		}
		_, err := io.WriteString(out, "hostkey "+agenttest.HostKey+"\n")
		return err
	})
	run(t, e.newHostAgent(t, t.TempDir(), "web1", HostSystem{Root: m.Root, Command: m.Run, Kill: m.Kill}))
	eventually(t, "sshd's failure", func() bool { return strings.Contains(e.agentLg.String(), "sshd can't say which host keys it uses") })
	if got := e.sent(tunnel.MessageHostKeys); len(got) != 0 {
		t.Fatalf("reported %q", got)
	}
	works.Store(true)
	e.advanceUntil(t, "the report", 10*time.Second, func() bool { return len(e.sent(tunnel.MessageHostKeys)) > 0 })
	if got := hostKeysOf(t, e.sent(tunnel.MessageHostKeys)[0]); !slices.Equal(got, []string{agenttest.PublicHostKey}) {
		t.Errorf("reported %q", got)
	}
}

// noSSHD is a System without sshd.
type noSSHD struct{ System }

func (noSSHD) LookPath(string) (string, error) { return "", errors.New("not found") }

func TestHostKeyReporter(t *testing.T) {
	t.Parallel()
	m := agenttest.New(t)
	w := newWire()
	out := &sender{}
	r := &hostKeyReporter{sys: HostSystem{Root: m.Root}, out: out}
	// Off, or without keys, nothing is sent.
	r.report()
	r.reset(true)
	r.report()
	if len(w.of(tunnel.MessageHostKeys)) != 0 {
		t.Fatal("sent without keys")
	}
	m.Write(SSHHostKeyDir+"/ssh_host_ed25519_key.pub", agenttest.PublicHostKey+"\n")
	// Without a tunnel, the keys aren't taken and are sent once one is.
	r.report()
	out.use(w)
	r.report()
	r.report()
	if got := w.waitFor(t, tunnel.MessageHostKeys, 1); len(got) != 1 || !slices.Equal(hostKeysOf(t, got[0]), []string{agenttest.PublicHostKey}) {
		t.Fatalf("sent %q", got)
	}
	// A change is sent; a new tunnel gets them again; off sends nothing.
	m.Write(SSHHostKeyDir+"/ssh_host_ed25519_key.pub", otherEd+"\n")
	r.report()
	r.reset(true)
	r.report()
	r.reset(false)
	r.report()
	if got := w.waitFor(t, tunnel.MessageHostKeys, 3); len(got) != 3 || hostKeysOf(t, got[1])[0] != otherEd || got[2] != got[1] {
		t.Errorf("sent %q", got)
	}
}

// TestHostKeyReporterResends: every resendEvery-th heartbeat sends the
// keys again even when they didn't change.
func TestHostKeyReporterResends(t *testing.T) {
	t.Parallel()
	m := agenttest.New(t)
	m.Write(SSHHostKeyDir+"/ssh_host_ed25519_key.pub", agenttest.PublicHostKey+"\n")
	w := newWire()
	out := &sender{}
	out.use(w)
	r := &hostKeyReporter{sys: HostSystem{Root: m.Root}, out: out}
	r.reset(true)
	for range 2*resendEvery - 1 {
		r.heartbeat()
	}
	if got := w.waitFor(t, tunnel.MessageHostKeys, 2); len(got) != 2 {
		t.Fatalf("sent %d reports in %d heartbeats", len(got), 2*resendEvery-1)
	}
	r.heartbeat()
	if got := w.waitFor(t, tunnel.MessageHostKeys, 3); len(got) != 3 || got[2] != got[0] {
		t.Errorf("sent %q", got)
	}
}

func TestHostKeyReporterFits(t *testing.T) {
	t.Parallel()
	// Keys too large together are cut until they fit.
	var keys []string
	for range maxHostKeys {
		keys = append(keys, "ssh-rsa "+strings.Repeat("A", 1400))
	}
	b := hostKeysBody(keys)
	if len(b) > tunnel.MaxHostKeysBody || len(hostKeysOf(t, string(b))) >= maxHostKeys {
		t.Errorf("%d bytes, %d keys", len(b), len(hostKeysOf(t, string(b))))
	}
	if b := hostKeysBody([]string{agenttest.PublicHostKey}); len(hostKeysOf(t, string(b))) != 1 {
		t.Errorf("a small set was cut: %s", b)
	}
}

// TestAgentReportsHostKeys runs a real agent whose control server runs
// its version: its host keys go out when the tunnel opens, again after
// the sshd step makes new ones, before the bootstrap ends, and with the
// heartbeat after they change.
func TestAgentReportsHostKeys(t *testing.T) {
	t.Parallel()
	e := newEnv(t, server.AgentLimits{})
	e.mu.Lock()
	e.version = "test"
	e.mu.Unlock()
	e.newToken(t)
	m := agenttest.New(t)
	m.Write("/proc/stat", "cpu 1 0 1 8 0 0 0 0 0 0\n")
	m.Write(SSHHostKeyDir+"/ssh_host_ecdsa_key.pub", ecdsaPub+"\n")
	// The plan fails, and is read again, until the keys are set up.
	e.setPlan(http.StatusInternalServerError, `{"error":{"code":"internal","message":"x"}}`)
	a := e.newAgentOn(t, t.TempDir(), HostSystem{Root: m.Root, Command: m.Run, Kill: m.Kill})
	run(t, a)
	eventually(t, "the first report", func() bool { return len(e.sent(tunnel.MessageHostKeys)) == 1 })
	if got := hostKeysOf(t, e.sent(tunnel.MessageHostKeys)[0]); !slices.Equal(got, []string{ecdsaPub}) {
		t.Fatalf("first report = %q", got)
	}
	// The sshd step makes the Ed25519 key, as ssh-keygen -A does on a
	// first boot.
	if err := os.Remove(m.Path(agenttest.HostKey)); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(m.Path(SSHHostKeyDir + "/ssh_host_ecdsa_key.pub")); err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(testPlan("r1", gen.Sshd))
	e.setPlan(http.StatusOK, string(b))
	e.advanceUntil(t, "the bootstrap", time.Second, func() bool { return len(e.sent(tunnel.MessageBootstrap)) == 1 })
	var order []string
	e.mu.Lock()
	for _, msg := range e.messages {
		if msg.typ == tunnel.MessageHostKeys || msg.typ == tunnel.MessageBootstrap {
			order = append(order, msg.typ)
		}
	}
	e.mu.Unlock()
	if !slices.Equal(order, []string{tunnel.MessageHostKeys, tunnel.MessageHostKeys, tunnel.MessageBootstrap}) {
		t.Fatalf("order = %q", order)
	}
	if got := hostKeysOf(t, e.sent(tunnel.MessageHostKeys)[1]); !slices.Equal(got, []string{agenttest.PublicHostKey}) {
		t.Fatalf("report after sshd = %q", got)
	}
	// Regenerated keys go out with the next heartbeat.
	m.Write(agenttest.HostKeyPub, otherEd+"\n")
	e.advanceUntil(t, "the report of the change", 10*time.Second, func() bool { return len(e.sent(tunnel.MessageHostKeys)) == 3 })
	if got := hostKeysOf(t, e.sent(tunnel.MessageHostKeys)[2]); !slices.Equal(got, []string{otherEd}) {
		t.Errorf("report of the change = %q", got)
	}
}
