//go:build e2e

package e2e

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/josegonzalez/tidepool/internal/agent"
	"github.com/josegonzalez/tidepool/internal/api/gen"
)

// host is a registered host of the suite: a container that runs Debian's
// sshd and nothing of Tidepool's until the test enrolls it.
type host struct {
	name string
	url  string
	runs int
}

// sh runs a shell script on the host as root and returns its output.
func (h *host) sh(t *testing.T, script string) string {
	t.Helper()
	return dockerExec(t, h.name, "sh", "-ec", script)
}

// write writes a file on the host.
func (h *host) write(t *testing.T, path, data string) {
	t.Helper()
	cmd := exec.Command("docker", "exec", "--interactive", h.name, "sh", "-ec", `umask 077; cat > "$0"`, path)
	cmd.Stdin = strings.NewReader(data)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("writing %s: %v\n%s", path, err, out)
	}
}

// agent stops the host's agent, runs `tidepool agent enroll` again with
// the token on standard input, and waits until its log holds want.
func (h *host) agent(t *testing.T, token, want string) {
	t.Helper()
	h.sh(t, `if [ -s /tmp/agent.pid ]; then pid=$(cat /tmp/agent.pid); kill "$pid"; while kill -0 "$pid" 2> /dev/null; do sleep 0.1; done; fi`)
	h.runs++
	log := fmt.Sprintf("/tmp/agent.%d.log", h.runs)
	h.write(t, "/tmp/token", token)
	run(t, "docker", "exec", "--detach", h.name, "sh", "-ec",
		`echo $$ > /tmp/agent.pid; exec tidepool agent enroll --agent-url "$0" --ca-file /tmp/ca.pem --token-file - --name e2e-host < /tmp/token > "$1" 2>&1`, h.url, log)
	eventually(t, 30*time.Second, "the agent logging "+want, func() (bool, string) {
		out, _ := exec.Command("docker", "exec", h.name, "cat", log).CombinedOutput()
		return strings.Contains(string(out), want), "its log is\n" + string(out)
	})
}

// trusts is the file of CA keys the host's sshd uses, as sshd says.
func (h *host) trusts(t *testing.T) string {
	t.Helper()
	return h.sh(t, `sshd -T -C user=root,host=localhost,addr=127.0.0.1,laddr=127.0.0.1,lport=22 | tr A-Z a-z | sed -n 's/^trustedusercakeys //p'`)
}

// stepHost enrolls a host, whose own sshd then takes the certificates of
// the SSH CA, and checks against that sshd what the agent does with
// settings it mustn't change, or that turn out not to work.
func stepHost(t *testing.T, s *suite, placed func()) {
	// The host has no volumes.
	placed()
	h := &host{name: fmt.Sprintf("tidepool-e2e-host-%d", os.Getpid())}
	run(t, "docker", "run", "--detach", "--name", h.name, "--entrypoint", "/usr/bin/tini", image, "--", "sleep", "infinity")
	t.Cleanup(func() {
		if t.Failed() {
			out, _ := exec.Command("docker", "exec", h.name, "sh", "-c", "tail -n +1 /tmp/agent.*.log /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*").CombinedOutput()
			t.Logf("the host:\n%s", out)
		}
		_ = exec.Command("docker", "container", "rm", "--force", "--volumes", h.name).Run()
	})
	h.sh(t, `useradd --create-home ada; ssh-keygen -A; /usr/sbin/sshd; cp /etc/ssh/sshd_config /tmp/sshd_config`)

	s.api.do(t, http.MethodPost, "/api/admin/host-profiles", map[string]any{"name": "e2e-hosts", "spec": map[string]any{}}, http.StatusCreated, nil)
	var tok gen.HostJoinToken
	s.api.do(t, http.MethodPost, "/api/host-join-tokens", map[string]string{"profile": "e2e-hosts"}, http.StatusCreated, &tok)
	h.url = tok.AgentUrl
	h.write(t, "/tmp/ca.pem", tok.Ca)
	h.sh(t, "chmod 644 /tmp/ca.pem")

	// A run without root fails before it uses the token.
	cmd := exec.Command("docker", "exec", "--interactive", "--user", "nobody", h.name, "tidepool", "agent", "enroll",
		"--agent-url", h.url, "--ca-file", "/tmp/ca.pem", "--state-dir", "/tmp/nobody", "--token-file", "-")
	cmd.Stdin = strings.NewReader(tok.Token)
	if out, err := cmd.CombinedOutput(); err == nil || !strings.Contains(string(out), "needs root") {
		t.Fatalf("enrolling as nobody = %v\n%s", err, out)
	}

	h.agent(t, tok.Token, "sshd trusts the SSH CA")
	if got := h.trusts(t); got != agent.SSHCAFile {
		t.Fatalf("sshd trusts %q, want %s", got, agent.SSHCAFile)
	}
	// The running sshd took the setting: it lets in a certificate of the
	// SSH CA, and no key without one.
	h.certificate(t, s, "ada")
	login := `ssh -F none -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -i /tmp/login ada@127.0.0.1 id -un`
	if got := h.sh(t, login); got != "ada" {
		t.Errorf("logged in as %q, want ada", got)
	}
	h.sh(t, "mv /tmp/login-cert.pub /tmp/kept; ! "+login+" 2> /dev/null; mv /tmp/kept /tmp/login-cert.pub")

	var hosts gen.HostList
	s.api.do(t, http.MethodGet, "/api/hosts", nil, http.StatusOK, &hosts)
	if len(hosts.Items) != 1 || hosts.Items[0].Name != "e2e-host" || hosts.Items[0].AgentLastSeenAt == nil {
		t.Fatalf("hosts = %+v", hosts.Items)
	}

	// The same command again, as after a restart, whose standard input
	// is empty by then.
	h.agent(t, "", "the tunnel is open")

	// The operator names another CA later: the agent reports it, and its
	// own file still follows the SSH CA.
	keys := h.sh(t, "cat "+agent.SSHCAFile)
	h.write(t, "/etc/ssh/sshd_config", "TrustedUserCAKeys /etc/ssh/corp.pub\nInclude /etc/ssh/sshd_config.d/*.conf\n")
	h.write(t, agent.SSHCAFile, "retired\n")
	h.agent(t, "", "sshd already trusts the CA keys in /etc/ssh/corp.pub")
	if got := h.sh(t, "cat "+agent.SSHCAFile); got != keys {
		t.Errorf("the CA's keys = %q, want %q", got, keys)
	}
	eventually(t, 10*time.Second, "the report", func() (bool, string) {
		_, b := s.api.raw(t, http.MethodGet, "/api/admin/audit?action=host.trust_failed", nil)
		return strings.Contains(string(b), "corp.pub"), string(b)
	})

	for _, c := range []struct {
		name string
		// setup is run on a host without Tidepool's settings.
		setup string
		// want is in the log, and trusts is the file sshd uses after.
		want, trusts string
		// kept says the folder of settings is as it was, but for the
		// CA's keys.
		kept bool
	}{
		{"a CA in a nested include", `mkdir -p /usr/local/etc/ssh; echo 'Include /usr/local/etc/ssh/b' > /etc/ssh/a; echo 'TrustedUserCAKeys=/etc/ssh/corp.pub' > /usr/local/etc/ssh/b
			printf 'Include a\nInclude /etc/ssh/sshd_config.d/*.conf\n' > /etc/ssh/sshd_config`, "/etc/ssh/corp.pub", "/etc/ssh/corp.pub", true},
		{"a CA in a Match block", `cat /tmp/sshd_config > /etc/ssh/sshd_config; printf 'Match LocalPort 2222\n  TrustedUserCAKeys "/etc/ssh/corp two.pub"\n' >> /etc/ssh/sshd_config`,
			`a Match block has sshd trust the CA keys in /etc/ssh/corp two.pub`, "none", true},
		{"a symlink without the include", `echo 'Port 22' > /etc/ssh/real; ln -sf /etc/ssh/real /etc/ssh/sshd_config`, "is a symbolic link", "none", true},
		{"a setting that sshd doesn't use", `printf 'TrustedUserCAKeys none\nInclude /etc/ssh/sshd_config.d/*.conf\n' > /etc/ssh/sshd_config`,
			"sshd doesn't use the setting", "none", true},
		{"no include", `echo 'Port 22' > /etc/ssh/sshd_config`, "sshd trusts the SSH CA", agent.SSHCAFile, false},
		{"a change cut short", `cat /tmp/sshd_config > /etc/ssh/sshd_config; printf 'Bogus yes\n' > ` + agent.SSHDDropIn + `
			printf '{"path":"%s","existed":false,"old":null,"mode":420,"new":"%s"}' ` + agent.SSHDDropIn + ` "$(printf 'Bogus yes\n' | base64)" > /var/lib/tidepool-agent/sshd-edit.json`,
			"sshd trusts the SSH CA", agent.SSHCAFile, false},
	} {
		h.sh(t, "rm -f "+agent.SSHDDropIn+" "+agent.SSHCAFile+" /etc/ssh/sshd_config; "+c.setup)
		sum := "find /etc/ssh ! -type d ! -path " + agent.SSHCAFile + " -exec ls -l {} + -exec sha256sum {} +"
		before := h.sh(t, sum)
		h.agent(t, "", c.want)
		if got := h.trusts(t); got != c.trusts {
			t.Errorf("%s: sshd trusts %q, want %q", c.name, got, c.trusts)
		}
		if after := h.sh(t, sum); c.kept && after != before {
			t.Errorf("%s: the settings changed from\n%s\nto\n%s", c.name, before, after)
		}
		h.sh(t, "test ! -e /var/lib/tidepool-agent/sshd-edit.json")
	}
	// A running sshd whose host keys are gone couldn't start again, so it
	// isn't reloaded, and the host gets neither keys nor settings.
	h.sh(t, `cp /etc/ssh/sshd_config /tmp/ours; mkdir /tmp/keys; mv /etc/ssh/ssh_host_* /tmp/keys/; rm -f `+agent.SSHDDropIn+`
		cat /tmp/sshd_config > /etc/ssh/sshd_config`)
	h.agent(t, "", "couldn't start again with its settings and host keys")
	h.sh(t, `kill -0 "$(cat /run/sshd.pid)"; for f in /etc/ssh/ssh_host_* `+agent.SSHDDropIn+` /var/lib/tidepool-agent/sshd-check-key; do test ! -e "$f"; done; mv /tmp/keys/* /etc/ssh/; cat /tmp/ours > /etc/ssh/sshd_config`)
	if got := h.sh(t, login); got != "ada" {
		t.Errorf("logged in as %q after the last change, want ada", got)
	}
}

// certificate leaves a key on the host at /tmp/login, with a certificate
// for login that the server's SSH CA signed.
func (h *host) certificate(t *testing.T, s *suite, login string) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(s.srv.dataDir, "keys", "ssh-ca.key"))
	if err != nil {
		t.Fatal(err)
	}
	ca, err := ssh.ParsePrivateKey(b)
	if err != nil {
		t.Fatal(err)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	cert := &ssh.Certificate{Key: key, CertType: ssh.UserCert, ValidPrincipals: []string{login},
		ValidAfter: uint64(time.Now().Add(-time.Minute).Unix()), ValidBefore: uint64(time.Now().Add(time.Hour).Unix())}
	if err := cert.SignCert(rand.Reader, ca); err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	h.write(t, "/tmp/login", string(pem.EncodeToMemory(block)))
	h.write(t, "/tmp/login-cert.pub", string(bytes.TrimSpace(ssh.MarshalAuthorizedKey(cert)))+"\n")
}
