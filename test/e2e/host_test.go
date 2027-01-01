//go:build e2e

package e2e

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net"
	"net/http"
	"net/http/cookiejar"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	_ "modernc.org/sqlite" // the database driver

	"github.com/josegonzalez/tidepool/internal/agent"
	"github.com/josegonzalez/tidepool/internal/api/gen"
)

// host is a registered host of the suite: a container that runs Debian's
// sshd and nothing of Tidepool's until the test enrolls it.
type host struct {
	// name is the container's, and as the name the host enrolls under.
	name, as string
	url      string
	runs     int
}

// startHost starts a host's container, which gets the CA of the server's
// agent listener, and makes a profile and a join token for it.
func startHost(t *testing.T, s *suite, as, profile string) (*host, string) {
	t.Helper()
	h := &host{name: fmt.Sprintf("tidepool-%s-%d", as, os.Getpid()), as: as}
	// Docker lets every user bind every port, which a host doesn't.
	run(t, "docker", "run", "--detach", "--name", h.name, "--publish", "22", "--publish", "2022", "--sysctl", "net.ipv4.ip_unprivileged_port_start=1024", "--entrypoint", "/usr/bin/tini", image, "--", "sleep", "infinity")
	t.Cleanup(func() {
		if t.Failed() {
			out, _ := exec.Command("docker", "exec", h.name, "sh", "-c", "tail -n +1 /tmp/agent.*.log /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*").CombinedOutput()
			t.Logf("the host:\n%s", out)
		}
		_ = exec.Command("docker", "container", "rm", "--force", "--volumes", h.name).Run()
	})
	h.sh(t, `useradd --create-home ada; ssh-keygen -A; cp /etc/ssh/sshd_config /tmp/sshd_config`)

	s.api.do(t, http.MethodPost, "/api/admin/host-profiles", map[string]any{"name": profile,
		"spec": map[string]any{"login_mode": "both", "sudo": true}}, http.StatusCreated, nil)
	var tok gen.HostJoinToken
	s.api.do(t, http.MethodPost, "/api/host-join-tokens", map[string]string{"profile": profile}, http.StatusCreated, &tok)
	h.url = tok.AgentUrl
	h.write(t, "/tmp/ca.pem", tok.Ca)
	h.sh(t, "chmod 644 /tmp/ca.pem")
	return h, tok.Token
}

// sh runs a shell script on the host as root and returns its output.
func (h *host) sh(t *testing.T, script string) string {
	t.Helper()
	return dockerExec(t, h.name, "sh", "-ec", script)
}

// write writes a file on the host. The data is an argument, not standard
// input: docker exec --interactive hung now and then on CI when its input
// ended at once.
func (h *host) write(t *testing.T, path, data string) {
	t.Helper()
	// The data can be a token, so a failure doesn't print the command.
	if out, err := exec.Command("docker", "exec", h.name, "sh", "-ec", `umask 077; printf %s "$1" > "$0"`, path, data).CombinedOutput(); err != nil {
		t.Fatalf("writing %s: %v\n%s", path, err, out)
	}
}

// agent stops the host's agent, runs `tidepool agent enroll` again with
// the token on standard input, and waits until its log holds want.
func (h *host) agent(t *testing.T, token, want string) {
	t.Helper()
	h.stop(t)
	h.runs++
	log := fmt.Sprintf("/tmp/agent.%d.log", h.runs)
	h.write(t, "/tmp/token", token)
	run(t, "docker", "exec", "--detach", h.name, "sh", "-ec",
		`echo $$ > /tmp/agent.pid; exec tidepool agent enroll --agent-url "$0" --ca-file /tmp/ca.pem --token-file - --name "$1" < /tmp/token > "$2" 2>&1`, h.url, h.as, log)
	h.logged(t, want)
}

// logged waits until the log of the agent that runs holds want.
func (h *host) logged(t *testing.T, want string) {
	t.Helper()
	eventually(t, 30*time.Second, "the agent logging "+want, func() (bool, string) {
		out, _ := exec.Command("docker", "exec", h.name, "cat", fmt.Sprintf("/tmp/agent.%d.log", h.runs)).CombinedOutput()
		return strings.Contains(string(out), want), "its log is\n" + string(out)
	})
}

// named is in the agent's log once sshd takes no certificates but the
// host's.
const named = "sshd takes only certificates that name this host ("

// id is the id of the registered host with the name.
func (h *host) id(t *testing.T, s *suite, name string) string {
	t.Helper()
	var hosts gen.HostList
	s.api.do(t, http.MethodGet, "/api/hosts", nil, http.StatusOK, &hosts)
	i := slices.IndexFunc(hosts.Items, func(x gen.Host) bool { return x.Name == name })
	if i < 0 {
		t.Fatalf("no host %s in %+v", name, hosts.Items)
	}
	return hosts.Items[i].Id
}

// stop stops the host's agent and waits until it is gone.
func (h *host) stop(t *testing.T) {
	t.Helper()
	h.sh(t, `if [ -s /tmp/agent.pid ]; then pid=$(cat /tmp/agent.pid); ! kill "$pid" || while kill -0 "$pid" 2> /dev/null; do sleep 0.1; done; fi`)
}

// trusts is the file of CA keys the host's sshd uses, as sshd says.
func (h *host) trusts(t *testing.T) string {
	t.Helper()
	return h.sh(t, `sshd -T -C user=root,host=localhost,addr=127.0.0.1,laddr=127.0.0.1,lport=22 | tr A-Z a-z | sed -n 's/^trustedusercakeys //p'`)
}

// startSSHD starts the host's sshd once nothing else has its port, with
// the pid file that follows.
const startSSHD = `while ssh-keyscan 127.0.0.1 2> /dev/null | grep -q .; do sleep 0.1; done; /usr/sbin/sshd -o PidFile=`

// login logs in to ada's account on the host, from the host, with the key
// that certificate leaves there.
const login = `ssh -F none -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -i /tmp/login ada@127.0.0.1 id -un`

// stepHost enrolls a host, whose own sshd then takes the certificates of
// the SSH CA, and connects to its accounts.
func stepHost(t *testing.T, s *suite, placed func()) {
	// The host has no volumes.
	placed()
	h, token := startHost(t, s, "e2e-host", "e2e-hosts")

	// A run without root fails before it uses the token.
	cmd := exec.Command("docker", "exec", "--user", "nobody", h.name, "sh", "-c",
		`printf %s "$0" | tidepool agent enroll --agent-url "$1" --ca-file /tmp/ca.pem --state-dir /tmp/nobody --token-file -`, token, h.url)
	if out, err := cmd.CombinedOutput(); err == nil || !strings.Contains(string(out), "needs root") {
		t.Fatalf("enrolling as nobody = %v\n%s", err, out)
	}

	// Without an sshd it can tell to read the setting, the agent puts it in
	// place and doesn't call the host trusted.
	h.bystanders(t)
	others := h.others(t)
	h.agent(t, token, "didn't see an sshd running")
	h.trust(t, s, gen.HostCaTrustFailed, "didn't see an sshd running")
	if got := h.trusts(t); got != agent.SSHCAFile {
		t.Fatalf("sshd trusts %q, want %s", got, agent.SSHCAFile)
	}
	// The same command again, as after a restart, whose standard input is
	// empty by then. The agent finds a running sshd without a pid file, one
	// that started before the setting was there. The first agent, which may
	// still be working on a plan, is gone by then.
	h.stop(t)
	h.sh(t, "mv "+agent.SSHDDropIn+" /tmp/dropin; "+startSSHD+"none; mv /tmp/dropin "+agent.SSHDDropIn)
	h.agent(t, "", "sshd trusts the SSH CA; reloaded sshd")
	h.trust(t, s, gen.HostCaTrustOk, "")
	// sshd took the setting: it lets in a certificate of the SSH CA that
	// names the host, none for the login on another, and no key without one.
	h.logged(t, named)
	for _, names := range [][]string{{"ada"}, {"tidepool:host:another:ada"}, {"tidepool:host:" + h.id(t, s, h.as) + ":root"}} {
		h.certificate(t, s, names...)
		h.sh(t, "! "+login+" 2> /dev/null")
	}
	h.certificate(t, s, "tidepool:host:"+h.id(t, s, h.as)+":ada")
	if got := h.sh(t, login); got != "ada" {
		t.Errorf("logged in as %q, want ada", got)
	}
	h.sh(t, "mv /tmp/login-cert.pub /tmp/kept; ! "+login+" 2> /dev/null; mv /tmp/kept /tmp/login-cert.pub")

	// The agent reported the host's keys, so its account is reached through
	// the tunnel.
	h.keys(t, s, gen.HostHostKeyStatePinned)
	if out, stderr, err := s.ssh.run("ada+e2e-host", "id -un"); err != nil || strings.TrimSpace(out) != "ada" {
		t.Fatalf("ssh ada+e2e-host: %q, %v\n%s", out, err, stderr)
	}
	h.direct(t, s)
	mapped := h.mapped(t, s)
	h.certificate(t, s, "tidepool:host:"+mapped+":ada")
	h.sh(t, "! "+login+" 2> /dev/null")
	h.granted(t, s, mapped)
	h.glass(t, s, mapped)
	// An admin pasted the key for the other registration, so this one
	// waits.
	h.keys(t, s, gen.HostHostKeyStatePending)
	if out, stderr, err := s.ssh.run("ada+e2e-host", "id -un"); err == nil || !strings.Contains(stderr, "SSH host key") {
		t.Errorf("ssh ada+e2e-host with a key another host has: %q, %v\n%s", out, err, stderr)
	}
	login := h.own(t, s)

	var hosts gen.HostList
	s.api.do(t, http.MethodGet, "/api/hosts", nil, http.StatusOK, &hosts)
	var mine []gen.Host
	for _, x := range hosts.Items {
		if x.Name == "e2e-host" || x.Name == "e2e-mapped" {
			mine = append(mine, x)
		}
	}
	if len(mine) != 2 || mine[0].Name != "e2e-host" || mine[0].AgentLastSeenAt == nil {
		t.Fatalf("hosts = %+v", hosts.Items)
	}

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
		var page gen.AuditEventPage
		if err := json.Unmarshal(b, &page); err != nil {
			return false, err.Error()
		}
		for _, e := range page.Items {
			if d, _ := json.Marshal(e); e.Target != nil && e.Target.Id != nil && *e.Target.Id == mine[0].Id && strings.Contains(string(d), "corp.pub") {
				return true, ""
			}
		}
		return false, string(b)
	})
	h.leftOthers(t, others)
	h.deregistered(t, s, mine[0].Id, login)
	h.leftOthers(t, others)
}

// stepHostRefused has the agent of a host start with settings of sshd's
// that it mustn't change, or where its own doesn't work. An agent may
// open 5 tunnels at once and one more each 10 seconds (§7.6.2), so the
// cases of settings are split over two hosts, each starting its agent
// that often.
func stepHostRefused(t *testing.T, s *suite, placed func()) {
	placed()
	h, others := enrollHost(t, s, "e2e-refused")
	h.settings(t, []settingsCase{
		{"a CA in a nested include", `mkdir -p /usr/local/etc/ssh; echo 'Include /usr/local/etc/ssh/b' > /etc/ssh/a; echo 'TrustedUserCAKeys=/etc/ssh/corp.pub' > /usr/local/etc/ssh/b
			printf 'Include a\nInclude /etc/ssh/sshd_config.d/*.conf\n' > /etc/ssh/sshd_config`, "/etc/ssh/corp.pub", "/etc/ssh/corp.pub", true},
		{"a CA in a Match block", `cat /tmp/sshd_config > /etc/ssh/sshd_config; printf 'Match LocalPort 2222\n  TrustedUserCAKeys "/etc/ssh/corp two.pub"\n' >> /etc/ssh/sshd_config`,
			`a Match block has sshd trust the CA keys in /etc/ssh/corp two.pub`, "none", true},
		{"a symlink without the include", `echo 'Port 22' > /etc/ssh/real; ln -sf /etc/ssh/real /etc/ssh/sshd_config`, "is a symbolic link", "none", true},
		{"a setting that sshd doesn't use", `printf 'TrustedUserCAKeys none\nInclude /etc/ssh/sshd_config.d/*.conf\n' > /etc/ssh/sshd_config`,
			"sshd doesn't use the setting", "none", true},
	})
	h.leftOthers(t, others)
}

// stepHostReloads has the agent of a host change sshd's settings and
// reload it, or tell why it doesn't.
func stepHostReloads(t *testing.T, s *suite, placed func()) {
	placed()
	h, others := enrollHost(t, s, "e2e-reloads")
	h.settings(t, []settingsCase{
		// This sshd and the next ones have a pid file of their own. Without
		// PAM sshd lets nobody into ada's account, which has no password.
		{"no include", `printf 'Port 22\nUsePAM yes\n' > /etc/ssh/sshd_config; kill $(pgrep -f '^sshd: /usr/sbin/sshd -o PidFile=none'); ` + startSSHD + `/run/own.pid`,
			"sshd trusts the SSH CA (" + agent.SSHDConfig + "); reloaded sshd", agent.SSHCAFile, false},
		{"a change cut short", `cat /tmp/sshd_config > /etc/ssh/sshd_config; printf 'Bogus yes\n' > ` + agent.SSHDDropIn + `
			printf '{"path":"%s","existed":false,"old":null,"mode":420,"new":"%s"}' ` + agent.SSHDDropIn + ` "$(printf 'Bogus yes\n' | base64)" > /var/lib/tidepool-agent/sshd-edit.json`,
			"sshd trusts the SSH CA", agent.SSHCAFile, false},
	})
	// A running sshd whose host keys are gone couldn't start again, so it
	// isn't reloaded, and the host gets neither keys nor settings.
	h.stop(t)
	h.sh(t, `cp /etc/ssh/sshd_config /tmp/ours; mkdir /tmp/keys; mv /etc/ssh/ssh_host_* /tmp/keys/; rm -f `+agent.SSHDDropIn+`
		cat /tmp/sshd_config > /etc/ssh/sshd_config`)
	h.agent(t, "", "couldn't start again with its settings and host keys")
	// Its next plan would try the settings again meanwhile.
	h.stop(t)
	h.sh(t, `set -x; kill -0 "$(cat /run/own.pid)"; for f in /etc/ssh/ssh_host_* `+agent.SSHDDropIn+` /var/lib/tidepool-agent/sshd-check-key; do test ! -e "$f"; done; mv /tmp/keys/* /etc/ssh/; cat /tmp/ours > /etc/ssh/sshd_config`)
	if got := h.sh(t, login); got != "ada" {
		t.Errorf("logged in as %q after the last change, want ada", got)
	}
	// An sshd on a port that users may bind keeps it, though one of them
	// goes on trying to take it.
	h.sh(t, `kill "$(cat /run/own.pid)"; rm -f `+agent.SSHDDropIn+`; printf 'Port 2022\nInclude /etc/ssh/sshd_config.d/*.conf\nUsePAM yes\n' > /etc/ssh/sshd_config; `+startSSHD+`/run/own.pid
		until [ -s /run/own.pid ]; do sleep 0.1; done
		ssh-keygen -q -N '' -f /tmp/taker; chown ada /tmp/taker
		setsid setpriv --reuid ada --regid ada --clear-groups sh -c 'while :; do /usr/sbin/sshd -D -f /dev/null -p 2022 -h /tmp/taker; done' > /dev/null 2>&1 &`)
	const sockets = `ls -l "/proc/$(cat /run/own.pid)/fd" | grep -o 'socket:.*'`
	held := h.sh(t, sockets)
	h.agent(t, "", "users may bind its port")
	h.trust(t, s, gen.HostCaTrustFailed, "reload sshd yourself")
	if got := h.sh(t, sockets); got != held {
		t.Errorf("sshd's sockets were %s and are %s", held, got)
	}
	h.leftOthers(t, others)
}

// enrollHost starts a host with bystanders and an sshd, enrolls it, so
// that sshd trusts the SSH CA, and returns what its bystanders are.
func enrollHost(t *testing.T, s *suite, as string) (*host, string) {
	t.Helper()
	h, token := startHost(t, s, as, as)
	h.bystanders(t)
	others := h.others(t)
	h.sh(t, startSSHD+"none")
	h.agent(t, token, "sshd trusts the SSH CA ("+agent.SSHDDropIn+"); reloaded sshd")
	h.logged(t, named)
	h.certificate(t, s, "ada", "tidepool:host:"+h.id(t, s, as)+":ada")
	return h, others
}

// settingsCase is sshd settings that an enrolled host's agent starts with.
type settingsCase struct {
	name string
	// setup is run on a host without Tidepool's settings.
	setup string
	// want is in the log, and trusts is the file sshd uses after.
	want, trusts string
	// kept says the folder of settings is as it was, but for the
	// CA's keys.
	kept bool
}

// settings starts the host's agent with each case's settings.
func (h *host) settings(t *testing.T, cases []settingsCase) {
	t.Helper()
	for _, c := range cases {
		// The last agent's next plan would change the settings meanwhile.
		h.stop(t)
		h.sh(t, "rm -f "+agent.SSHDDropIn+" "+agent.SSHCAFile+" /etc/ssh/sshd_config; "+c.setup)
		sum := "find /etc/ssh ! -type d ! -path " + agent.SSHCAFile + " -exec ls -l {} + -exec sha256sum {} +"
		before := h.sh(t, sum)
		h.agent(t, "", c.want)
		if c.trusts == agent.SSHCAFile {
			h.logged(t, named)
		}
		// The server answers what the agent reports with a new plan, for
		// which it tries the settings again. A stopped agent has undone
		// what it tried.
		h.stop(t)
		if got := h.trusts(t); got != c.trusts {
			t.Errorf("%s: sshd trusts %q, want %q", c.name, got, c.trusts)
		}
		if after := h.sh(t, sum); c.kept && after != before {
			t.Errorf("%s: the settings changed from\n%s\nto\n%s", c.name, before, after)
		}
		h.sh(t, "test ! -e /var/lib/tidepool-agent/sshd-edit.json")
		if c.trusts == agent.SSHCAFile {
			if got := h.sh(t, login); got != "ada" {
				t.Errorf("%s: logged in as %q, want ada", c.name, got)
			}
		}
	}
}

// leftOthers checks that the host's bystanders are still as they were.
func (h *host) leftOthers(t *testing.T, others string) {
	t.Helper()
	if got := h.others(t); got != others {
		t.Errorf("the other processes were\n%s\nand are\n%s", others, got)
	}
}

// keys waits until the API says want of the host's keys.
func (h *host) keys(t *testing.T, s *suite, want gen.HostHostKeyState) {
	t.Helper()
	eventually(t, 10*time.Second, "the host's keys being "+string(want), func() (bool, string) {
		_, b := s.api.raw(t, http.MethodGet, "/api/hosts", nil)
		var hosts gen.HostList
		if err := json.Unmarshal(b, &hosts); err != nil {
			return false, err.Error()
		}
		i := slices.IndexFunc(hosts.Items, func(x gen.Host) bool { return x.Name == h.as })
		if i < 0 {
			return false, string(b)
		}
		got := hosts.Items[i].HostKeyState
		return got != nil && *got == want, string(b)
	})
}

// trust waits until the API says want of the host's trust in the SSH CA,
// with an error that holds why.
func (h *host) trust(t *testing.T, s *suite, want gen.HostCaTrust, why string) {
	t.Helper()
	eventually(t, 10*time.Second, "the host's trust being "+string(want), func() (bool, string) {
		_, b := s.api.raw(t, http.MethodGet, "/api/hosts", nil)
		var hosts gen.HostList
		if err := json.Unmarshal(b, &hosts); err != nil {
			return false, err.Error()
		}
		i := slices.IndexFunc(hosts.Items, func(x gen.Host) bool { return x.Name == h.as })
		if i < 0 {
			return false, string(b)
		}
		got, said := hosts.Items[i], ""
		if got.CaTrustError != nil {
			said = *got.CaTrustError
		}
		// Whether a Match block names another CA is only known while
		// sshd follows the keys.
		return got.CaTrust != nil && *got.CaTrust == want && strings.Contains(said, why) &&
			(got.CaTrustMatchBlock != nil) == (want == gen.HostCaTrustOk), string(b)
	})
}

// bystanders starts what looks like the host's sshd and isn't: processes
// of a user's and of root's that call themselves sshd, and root's sshd
// with other settings on another port.
func (h *host) bystanders(t *testing.T) {
	t.Helper()
	h.sh(t, `for u in ada root; do
			install -D -m 755 /usr/bin/sleep /tmp/$u/sshd
			setsid setpriv --reuid $u --regid $u --clear-groups /tmp/$u/sshd infinity > /dev/null 2>&1 &
			until pgrep -u $u -x sshd > /dev/null; do sleep 0.1; done
		done
		printf 'Port 2222\nPidFile /run/other.pid\n' > /tmp/other; /usr/sbin/sshd -f /tmp/other
		until [ -s /run/other.pid ]; do sleep 0.1; done`)
}

// others are the bystanders that run, and the sockets of the last. A
// SIGHUP ends the first two and gives the last new sockets.
func (h *host) others(t *testing.T) string {
	t.Helper()
	return h.sh(t, `for u in ada root; do pgrep -u $u -x sshd -a | grep "/tmp/$u/sshd"; done
		ls -l "/proc/$(cat /run/other.pid)/fd" | grep -o 'socket:.*'`)
}

// published is where this machine reaches a port of the host's.
func (h *host) published(t *testing.T, port string) (address string, on int) {
	t.Helper()
	// No packet is sent: it only picks the address of the default route,
	// since the gateway connects to no loopback address.
	c, err := net.Dial("udp", "192.0.2.1:9")
	if err != nil {
		t.Fatal(err)
	}
	address = c.LocalAddr().(*net.UDPAddr).IP.String()
	_ = c.Close()
	first, _, _ := strings.Cut(dockerInspect(t, h.name, `{{range (index .NetworkSettings.Ports "`+port+`/tcp")}}{{.HostPort}} {{end}}`), " ")
	if on, err = strconv.Atoi(first); err != nil {
		t.Fatal(err)
	}
	return address, on
}

// direct logs in to the host past the gateway, with the entry that
// `tidepool ssh-config` writes, and checks that the session is recorded. The
// machine is registered once so far, as it must be for that.
func (h *host) direct(t *testing.T, s *suite) {
	t.Helper()
	id := h.id(t, s, h.as)
	publish := func(spec map[string]any) {
		t.Helper()
		s.api.do(t, http.MethodPost, "/api/admin/host-profiles/e2e-hosts/versions", map[string]any{"spec": spec}, http.StatusCreated, nil)
	}
	publish(map[string]any{"login_mode": "both", "sudo": true, "enforcement": "direct_allowed"})
	// An admin may use every login, and gets entries for those they are given.
	var me gen.User
	s.api.do(t, http.MethodGet, "/api/me", nil, http.StatusOK, &me)
	var set gen.PermissionSet
	s.api.do(t, http.MethodPost, "/api/admin/permission-sets", map[string]any{"name": "e2e-direct",
		"permissions": map[string]any{"host_logins": []map[string]any{{"labels": map[string]string{"os": "linux"}, "logins": []string{"ada"}}}}}, http.StatusCreated, &set)
	assigned := "/api/users/" + me.Id + "/permission-sets/" + set.Id
	s.api.do(t, http.MethodPut, assigned, nil, http.StatusNoContent, nil)
	address, port := h.published(t, "22")
	s.api.do(t, http.MethodPatch, "/api/admin/hosts/"+id, map[string]any{"direct_address": address, "direct_port": port}, http.StatusOK, nil)
	eventually(t, 30*time.Second, "the host taking direct logins", func() (bool, string) {
		_, b := s.api.raw(t, http.MethodGet, "/api/hosts/"+id, nil)
		var got gen.Host
		err := json.Unmarshal(b, &got)
		return err == nil && got.Direct != nil && got.Direct.Available, string(b)
	})
	var created gen.TokenCreated
	s.api.do(t, http.MethodPost, "/api/me/tokens", map[string]any{"name": "e2e direct", "scope": "vm_control", "expires_in_days": 1},
		http.StatusCreated, &created)
	home := t.TempDir()
	token, config := filepath.Join(home, "token"), filepath.Join(home, "config")
	if err := os.WriteFile(token, []byte(created.Value), 0o600); err != nil {
		t.Fatal(err)
	}
	cli := exec.Command(s.bin, "ssh-config", "--write", "--file", config, "--identity", s.ssh.key)
	cli.Env = append(os.Environ(), "HOME="+home, "TIDEPOOL_SERVER="+s.srv.base, "TIDEPOOL_TOKEN_FILE="+token)
	if out, err := cli.CombinedOutput(); err != nil {
		t.Fatalf("tidepool ssh-config: %v\n%s", err, out)
	}
	cmd := exec.Command("ssh", "-F", config, "-o", "BatchMode=yes", "-o", "ConnectTimeout=30", "ada@"+h.as+".direct", "id -un")
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil || strings.TrimSpace(stdout.String()) != "ada" {
		b, _ := os.ReadFile(config)
		t.Fatalf("ssh ada@%s.direct: %q, %v\n%s\n%s", h.as, stdout.String(), err, stderr.String(), b)
	}
	eventually(t, 30*time.Second, "the direct session", func() (bool, string) {
		_, b := s.api.raw(t, http.MethodGet, "/api/sessions", nil)
		var page gen.SessionPage
		if err := json.Unmarshal(b, &page); err != nil {
			return false, err.Error()
		}
		for _, sess := range page.Items {
			if sess.TargetId == id && sess.Path == gen.SessionPathDirect && sess.EndedAt != nil {
				return sess.Login != nil && *sess.Login == "ada" && sess.Recording != nil, string(b)
			}
		}
		return false, string(b)
	})
	s.api.do(t, http.MethodPatch, "/api/admin/hosts/"+id, map[string]any{"direct_address": ""}, http.StatusOK, nil)
	s.api.do(t, http.MethodDelete, assigned, nil, http.StatusNoContent, nil)
	publish(map[string]any{"login_mode": "both", "sudo": true})
}

// mapped registers the host a second time, as an agentless one at this
// machine's address with an sshd of its own, and logs in through the
// gateway to the account ada, which that sshd allows once its operator added
// the lines that name the registration.
func (h *host) mapped(t *testing.T, s *suite) (id string) {
	t.Helper()
	address, n := h.published(t, "2022")
	var made gen.HostRegistered
	body := map[string]any{"name": "e2e-mapped", "address": address, "port": n, "profile": "e2e-hosts",
		"host_key": h.sh(t, "cat /etc/ssh/ssh_host_ed25519_key.pub")}
	// The first registration has the key, which the admin confirms.
	var refused gen.Error
	s.api.do(t, http.MethodPost, "/api/hosts", body, http.StatusConflict, &refused)
	if refused.Error.Code != "key_shared" || refused.Error.Details == nil {
		t.Fatalf("registering a host whose key another has: %+v", refused.Error)
	}
	body["host_key_sharing"] = (*refused.Error.Details)["sharing"]
	s.api.do(t, http.MethodPost, "/api/hosts", body, http.StatusCreated, &made)
	// An sshd that trusts the CA and takes only the certificates of the
	// other registration refuses this one's.
	sshd := func(id string) {
		t.Helper()
		h.write(t, "/tmp/mapped", "Port 2022\nPidFile /run/mapped.pid\nUsePAM yes\nTrustedUserCAKeys "+agent.SSHCAFile+"\n"+
			strings.ReplaceAll(strings.Join(*made.Host.PrincipalsLines, "\n"), made.Host.Id, id)+"\n")
		h.sh(t, `if [ -s /run/mapped.pid ]; then kill "$(cat /run/mapped.pid)"; fi
			while ssh-keyscan -p 2022 127.0.0.1 2> /dev/null | grep -q .; do sleep 0.1; done
			rm -f /run/mapped.pid; /usr/sbin/sshd -f /tmp/mapped; until [ -s /run/mapped.pid ]; do sleep 0.1; done`)
	}
	sshd(h.id(t, s, h.as))
	if out, stderr, err := s.ssh.run("ada+e2e-mapped", "id -un"); err == nil || !strings.Contains(stderr, "AuthorizedPrincipalsCommand /bin/echo tidepool:host:"+made.Host.Id) {
		t.Errorf("ssh ada+e2e-mapped without its lines: %q, %v\n%s", out, err, stderr)
	}
	sshd(made.Host.Id)
	out, stderr, err := s.ssh.run("ada+e2e-mapped", "id -un")
	if err != nil || strings.TrimSpace(out) != "ada" {
		t.Fatalf("ssh ada+e2e-mapped: %q, %v\n%s", out, err, stderr)
	}
	var seen gen.Host
	s.api.do(t, http.MethodGet, "/api/hosts/"+made.Host.Id, nil, http.StatusOK, &seen)
	if seen.Health == nil || seen.Health.State != gen.HostHealthStateOk {
		t.Errorf("health after a login = %+v", seen.Health)
	}
	// On the sshd that the agent sets up too, the agent has taken its own
	// lines out, as they would refuse this registration's certificates.
	h.logged(t, "sshd takes certificates that name only the login again (")
	_, shared := h.published(t, "22")
	s.api.do(t, http.MethodPatch, "/api/admin/hosts/"+made.Host.Id, map[string]any{"port": shared, "certificate_names": "login"}, http.StatusOK, nil)
	if out, stderr, err := s.ssh.run("ada+e2e-mapped", "id -un"); err != nil || strings.TrimSpace(out) != "ada" {
		t.Errorf("ssh ada+e2e-mapped on the sshd of the host's agent: %q, %v\n%s", out, err, stderr)
	}
	s.api.do(t, http.MethodPatch, "/api/admin/hosts/"+made.Host.Id, map[string]any{"port": n, "certificate_names": "host"}, http.StatusOK, nil)
	eventually(t, 30*time.Second, "the host's session", func() (bool, string) {
		_, b := s.api.raw(t, http.MethodGet, "/api/sessions", nil)
		var page gen.SessionPage
		if err := json.Unmarshal(b, &page); err != nil {
			return false, err.Error()
		}
		for _, sess := range page.Items {
			if sess.TargetId == made.Host.Id && sess.EndedAt != nil {
				return sess.Recording != nil && sess.Recording.Policy == "output_input", string(b)
			}
		}
		return false, string(b)
	})
	return made.Host.Id
}

// granted takes standing access to the agentless host away and lets the
// admin in with a grant that a second user approves, until it is ended.
func (h *host) granted(t *testing.T, s *suite, id string) {
	t.Helper()
	const target = "ada+e2e-mapped"
	s.api.do(t, http.MethodPost, "/api/admin/host-profiles", map[string]any{"name": "e2e-jit",
		"spec": map[string]any{"standing_access": false}}, http.StatusCreated, nil)
	s.api.do(t, http.MethodPatch, "/api/admin/hosts/"+id, map[string]any{"profile": "e2e-jit"}, http.StatusOK, nil)
	if out, stderr, err := s.ssh.run(target, "true"); err == nil || !strings.Contains(stderr, "needs a grant") {
		t.Fatalf("ssh %s without a grant: %q, %v\n%s", target, out, err, stderr)
	}

	var invite struct {
		Token string `json:"token"`
	}
	s.api.do(t, http.MethodPost, "/api/invites", map[string]string{"role": "developer"}, http.StatusCreated, &invite)
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	approver := &client{base: s.api.base, http: &http.Client{Jar: jar, Timeout: 30 * time.Second}}
	var user gen.User
	approver.do(t, http.MethodPost, "/api/invites/accept",
		map[string]string{"token": invite.Token, "username": "approver", "password": "the e2e approver's password"}, http.StatusCreated, nil)
	approver.do(t, http.MethodGet, "/api/me", nil, http.StatusOK, &user)
	var set gen.PermissionSet
	s.api.do(t, http.MethodPost, "/api/admin/permission-sets", map[string]any{"name": "e2e-approvers",
		"permissions": map[string]any{"approve_access": []map[string]any{{"labels": map[string]string{}}}}}, http.StatusCreated, &set)
	s.api.do(t, http.MethodPut, "/api/users/"+user.Id+"/permission-sets/"+set.Id, nil, http.StatusNoContent, nil)

	var req gen.AccessRequest
	s.api.do(t, http.MethodPost, "/api/access-requests", map[string]any{"host": "e2e-mapped", "login": "ada", "duration_seconds": 600, "reason": "e2e"},
		http.StatusCreated, &req)
	approve := "/api/access-requests/" + req.Id + "/approve"
	s.api.do(t, http.MethodPost, approve, map[string]any{}, http.StatusForbidden, nil)
	approver.do(t, http.MethodPost, approve, map[string]any{}, http.StatusOK, &req)
	if req.GrantId == nil {
		t.Fatalf("the approved request = %+v", req)
	}

	// The session is open until the grant is ended.
	ended := make(chan string, 1)
	go func() {
		out, stderr, err := s.ssh.run(target, "touch /tmp/granted; sleep 60")
		ended <- fmt.Sprintf("%s%s%v", out, stderr, err)
	}()
	eventually(t, 30*time.Second, "the session with a grant", func() (bool, string) {
		out, err := exec.Command("docker", "exec", h.name, "test", "-e", "/tmp/granted").CombinedOutput()
		return err == nil, string(out)
	})
	s.api.do(t, http.MethodDelete, "/api/access-grants/"+*req.GrantId, nil, http.StatusNoContent, nil)
	select {
	case got := <-ended:
		if !strings.Contains(got, "e2e-mapped") {
			t.Errorf("the session ended with %q", got)
		}
	case <-time.After(20 * time.Second):
		t.Error("the session goes on after its grant was ended")
	}
	if _, _, err := s.ssh.run(target, "true"); err == nil {
		t.Error("logged in after the grant was ended")
	}
}

// glass has the admin break glass on the agentless host, whose profile
// records nothing, checks that the session is recorded all the same, and
// completes the review as the only admin.
func (h *host) glass(t *testing.T, s *suite, id string) {
	t.Helper()
	const target = "ada+e2e-mapped"
	s.api.do(t, http.MethodPost, "/api/admin/host-profiles", map[string]any{"name": "e2e-glass",
		"spec": map[string]any{"standing_access": false, "breakglass": true, "recording": "off"}}, http.StatusCreated, nil)
	s.api.do(t, http.MethodPatch, "/api/admin/hosts/"+id, map[string]any{"profile": "e2e-glass"}, http.StatusOK, nil)
	var use gen.BreakGlassUse
	s.api.do(t, http.MethodPost, "/api/breakglass", map[string]any{"host": "e2e-mapped", "login": "ada", "duration_seconds": 600, "reason": "e2e"},
		http.StatusCreated, &use)
	if out, stderr, err := s.ssh.run(target, "id -un"); err != nil || strings.TrimSpace(out) != "ada" {
		t.Fatalf("ssh %s after breaking the glass: %q, %v\n%s", target, out, err, stderr)
	}
	port := h.remoteForwards(t, s, target)
	s.api.do(t, http.MethodDelete, "/api/access-grants/"+use.Id, nil, http.StatusNoContent, nil)
	if _, _, err := s.ssh.run(target, "true"); err == nil {
		t.Error("logged in after the break-glass grant was ended")
	}
	var review gen.BreakGlassReview
	s.api.do(t, http.MethodPost, "/api/admin/breakglass-reviews/"+use.Id, map[string]any{"outcome": "justified"}, http.StatusOK, &review)
	if review.OwnReview == nil || !*review.OwnReview || review.Sessions == nil || len(*review.Sessions) != 8 || (*review.Sessions)[0].RecordingId == nil {
		t.Fatalf("the review = %+v", review)
	}
	// What the host's sshd answered, in the order asked for.
	var got []string
	for _, x := range (*review.Sessions)[2:7] {
		if x.Command == nil || x.RemoteForward == nil {
			t.Fatalf("a remote forward's row = %+v", x)
		}
		on := 0
		if x.RemoteForward.Port != nil {
			on = *x.RemoteForward.Port
		}
		got = append(got, fmt.Sprintf("%s: %s %d", *x.Command, x.RemoteForward.Answer, on))
	}
	if want := []string{
		"tcpip-forward localhost:0: granted " + port,
		"tcpip-forward localhost:18090: granted 18090",
		"tcpip-forward localhost:18090: refused 0",
		"streamlocal-forward@openssh.com /tmp/forward.sock: granted 0",
		"streamlocal-forward@openssh.com /nowhere/forward.sock: refused 0",
	}; !slices.Equal(got, want) {
		t.Errorf("remote forwards %q, want %q", got, want)
	}
}

// remoteForwards asks the host's sshd for remote forwards: any port, a port,
// the same port again, which is taken by then, a socket, and one where there
// is no folder. It returns the port that the client was told for any. The
// session waits for the socket of one more, which sshd opens after it
// answered the others.
func (h *host) remoteForwards(t *testing.T, s *suite, target string) (port string) {
	t.Helper()
	c := s.ssh
	c.more = []string{"-o", "LogLevel=INFO"}
	for i, on := range []string{"0", "18090", "18090", "/tmp/forward.sock", "/nowhere/forward.sock", "/tmp/last.sock"} {
		// ssh leaves out a forward that it has already.
		c.more = append(c.more, "-R", fmt.Sprintf("%s:localhost:%d", on, i+1))
	}
	out, stderr, err := c.run(target, `for _ in $(seq 100); do [ ! -S /tmp/last.sock ] || exit 0; sleep 0.1; done; exit 1`)
	if err != nil {
		t.Fatalf("remote forwards: %q, %v\n%s", out, err, stderr)
	}
	_, rest, ok := strings.Cut(stderr, "Allocated port ")
	if port, _, _ = strings.Cut(rest, " "); !ok || port == "" {
		t.Fatalf("ssh didn't say which port it got:\n%s", stderr)
	}
	return port
}

// own connects through the gateway to the user's own account on the host,
// which the agent makes with sudo, and then takes sudo and the account away.
// It returns the account's login.
func (h *host) own(t *testing.T, s *suite) (login string) {
	t.Helper()
	// An admin's plain address names their own account.
	_, stderr, _ := s.ssh.run("e2e-host", "true")
	var ok bool
	_, login, ok = strings.Cut(strings.TrimSpace(stderr), "your own account there is ")
	if !ok {
		t.Fatalf("ssh e2e-host: %s", stderr)
	}
	target := login + "+e2e-host"
	// The host's key waits for an admin, so no account is made there.
	if out, stderr, err := s.ssh.run(target, "true"); err == nil || !strings.Contains(stderr, "SSH host key") {
		t.Fatalf("ssh %s without a pinned key: %q, %v\n%s", target, out, err, stderr)
	}
	h.sh(t, "! id "+login+" 2> /dev/null")
	// Nor is the gateway the only way in: ada's own key opens her account.
	const direct = `ssh -F none -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o CertificateFile=none -i /tmp/direct ada@127.0.0.1 id -un`
	h.sh(t, `ssh-keygen -q -t ed25519 -N '' -f /tmp/direct; install -d -m 700 -o ada /home/ada/.ssh; install -m 600 -o ada /tmp/direct.pub /home/ada/.ssh/authorized_keys; `+direct)
	enforced := func(inForce bool, problem gen.HostEnforcementProblem) {
		t.Helper()
		eventually(t, 30*time.Second, fmt.Sprintf("in force %v, %q", inForce, problem), func() (bool, string) {
			var hosts gen.HostList
			s.api.do(t, http.MethodGet, "/api/hosts", nil, http.StatusOK, &hosts)
			for _, x := range hosts.Items {
				if e := x.Enforcement; x.Name == "e2e-host" && e != nil {
					got := gen.HostEnforcementProblem("")
					if e.Problem != nil {
						got = *e.Problem
					}
					return e.InForce == inForce && got == problem, fmt.Sprintf("%+v %q", *e, got)
				}
			}
			return false, "no host"
		})
	}
	// An admin confirms a host before it is closed the first time, which
	// also accepts its keys, although another registration has one.
	enforced(false, gen.HostEnforcementProblemUnconfirmed)
	var hosts gen.HostList
	s.api.do(t, http.MethodGet, "/api/hosts", nil, http.StatusOK, &hosts)
	for _, x := range hosts.Items {
		if x.Name != "e2e-host" {
			continue
		}
		var keys gen.HostKeyList
		s.api.do(t, http.MethodGet, "/api/hosts/"+x.Id+"/host-keys", nil, http.StatusOK, &keys)
		if keys.Decisions == nil || len(*keys.Decisions) != 1 || (*keys.Decisions)[0].Sharing == nil {
			t.Fatalf("the host's keys = %+v", keys)
		}
		d := (*keys.Decisions)[0]
		seen := gen.HostKeyAccept{Fingerprints: []string{}, Sharing: d.Sharing}
		for _, k := range d.Keys {
			seen.Fingerprints = append(seen.Fingerprints, k.Fingerprint)
		}
		s.api.do(t, http.MethodPost, "/api/admin/hosts/"+x.Id+"/confirm-gateway-only", seen, http.StatusOK, nil)
	}
	// The agent reads its plan again right away.
	enforced(true, "")
	h.keys(t, s, gen.HostHostKeyStatePinned)

	out, stderr, err := s.ssh.run(target, `id -un; sudo -n id -u; (sleep 604 > /dev/null 2> /dev/null &)`)
	if err != nil || strings.Join(strings.Fields(out), " ") != login+" 0" {
		t.Fatalf("ssh %s: %q, %v\n%s", target, out, err, stderr)
	}
	// A process with the argument 604, on an image without pgrep.
	const sleeps = `grep -qsz '^604$' /proc/[0-9]*/cmdline`
	h.sh(t, "visudo -c && test -s "+agent.SudoersFile+" && "+sleeps)

	// The profile gives no sudo any more, and then no accounts.
	publish := func(spec map[string]any) {
		t.Helper()
		s.api.do(t, http.MethodPost, "/api/admin/host-profiles/e2e-hosts/versions", map[string]any{"spec": spec}, http.StatusCreated, nil)
	}
	gone := func(what, script string) {
		t.Helper()
		eventually(t, 30*time.Second, what, func() (bool, string) {
			out, err := exec.Command("docker", "exec", h.name, "sh", "-ec", script).CombinedOutput()
			return err == nil, string(out)
		})
	}
	publish(map[string]any{"login_mode": "both", "gateway_sshd": true})
	enforced(true, "")
	// The agent starts the sshd of the gateway's logins then: the shell's
	// parent is the user's sshd process, and that one's its monitor.
	eventually(t, 30*time.Second, "a login past sshd's listener", func() (bool, string) {
		out, stderr, err := s.ssh.run(target, `up() { sed -n 's/^PPid:[^0-9]*//p' /proc/$1/status; }; ps=$(up $PPID); cat /proc/$(up $ps)/comm`)
		return err == nil && strings.TrimSpace(out) == "tidepool", fmt.Sprintf("%q, %v, %s", out, err, stderr)
	})
	h.sh(t, "! "+direct+" 2> /dev/null")
	gone("the end of sudo", "test ! -e "+agent.SudoersFile+" && visudo -c")
	if out, stderr, err := s.ssh.run(target, "sudo -n true 2> /dev/null || id -un"); err != nil || strings.TrimSpace(out) != login {
		t.Fatalf("ssh %s without sudo: %q, %v\n%s", target, out, err, stderr)
	}
	publish(map[string]any{"enforcement": "direct_allowed"})
	enforced(false, "")
	h.sh(t, direct)
	gone("the end of the account", "getent passwd "+login+" | grep nologin && ! "+sleeps+" && test -d /home/"+login)
	return login
}

// deregistered deregisters the host, whose agent undoes what it set up: the
// ended account goes with its home, and the host's own accounts and settings
// stay.
func (h *host) deregistered(t *testing.T, s *suite, id, login string) {
	t.Helper()
	conf := h.sh(t, "cat /etc/ssh/sshd_config; getent passwd ada")
	path := "/api/hosts/" + id + "/deregister?remove_homes=true"
	// The machine is also registered without its agent.
	s.api.do(t, http.MethodPost, path, nil, http.StatusConflict, nil)
	s.api.do(t, http.MethodPost, path+"&other_hosts=true", nil, http.StatusOK, nil)
	var got gen.Host
	eventually(t, 30*time.Second, "the clean-up", func() (bool, string) {
		s.api.do(t, http.MethodGet, "/api/hosts/"+id, nil, http.StatusOK, &got)
		b, _ := json.Marshal(got.Cleanup)
		return got.Cleanup != nil && got.Cleanup.State != gen.HostCleanupStatePending, string(b)
	})
	if c := got.Cleanup; c.State != gen.HostCleanupStateDone || !slices.ContainsFunc(c.Removed, func(it string) bool { return strings.HasPrefix(it, "removed the account "+login+" (uid ") }) || !slices.Contains(c.Removed, "removed /home/"+login) {
		t.Errorf("clean-up = %+v", c)
	}
	h.sh(t, `! getent passwd `+login+`; ! getent group `+login+`
		for p in /home/`+login+` `+agent.SSHCAFile+` `+agent.SSHDDropIn+` `+agent.GuestsDir+` `+agent.PrincipalsDir+`; do if [ -e "$p" ]; then echo "$p is there" >&2; exit 1; fi; done
		sshd -t; test -d /home/ada`)
	if now := h.sh(t, "cat /etc/ssh/sshd_config; getent passwd ada"); now != conf {
		t.Errorf("the host's own were\n%s\nand are\n%s", conf, now)
	}
	h.logged(t, "there is nothing left to do")
}

// certificate leaves a key on the host at /tmp/login, with a certificate
// for names that the server's SSH CA signed.
func (h *host) certificate(t *testing.T, s *suite, names ...string) {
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
	cert := &ssh.Certificate{Key: key, CertType: ssh.UserCert, ValidPrincipals: names,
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
