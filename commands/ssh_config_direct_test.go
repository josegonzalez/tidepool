package commands

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/cli-skeleton/command"
	"github.com/mitchellh/cli"
	"golang.org/x/crypto/ssh"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/exectest"
)

const directHostID = "aaaaaaaaaaaaaaaaaaaaaaaaaa"

// directAPI is a control server with the registered host web1, on which vera
// may log in directly as deploy and vera.
type directAPI struct {
	t    *testing.T
	home string
	// key is vera's registered key, signer the CA that signs certificates.
	key     ssh.PublicKey
	signer  ssh.Signer
	hosts   []gen.Host
	hostKey []string
	// status and code are what a request for a certificate gets, 0 for one.
	status int
	code   string
	// cert, when set, is sent in place of one.
	cert  func() string
	until time.Time
	asked []gen.HostDirectCertificateRequest
	// hostsStatus is what listing the hosts gets, 0 for the list, and
	// keysStatus the same for the keys.
	hostsStatus, keysStatus int
	hs                      *httptest.Server
}

func newSSHKey(t *testing.T) (ssh.PublicKey, ssh.Signer) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromSigner(priv)
	if err != nil {
		t.Fatal(err)
	}
	return s.PublicKey(), s
}

func line(k ssh.PublicKey) string { return string(ssh.MarshalAuthorizedKey(k)) }

func (a *directAPI) sign(k ssh.PublicKey) string {
	c := &ssh.Certificate{Key: k, CertType: ssh.UserCert, ValidPrincipals: []string{"x"},
		ValidBefore: uint64(a.until.Unix())} //nolint:gosec // a time of now
	if err := c.SignCert(rand.Reader, a.signer); err != nil {
		a.t.Fatal(err)
	}
	return strings.TrimSpace(line(c))
}

// newDirectAPI sets the environment, so its tests aren't parallel.
func newDirectAPI(t *testing.T) *directAPI {
	t.Helper()
	a := &directAPI{t: t, home: t.TempDir(), until: time.Now().Add(time.Hour)}
	a.key, _ = newSSHKey(t)
	_, a.signer = newSSHKey(t)
	hk, _ := newSSHKey(t)
	a.hostKey = []string{strings.TrimSpace(line(hk)) + " evil\tcomment"}
	addr, port := "web1.example.com", 2222
	a.hosts = []gen.Host{
		{Id: "bbbbbbbbbbbbbbbbbbbbbbbbbb", Name: "closed", Direct: &gen.HostDirect{Address: &addr, Port: &port}, Access: &gen.HostAccess{Logins: []gen.HostAccessLogin{{Login: "deploy"}}}},
		{Id: directHostID, Name: "web1", Direct: &gen.HostDirect{Available: true, Address: &addr, Port: &port},
			Access: &gen.HostAccess{Logins: []gen.HostAccessLogin{{Login: "deploy"}, {Login: "vera", Own: true}}}},
		{Id: "cccccccccccccccccccccccccc", Name: "nologin", Direct: &gen.HostDirect{Available: true, Address: &addr, Port: &port}, Access: &gen.HostAccess{}},
		{Id: "dddddddddddddddddddddddddd", Name: "agentless"},
	}
	next := sshConfigAPI(t, "tidepool.example.com", 2222).Config.Handler
	mux := http.NewServeMux()
	mux.Handle("/", next)
	write := func(w http.ResponseWriter, status int, v any) {
		w.Header().Set("Content-Type", "application/json")
		if status != 0 {
			w.WriteHeader(status)
			v = gen.Error{Error: gen.ErrorBody{Code: a.code, Message: "not now"}}
		}
		_ = json.NewEncoder(w).Encode(v)
	}
	mux.HandleFunc("GET /api/hosts", func(w http.ResponseWriter, _ *http.Request) { write(w, a.hostsStatus, gen.HostList{Items: a.hosts}) })
	mux.HandleFunc("GET /api/hosts/{id}", func(w http.ResponseWriter, _ *http.Request) { write(w, http.StatusNotFound, nil) })
	mux.HandleFunc("GET /api/me/keys", func(w http.ResponseWriter, _ *http.Request) {
		write(w, a.keysStatus, gen.SSHKeyList{Items: []gen.SSHKey{{Fingerprint: ssh.FingerprintSHA256(a.key)}}})
	})
	mux.HandleFunc("POST /api/hosts/{id}/direct-certificates", func(w http.ResponseWriter, r *http.Request) {
		var in gen.HostDirectCertificateRequest
		_ = json.NewDecoder(r.Body).Decode(&in)
		if r.PathValue("id") != directHostID {
			t.Errorf("a certificate for the host %q", r.PathValue("id"))
		}
		a.asked = append(a.asked, in)
		k, _, _, _, err := ssh.ParseAuthorizedKey([]byte(in.PublicKey))
		if err != nil {
			t.Errorf("asked with the key %q", in.PublicKey)
			return
		}
		cert := a.sign(k)
		if a.cert != nil {
			cert = a.cert()
		}
		write(w, a.status, gen.HostDirectCertificate{Address: addr, Port: port, Login: in.Login, Certificate: cert, HostKeys: a.hostKey, ExpiresAt: a.until})
	})
	a.hs = httptest.NewServer(mux)
	t.Cleanup(a.hs.Close)
	t.Setenv("TIDEPOOL_SERVER", a.hs.URL)
	t.Setenv("HOME", a.home)
	other, _ := newSSHKey(t)
	a.file("id_rsa.pub", "not a key")
	a.file("id_ecdsa.pub", line(other))
	a.file("work.pub", line(a.key))
	a.file("work", "private")
	return a
}

func (a *directAPI) file(name, text string) string {
	a.t.Helper()
	p := filepath.Join(a.home, ".ssh", name)
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		a.t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
		a.t.Fatal(err)
	}
	return p
}

func TestSSHConfigDirect(t *testing.T) {
	a := newDirectAPI(t)
	self, _ := os.Executable()
	ssh := filepath.Join(a.home, ".ssh")
	dir := filepath.Join(ssh, "tidepool-hosts")
	run := fmt.Sprintf("'%s' 'ssh-cert' '--server' '%s' '--token-file' '%s' '--identity' '%s/work.pub' '--dir' '%s'", self, a.hs.URL, os.Getenv("TIDEPOOL_TOKEN_FILE"), ssh, dir)
	want := "\nHost web1.direct\n  HostName web1.example.com\n  Port 2222\n  User vera\n  IdentityFile \"" + ssh + "/work\"\n  IdentitiesOnly yes\n" +
		"  HostKeyAlias tidepool-host-" + directHostID + "\n  UserKnownHostsFile \"" + dir + "/" + directHostID + ".known_hosts\"\n  GlobalKnownHostsFile /dev/null\n" +
		"  StrictHostKeyChecking yes\n  UpdateHostKeys no\n" +
		"Match originalhost web1.direct user vera exec \"" + run + " " + directHostID + " vera\"\n  CertificateFile \"" + dir + "/" + directHostID + "-vera-cert.pub\"\n" +
		"Match originalhost web1.direct user deploy exec \"" + run + " " + directHostID + " deploy\"\n  CertificateFile \"" + dir + "/" + directHostID + "-deploy-cert.pub\"\n"
	out := ok(t, "ssh-config")
	if !strings.HasSuffix(out, want) || !strings.Contains(out, "\nHost quiet-heron\n") || strings.Contains(out, "closed") || strings.Contains(out, "nologin") {
		t.Errorf("ssh-config =\n%s\nwant\n%s", out, want)
	}
	if !strings.Contains(out, "Ports can't be forwarded") {
		t.Error("it doesn't say that ports can't be forwarded")
	}
	if out := ok(t, "ssh-config", "--json"); !strings.Contains(out, `"host": "web1.direct"`) || !strings.Contains(out, `"logins"`) || strings.Contains(out, `"proxy_jump": ""`) {
		t.Errorf("--json = %s", out)
	}
	// A name that a host may have and a DNS name can't be. Another, which no
	// server gives, costs only its own entry.
	good := a.hosts
	for _, name := range []string{"web_1", "web-", "a..b"} {
		h := good[1]
		h.Name = name
		a.hosts = append(slices.Clone(good), h)
		if r := runCLI(t, "ssh-config"); r.code != 0 || !strings.Contains(r.stdout, "\nHost "+name+".direct\n") || !strings.Contains(r.stdout, "\nHost web1.direct\n") {
			t.Errorf("a host named %s = %+v", name, r)
		}
	}
	evil := good[1]
	evil.Name = "a b"
	a.hosts = append(slices.Clone(good), evil)
	if r := runCLI(t, "ssh-config"); r.code != 0 || strings.Contains(r.stdout, "a b") || !strings.Contains(r.stdout, "\nHost web1.direct\n") || !strings.Contains(r.stderr, `no entry for direct logins to "a b"`) {
		t.Errorf("a host that can't be written = %+v", r)
	}
	a.hosts = []gen.Host{evil}
	if r := runCLI(t, "ssh-config"); r.code != 0 || strings.Contains(r.stdout, "Registered hosts") {
		t.Errorf("only that one = %+v", r)
	}
	a.hosts = good
	// A key named, whose private half only the SSH agent has.
	a.file("agent.pub", line(a.key))
	if out := ok(t, "ssh-config", "--identity", "~/.ssh/agent"); !strings.Contains(out, "IdentityFile \""+ssh+"/agent.pub\"") {
		t.Errorf("--identity = %s", out)
	}
	if out := fail(t, "ssh-config", "--identity", "~/.ssh/nope"); !strings.Contains(out, "public key") {
		t.Errorf("no such key = %s", out)
	}
	// A path that ssh or a shell would read otherwise.
	odd := a.file("a$b.pub", line(a.key))
	if out := fail(t, "ssh-config", "--identity", odd); !strings.Contains(out, "can't go in an ssh_config") {
		t.Errorf("an odd path = %s", out)
	}
	// No registered key: the servers' entries still come.
	if err := os.Remove(filepath.Join(ssh, "work.pub")); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"agent.pub", "a$b.pub"} {
		_ = os.Remove(filepath.Join(ssh, f))
	}
	if r := runCLI(t, "ssh-config"); r.code != 0 || strings.Contains(r.stdout, ".direct") || !strings.Contains(r.stdout, "quiet-heron") || !strings.Contains(r.stderr, "--identity") {
		t.Errorf("without a key = %+v", r)
	}
	a.keysStatus, a.code = 500, "internal_error"
	fail(t, "ssh-config")
	// A server from before, and a token for servers only.
	a.keysStatus = 0
	for _, status := range []int{http.StatusNotFound, http.StatusForbidden} {
		a.hostsStatus = status
		if out := ok(t, "ssh-config"); strings.Contains(out, ".direct") {
			t.Errorf("%d = %s", status, out)
		}
	}
	a.hostsStatus = 500
	fail(t, "ssh-config")
}

// TestSSHConfigDirectUnsafe: nothing the server says gets past its place in
// the entry or into the command.
func TestSSHConfigDirectUnsafe(t *testing.T) {
	t.Parallel()
	addr, port := "10.0.0.5", 22
	good := func() sshDirect {
		return sshDirect{host: gen.Host{Id: directHostID, Name: "web1", Direct: &gen.HostDirect{Address: &addr, Port: &port}}, logins: []string{"deploy"}}
	}
	run := []string{"/usr/bin/tidepool", "ssh-cert"}
	if _, _, err := directBlock([]sshDirect{good()}, "/k", "/d", run); err != nil {
		t.Fatal(err)
	}
	for _, evil := range []string{"a\n  ProxyCommand touch /tmp/x", "a b", "$(touch x)", "`x`", "a\"", "a'", "%h", "", "-oProxyCommand=x", "*"} {
		for name, change := range map[string]func(d *sshDirect){
			"name":    func(d *sshDirect) { d.host.Name = evil },
			"address": func(d *sshDirect) { d.host.Direct.Address = &evil },
			"id":      func(d *sshDirect) { d.host.Id = evil },
			"login":   func(d *sshDirect) { d.logins = append(d.logins, evil) },
		} {
			d := good()
			change(&d)
			if _, text, err := directBlock([]sshDirect{d}, "/k", "/d", run); err == nil {
				t.Errorf("the %s %q passed: %s", name, evil, text)
			}
		}
	}
	bad := good()
	none := 0
	bad.host.Direct.Port = &none
	if _, _, err := directBlock([]sshDirect{bad}, "/k", "/d", run); err == nil {
		t.Error("no port passed")
	}
	for _, evil := range []string{"/a\"b", "/a'b", "/a$b", "/a`b", "/a\\b", "/a\nb"} {
		if _, _, err := directBlock([]sshDirect{good()}, evil, "/d", run); err == nil {
			t.Errorf("the key %q passed", evil)
		}
		if _, _, err := directBlock([]sshDirect{good()}, "/k", evil, run); err == nil {
			t.Errorf("the folder %q passed", evil)
		}
		if _, _, err := directBlock([]sshDirect{good()}, "/k", "/d", []string{evil}); err == nil {
			t.Errorf("the binary %q passed", evil)
		}
	}
}

// TestSSHReadsDirectEntries has ssh read the entries: it runs the command for
// the login that is asked for alone, and takes its certificate.
func TestSSHReadsDirectEntries(t *testing.T) {
	t.Parallel()
	client, err := exec.LookPath("ssh")
	if err != nil {
		t.Skip("no ssh")
	}
	dir := filepath.Join(t.TempDir(), "with a space and 100%h")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	self, ran := filepath.Join(dir, "tidepool"), filepath.Join(dir, "ran")
	exectest.Write(t, self, "#!/bin/sh\nfor a in \"$@\"; do echo \"$a\"; done >> \"$(dirname \"$0\")/ran\"\n")
	addr, port := "10.0.0.5", 2222
	_, text, err := directBlock([]sshDirect{{host: gen.Host{Id: directHostID, Name: "web1", Direct: &gen.HostDirect{Address: &addr, Port: &port}}, logins: []string{"vera", "deploy"}}},
		filepath.Join(dir, "key"), dir, []string{self, "ssh-cert", "--dir", dir})
	if err != nil {
		t.Fatal(err)
	}
	conf := filepath.Join(dir, "config")
	if err := os.WriteFile(conf, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ to, login string }{{"web1.direct", "vera"}, {"deploy@web1.direct", "deploy"}, {"root@web1.direct", ""}, {"web1", ""}} {
		_ = os.Remove(ran)
		out, err := exec.CommandContext(t.Context(), client, "-F", conf, "-G", tc.to).CombinedOutput() //nolint:gosec // G204: the test's own
		if err != nil {
			t.Fatalf("ssh -G %s: %v\n%s", tc.to, err, out)
		}
		b, _ := os.ReadFile(ran) //nolint:gosec // G304: the test's own
		want := "ssh-cert\n--dir\n" + dir + "\n" + directHostID + "\n" + tc.login + "\n"
		if tc.login == "" {
			want = ""
		}
		if string(b) != want {
			t.Errorf("%s ran %q, want %q", tc.to, b, want)
		}
		if got := strings.Contains(string(out), "certificatefile "); got != (tc.login != "") {
			t.Errorf("%s has a certificate: %v\n%s", tc.to, got, out)
		}
		if tc.to != "web1" && (!strings.Contains(string(out), "hostname 10.0.0.5\n") || !strings.Contains(string(out), "hostkeyalias tidepool-host-"+directHostID)) {
			t.Errorf("%s = %s", tc.to, out)
		}
	}
}

func TestSSHCert(t *testing.T) {
	a := newDirectAPI(t)
	dir := filepath.Join(a.home, ".ssh", "tidepool-hosts")
	files := directFilesIn(dir, directHostID, "deploy")
	read := func(p string) string { b, _ := os.ReadFile(p); return string(b) } //nolint:gosec // G304: the test's own
	out := ok(t, "ssh-cert", "WEB1", "deploy")
	if !strings.Contains(out, files.cert) || !strings.Contains(out, "Ports can't be forwarded") || len(a.asked) != 1 || a.asked[0].Login != "deploy" {
		t.Errorf("ssh-cert = %q, asked %+v", out, a.asked)
	}
	if _, err := parseCert(read(files.cert), line(a.key)); err != nil {
		t.Errorf("wrote %q: %v", read(files.cert), err)
	}
	if got := strings.Fields(read(files.knownHosts)); len(got) != 3 || got[0] != "tidepool-host-"+directHostID || got[1] != "ssh-ed25519" {
		t.Errorf("known hosts = %q", got)
	}
	for _, p := range []string{dir, files.cert, files.knownHosts} {
		if info, err := os.Stat(p); err != nil || info.Mode().Perm()&0o077 != 0 {
			t.Errorf("%s: %v, %v", p, info, err)
		}
	}
	// One that was just written is used again, and an older one isn't.
	if out := ok(t, "ssh-cert", "--json", directHostID, "deploy"); !strings.Contains(out, `"certificate_file"`) || len(a.asked) != 1 {
		t.Errorf("again = %q, asked %d times", out, len(a.asked))
	}
	old := func() {
		at := time.Now().Add(-2 * certReuse)
		if err := os.Chtimes(files.cert, at, at); err != nil {
			t.Fatal(err)
		}
	}
	old()
	ok(t, "ssh-cert", directHostID, "deploy")
	if len(a.asked) != 2 {
		t.Errorf("later asked %d times", len(a.asked))
	}
	// Another key's isn't used.
	other, _ := newSSHKey(t)
	ok(t, "ssh-cert", "--identity", a.file("other.pub", line(other)), directHostID, "deploy")
	if len(a.asked) != 3 {
		t.Errorf("another key asked %d times", len(a.asked))
	}
	// The control server can't give one for now: the last one goes on.
	a.status, a.code = http.StatusBadGateway, "agent_unavailable"
	args := []string{"ssh-cert", "--identity", "~/.ssh/other.pub", directHostID, "deploy"}
	old()
	if r := runCLI(t, args...); r.code != 0 || !strings.Contains(r.stderr, "from before") {
		t.Errorf("a server that fails = %+v", r)
	}
	// It isn't asked again for a minute.
	asked := len(a.asked)
	if r := runCLI(t, args...); r.code != 0 || len(a.asked) != asked {
		t.Errorf("right after = %+v, asked %d times more", r, len(a.asked)-asked)
	}
	// The host's agent isn't connected: sshd still takes the last one.
	a.status, a.code = http.StatusConflict, "direct_waiting"
	old()
	if r := runCLI(t, args...); r.code != 0 || !strings.Contains(r.stderr, "from before") {
		t.Errorf("a host that waits = %+v", r)
	}
	// Nor does ssh wait long for a server that doesn't answer.
	old()
	stuck := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		<-r.Context().Done()
	}))
	defer stuck.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	meta := command.NewMeta(ctx, "tidepool", "dev")
	meta.Ui = cli.NewMockUi()
	cmd := &SSHCertCommand{apiCommand: apiCommand{Meta: *meta, token: "x"}, wait: time.Millisecond}
	if code := cmd.Run(append([]string{"--server", stuck.URL}, args[1:]...)); code != 0 || ctx.Err() != nil {
		t.Errorf("a server that doesn't answer = %d, %v", code, ctx.Err())
	}
	// It refuses one: the last one is taken away.
	a.status, a.code = http.StatusForbidden, "forbidden"
	old()
	if out := fail(t, args...); !strings.Contains(out, "not now") {
		t.Errorf("refused = %q", out)
	}
	if _, err := os.Stat(files.cert); err == nil {
		t.Error("the certificate stayed")
	}
	a.status = 0
	// What isn't one for the key, or for this host.
	for name, cert := range map[string]func() string{
		"nothing":     func() string { return "x" },
		"a key":       func() string { return strings.TrimSpace(line(a.key)) },
		"another key": func() string { return a.sign(other) },
		"two lines":   func() string { return a.sign(a.key) + "\n" + a.sign(a.key) },
	} {
		a.cert = cert
		if out := fail(t, "ssh-cert", directHostID, "deploy"); !strings.Contains(out, "can't be used") {
			t.Errorf("%s = %q", name, out)
		}
	}
	a.cert = nil
	for _, keys := range [][]string{nil, {"x"}} {
		a.hostKey = keys
		if out := fail(t, "ssh-cert", directHostID, "deploy"); !strings.Contains(out, "host key") {
			t.Errorf("the host keys %q = %q", keys, out)
		}
	}
	if _, err := os.Stat(files.cert); err == nil {
		t.Error("a certificate was written")
	}
	a.hosts[1].Id = "../x"
	if out := fail(t, "ssh-cert", "web1", "deploy"); !strings.Contains(out, "can't be one") {
		t.Errorf("an odd id = %q", out)
	}
	for want, args := range map[string][]string{
		"isn't a login":      {directHostID, "a/b"},
		"not now":            {"nope", "deploy"},
		"can't read the key": {"--identity", "/nope.pub", directHostID, "deploy"},
	} {
		if out := fail(t, append([]string{"ssh-cert"}, args...)...); !strings.Contains(out, want) {
			t.Errorf("%q = %q", args, out)
		}
	}
	// A folder that can't be one, and no home.
	key := filepath.Join(a.home, ".ssh", "work.pub")
	a.hostKey = []string{line(a.key)}
	if out := fail(t, "ssh-cert", "--dir", key, directHostID, "deploy"); !strings.Contains(out, "writing") {
		t.Errorf("a file for the folder = %q", out)
	}
	t.Setenv("HOME", "")
	for _, args := range [][]string{{directHostID, "deploy"}, {"--dir", a.home, directHostID, "deploy"}, {"--dir", a.home, "--identity", "~/x", directHostID, "deploy"}} {
		if out := fail(t, append([]string{"ssh-cert"}, args...)...); !strings.Contains(out, "home directory") {
			t.Errorf("%q = %q", args, out)
		}
	}
}

func TestSSHCertCommand(t *testing.T) {
	t.Parallel()
	c := &SSHCertCommand{}
	if c.Synopsis() == "" || c.AutocompleteFlags()["--identity"] == nil || c.AutocompleteFlags()["--dir"] == nil || !strings.Contains(c.Help(), "--identity") {
		t.Errorf("ssh-cert's metadata: %q", c.Help())
	}
}
