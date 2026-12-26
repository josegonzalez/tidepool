package commands

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf16"

	"github.com/josegonzalez/cli-skeleton/command"
	"github.com/mitchellh/cli"
	"golang.org/x/crypto/ssh"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/auth"
)

// testSSHKeysCLI runs ssh-keys list against TestCLI's server with vera's
// read token (veraFile) and keys she added in her browser session.
func testSSHKeysCLI(t *testing.T, vera *apiSession, veraFile string) {
	t.Helper()
	if out := ok(t, "ssh-keys", "list", "--json", "--token-file", veraFile); strings.TrimSpace(out) != "[]" {
		t.Errorf("ssh-keys list --json without keys = %q", out)
	}
	add := func(name string) gen.SSHKey {
		line, _ := testKeyPair(t)
		in := gen.SSHKeyCreate{PublicKey: line}
		if name != "" {
			in.Name = &name
		}
		var k gen.SSHKey
		vera.do(http.MethodPost, "/api/me/keys", in, &k, http.StatusCreated)
		return k
	}
	laptop, unnamed := add("laptop"), add("")
	out := ok(t, "ssh-keys", "list", "--token-file", veraFile)
	for _, want := range []string{laptop.Id, "laptop", "ssh-ed25519", laptop.Fingerprint, unnamed.Id, unnamed.Fingerprint} {
		if !strings.Contains(out, want) {
			t.Errorf("ssh-keys list has no %q: %q", want, out)
		}
	}
	// Each user sees only their own.
	if out := ok(t, "ssh-keys", "list"); strings.Contains(out, laptop.Id) {
		t.Errorf("the admin's ssh-keys list has vera's key: %q", out)
	}
	if out := ok(t, "ssh-keys", "list", "--json", "--token-file", veraFile); !strings.Contains(out, `"fingerprint": "`+laptop.Fingerprint+`"`) {
		t.Errorf("ssh-keys list --json = %q", out)
	}
	fail(t, "ssh-keys", "list", "--token-file", filepath.Join(t.TempDir(), "none"))
	// A key that is there already is found by its fingerprint.
	if r := runCLIInput(t, laptop.PublicKey, "ssh-keys", "add", "-", "--token-file", veraFile); r.code != 0 || !strings.Contains(r.stdout, "already has the SSH key laptop") {
		t.Errorf("ssh-keys add of a key that is there = %+v", r)
	}
	fail(t, "ssh-keys", "rm", "desktop", "--token-file", veraFile)
}

// testKeyPair returns a new Ed25519 key's public line and its private
// key in OpenSSH's format.
func testKeyPair(t *testing.T) (string, []byte) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub))), pem.EncodeToMemory(block)
}

func TestParsePublicKey(t *testing.T) {
	t.Parallel()
	line, _ := testKeyPair(t)
	for name, in := range map[string]string{
		"plain":                   line,
		"with a comment":          line + " vera's laptop\n",
		"with Windows endings":    "\ufeff" + line + " vera's laptop\r\n",
		"after a # line":          "# work\n\n" + line + "\n",
		"named for a private key": line + " my private key's other half",
	} {
		k, err := parsePublicKey("k.pub", []byte(in))
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if k.Line != line || !strings.HasPrefix(k.Fingerprint, "SHA256:") {
			t.Errorf("%s: key = %+v", name, k)
		}
		if strings.Contains(in, "laptop") && k.Comment != "vera's laptop" {
			t.Errorf("%s: comment = %q", name, k.Comment)
		}
	}

	for name, order := range map[string]binary.AppendByteOrder{"\xff\xfe": binary.LittleEndian, "\xfe\xff": binary.BigEndian} {
		in := []byte(name)
		for _, u := range utf16.Encode([]rune(line + " vera's läptop\r\n")) {
			in = order.AppendUint16(in, u)
		}
		if k, err := parsePublicKey("k.pub", in); err != nil || k.Line != line || k.Comment != "vera's läptop" {
			t.Errorf("in UTF-16 (%v) = %+v, %v", order, k, err)
		}
		if _, err := parsePublicKey("k.pub", append(in, 'x')); err == nil || !strings.Contains(err.Error(), "isn't plain text") {
			t.Errorf("in UTF-16 with half a character: %v", err)
		}
	}

	other, _ := testKeyPair(t)
	for name, tc := range map[string]struct{ in, want string }{
		"empty":     {" \n", "holds no key"},
		"two keys":  {line + "\n" + other, "a single SSH public key"},
		"binary":    {"s3cret\x00", "isn't plain text"},
		"junk":      {"s3cret-junk", "must be one SSH public key"},
		"options":   {`command="s3cret" ` + line, "options"},
		"DSA":       {"ssh-dss s3cret", "must be"},
		"SSH2":      {"---- BEGIN SSH2 PUBLIC KEY ----\ns3cret\n---- END SSH2 PUBLIC KEY ----\n", "SSH2 format"},
		"too large": {strings.Repeat("s3cret", maxKeyFile), "too large"},
		"long line": {line + " " + strings.Repeat("s3cret", 2000), "too long"},
	} {
		_, err := parsePublicKey("k.pub", []byte(tc.in))
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want %q", name, err, tc.want)
		} else if strings.Contains(err.Error(), "s3cret") {
			t.Errorf("%s: the error repeats the input: %v", name, err)
		}
	}
}

// TestParsePublicKeyRefusesPrivateKeys gives every form of private key
// people have, alone and with a public key beside it.
func TestParsePublicKeyRefusesPrivateKeys(t *testing.T) {
	t.Parallel()
	line, openssh := testKeyPair(t)
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecDER, err := x509.MarshalECPrivateKey(ecKey)
	if err != nil {
		t.Fatal(err)
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(rsaKey)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(openssh)
	wide := []byte{0xff, 0xfe}
	for _, b := range openssh {
		wide = append(wide, b, 0)
	}
	for name, in := range map[string][]byte{
		"OpenSSH":               openssh,
		"OpenSSH in UTF-16":     wide,
		"OpenSSH, no armor":     []byte(base64.StdEncoding.EncodeToString(block.Bytes)),
		"OpenSSH, one line":     []byte(strings.ReplaceAll(string(openssh), "\n", " ")),
		"RSA":                   pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(rsaKey)}),
		"EC":                    pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: ecDER}),
		"PKCS#8":                pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8}),
		"PKCS#8, encrypted":     pem.EncodeToMemory(&pem.Block{Type: "ENCRYPTED PRIVATE KEY", Bytes: pkcs8}),
		"ssh.com":               []byte("---- BEGIN SSH2 ENCRYPTED PRIVATE KEY ----\nAAAA\n"),
		"PuTTY":                 []byte("PuTTY-User-Key-File-3: ssh-ed25519\nEncryption: none\n"),
		"beside its public key": append([]byte(line+"\n"), openssh...),
		"too large as well":     append(append([]byte{}, openssh...), make([]byte, maxKeyFile)...),
	} {
		k, err := parsePublicKey("id", in)
		if err == nil || !strings.Contains(err.Error(), "id holds a private key, which was not sent anywhere") || k != (sshPublicKey{}) {
			t.Errorf("%s: key = %+v, err = %v", name, k, err)
		}
	}
	// Without anything that names it, a private key still isn't a public
	// one.
	for name, der := range map[string][]byte{"RSA": pkcs8, "EC": ecDER} {
		if _, err := parsePublicKey("id", []byte(base64.StdEncoding.EncodeToString(der))); err == nil {
			t.Errorf("the bare base64 of the %s key was taken", name)
		}
	}
}

func TestReadPublicKey(t *testing.T) {
	line, private := testKeyPair(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "id.pub")
	if err := os.WriteFile(path, []byte(line+" laptop\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	stdin := func(data []byte) {
		t.Helper()
		in := filepath.Join(dir, "stdin")
		if err := os.WriteFile(in, data, 0o600); err != nil {
			t.Fatal(err)
		}
		f, err := os.Open(in)
		if err != nil {
			t.Fatal(err)
		}
		old := os.Stdin
		os.Stdin = f
		t.Cleanup(func() { os.Stdin = old; _ = f.Close() })
	}
	c := &apiCommand{}
	if k, err := c.readPublicKey(path); err != nil || k.Line != line || k.Comment != "laptop" {
		t.Errorf("from a file = %+v, %v", k, err)
	}
	stdin([]byte(line))
	if k, err := c.readPublicKey("-"); err != nil || k.Line != line {
		t.Errorf("from stdin = %+v, %v", k, err)
	}
	stdin(private)
	if _, err := c.readPublicKey("-"); err == nil || !strings.Contains(err.Error(), "standard input holds a private key") {
		t.Errorf("a private key on stdin: %v", err)
	}
	for _, p := range []string{filepath.Join(dir, "none"), dir} {
		if _, err := c.readPublicKey(p); err == nil || !strings.Contains(err.Error(), "can't read the key") {
			t.Errorf("reading %s: %v", p, err)
		}
	}
	// What may be a key itself isn't repeated.
	long := filepath.Join(dir, strings.Repeat("s3cret", 30))
	for _, p := range []string{long, "s3cret\ns3cret", long + strings.Repeat("s3cret", 100)} {
		if _, err := c.readPublicKey(p); err == nil || strings.Contains(err.Error(), "s3cret") {
			t.Errorf("reading %s: %v", p, err)
		}
	}
	if err := os.Mkdir(long, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := c.readPublicKey(long); err == nil || !strings.Contains(err.Error(), "can't read the key from the file") {
		t.Errorf("reading a folder with a long name: %v", err)
	}
	c.tokenFile = "-"
	if _, err := c.readPublicKey("-"); err == nil || !strings.Contains(err.Error(), "can't both come from standard input") {
		t.Errorf("the key and the token on stdin: %v", err)
	}
}

func TestFindSSHKey(t *testing.T) {
	t.Parallel()
	name := func(s string) *string { return &s }
	keys := []gen.SSHKey{
		{Id: "a1", Name: name("laptop"), Fingerprint: "SHA256:AAA"},
		{Id: "b2", Name: name("phone"), Fingerprint: "SHA256:BBB"},
		{Id: "c3", Name: name("phone"), Fingerprint: "SHA256:CCC"},
		// A name can't stand in for another key's id or fingerprint.
		{Id: "d4", Name: name("a1"), Fingerprint: "SHA256:DDD"},
		{Id: "e5", Name: name("SHA256:FFF"), Fingerprint: "SHA256:EEE"},
		{Id: "f6", Fingerprint: "SHA256:FFF"},
	}
	for arg, want := range map[string]string{"a1": "a1", "laptop": "a1", "SHA256:BBB": "b2", "BBB": "b2", "SHA256:FFF": "f6", "d4": "d4"} {
		if k, err := findSSHKey(keys, arg); err != nil || k.Id != want {
			t.Errorf("%q = %q, %v, want %q", arg, k.Id, err, want)
		}
	}
	for arg, want := range map[string]string{"": "no SSH key given", "SHA256:aaa": "you have no SSH key", "Laptop": "you have no SSH key", "phone": "2 of your SSH keys are named"} {
		if _, err := findSSHKey(keys, arg); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v, want %q", arg, err, want)
		}
	}
	for _, arg := range []string{strings.Repeat("s3cret", 30), "s3cret\ns3cret"} {
		if _, err := findSSHKey(keys, arg); err == nil || strings.Contains(err.Error(), "s3cret") || !strings.Contains(err.Error(), "no such SSH key") {
			t.Errorf("%q: %v", arg, err)
		}
	}
	if _, err := findSSHKey(keys, "phone"); !strings.Contains(err.Error(), "b2  SHA256:BBB") || !strings.Contains(err.Error(), "c3  SHA256:CCC") {
		t.Errorf("an ambiguous name doesn't list its keys: %v", err)
	}
}

// TestSSHKeysPrivateArgument gives a private key as the argument itself, as
// "$(cat id_ed25519)" does, whole and split by the shell. No output repeats
// any of it.
func TestSSHKeysPrivateArgument(t *testing.T) {
	_, private := testKeyPair(t)
	key := strings.TrimSpace(string(private))
	for _, cmd := range []string{"add", "rm"} {
		for name, args := range map[string][]string{
			"whole":            {key},
			"split":            strings.Fields(key),
			"after --":         {"--", key},
			"without its ends": {strings.Join(strings.Split(key, "\n")[1:3], "\n")},
			"in a flag":        {"--" + key},
		} {
			r := runCLIInput(t, "", append([]string{"ssh-keys", cmd}, args...)...)
			out := r.stdout + r.stderr
			if r.code != command.ExitCodeUsage || !strings.Contains(out, "the arguments hold a private key") {
				t.Errorf("%s, %s = %+v", cmd, name, r)
			}
			for _, part := range append(strings.Split(key, "\n"), "BEGIN") {
				if strings.Contains(out, part) {
					t.Errorf("%s, %s: the output repeats %q: %q", cmd, name, part, out)
				}
			}
		}
	}
}

// TestSSHKeysAddTyped: a person at a terminal is told what to do, and the
// comment that is printed fits the server's limit for a name.
func TestSSHKeysAddTyped(t *testing.T) {
	e := newLoginEnv(t)
	path, key := testKeyFile(t)
	f := newFakeKeysServer(t)
	f.set(key)
	stdin, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = stdin.Close() }()
	old := os.Stdin
	os.Stdin = stdin
	defer func() { os.Stdin = old }()
	token := filepath.Join(e.tmp, "token")
	if err := os.WriteFile(token, []byte(testToken(1)), 0o600); err != nil {
		t.Fatal(err)
	}
	ui := cli.NewMockUi()
	meta := command.NewMeta(t.Context(), "tidepool", "dev")
	meta.Ui = ui
	c := &SSHKeysAddCommand{sshKeysCommand: sshKeysCommand{apiCommand: apiCommand{Meta: *meta}}, stdinTerminal: func() bool { return true }}
	if code := c.Run([]string{"-", "--server", f.URL, "--token-file", token}); code != 0 || !strings.Contains(ui.OutputWriter.String()+ui.ErrorWriter.String(), "Paste the public key, then press Ctrl-D") {
		t.Errorf("add - = %d %q %q", code, ui.OutputWriter, ui.ErrorWriter)
	}

	// A comment longer than the server takes.
	if err := os.WriteFile(path, []byte(key.PublicKey+" "+strings.Repeat("é", auth.MaxKeyName+1)), 0o600); err != nil {
		t.Fatal(err)
	}
	f.reply = []func(http.ResponseWriter){answer(http.StatusOK, `{"items":[]}`)}
	code, out := e.tick(e.keysRun(t.Context(), f, "add", path), sshKeysPoll)
	if code != 0 || !strings.Contains(out, " "+strings.Repeat("é", auth.MaxKeyName)+"\n") {
		t.Errorf("add with a long comment = %d %q", code, out)
	}
}
