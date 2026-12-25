package commands

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/josegonzalez/tidepool/internal/api/gen"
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

	other, _ := testKeyPair(t)
	for name, tc := range map[string]struct{ in, want string }{
		"empty":     {" \n", "holds no key"},
		"two keys":  {line + "\n" + other, "a single SSH public key"},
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
	utf16 := []byte{0xff, 0xfe}
	for _, b := range openssh {
		utf16 = append(utf16, b, 0)
	}
	for name, in := range map[string][]byte{
		"OpenSSH":               openssh,
		"OpenSSH in UTF-16":     utf16,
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
	if _, err := findSSHKey(keys, "phone"); !strings.Contains(err.Error(), "b2  SHA256:BBB") || !strings.Contains(err.Error(), "c3  SHA256:CCC") {
		t.Errorf("an ambiguous name doesn't list its keys: %v", err)
	}
}
