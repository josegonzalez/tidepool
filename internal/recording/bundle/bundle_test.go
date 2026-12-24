package bundle

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

var created = time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)

func newSigner(t *testing.T) ssh.Signer {
	t.Helper()
	_, k, _ := ed25519.GenerateKey(rand.Reader)
	s, err := ssh.NewSignerFromSigner(k)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

const audit = `{"action":"session.start"}` + "\n"

const cast = "{\"version\":2,\"width\":80,\"height\":24}\n[0.5, \"o\", \"hello\"]\n"

func input(s ssh.Signer) Input {
	sum := sha256.Sum256([]byte(cast))
	return Input{Signer: s, RecordingID: "r1", SessionID: "s1", Installation: "https://tidepool.example.com", CreatedAt: created,
		Session: []byte(`{"id":"s1"}` + "\n"), Audit: strings.NewReader(audit), AuditSize: int64(len(audit)), Cast: strings.NewReader(cast),
		CastSize: int64(len(cast)), CastSHA256: hex.EncodeToString(sum[:])}
}

func write(t *testing.T, in Input) ([]byte, string) {
	t.Helper()
	var b bytes.Buffer
	sum, err := Write(&b, in)
	if err != nil {
		t.Fatal(err)
	}
	return b.Bytes(), sum
}

// entries reads a bundle's files in order.
func entries(t *testing.T, data []byte) ([]string, map[string][]byte) {
	t.Helper()
	gz, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	tr := tar.NewReader(gz)
	var names []string
	files := map[string][]byte{}
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return names, files
		}
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(tr)
		names = append(names, h.Name)
		files[h.Name] = b
	}
}

type entry struct {
	name string
	data []byte
	kind byte
}

// pack writes entries as a gzipped tar.
func pack(t *testing.T, list []entry) []byte {
	t.Helper()
	var b bytes.Buffer
	gz := gzip.NewWriter(&b)
	tw := tar.NewWriter(gz)
	for _, e := range list {
		kind := e.kind
		if kind == 0 {
			kind = tar.TypeReg
		}
		if err := tw.WriteHeader(&tar.Header{Name: e.name, Size: int64(len(e.data)), Mode: 0o644, Typeflag: kind}); err != nil {
			t.Fatal(err)
		}
		_, _ = tw.Write(e.data)
	}
	_ = tw.Close()
	_ = gz.Close()
	return b.Bytes()
}

func TestWriteAndVerify(t *testing.T) {
	t.Parallel()
	s := newSigner(t)
	data, sum := write(t, input(s))
	names, files := entries(t, data)
	if strings.Join(names, ",") != "session.json,audit.jsonl,recording.cast,manifest.json,manifest.sig" {
		t.Fatalf("entries = %v", names)
	}
	if got := sha256.Sum256(files[ManifestName]); hex.EncodeToString(got[:]) != sum {
		t.Errorf("Write returned %s, not the manifest's SHA-256", sum)
	}
	if string(files[CastName]) != cast {
		t.Errorf("cast = %q", files[CastName])
	}
	v, err := Verify(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	m := v.Manifest
	if m.RecordingID != "r1" || m.SessionID != "s1" || !m.CreatedAt.Equal(created) || m.Installation != "https://tidepool.example.com" ||
		len(m.Files) != 3 || m.Signer.Fingerprint != ssh.FingerprintSHA256(s.PublicKey()) {
		t.Errorf("manifest = %+v", m)
	}
	if !bytes.Equal(v.Key.Marshal(), s.PublicKey().Marshal()) {
		t.Error("Verify returned another key")
	}
}

// TestSSHKeygenVerifies checks the manifest's signature with OpenSSH's
// own verifier, when the machine has ssh-keygen.
func TestSSHKeygenVerifies(t *testing.T) {
	t.Parallel()
	keygen, err := exec.LookPath("ssh-keygen")
	if err != nil {
		t.Skip("no ssh-keygen")
	}
	s := newSigner(t)
	data, _ := write(t, input(s))
	_, files := entries(t, data)
	dir := t.TempDir()
	signers := filepath.Join(dir, "allowed_signers")
	sig := filepath.Join(dir, "manifest.sig")
	if err := os.WriteFile(signers, []byte("tidepool "+SignerOf(s.PublicKey()).PublicKey+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sig, files[SigName], 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(keygen, "-Y", "verify", "-f", signers, "-I", "tidepool", "-n", Namespace, "-s", sig)
	cmd.Stdin = bytes.NewReader(files[ManifestName])
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("ssh-keygen -Y verify: %v\n%s", err, out)
	}
	// And a signature ssh-keygen made verifies here.
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	keyFile := filepath.Join(dir, "id")
	if err := os.WriteFile(keyFile, pemEncode(block.Type, block.Bytes), 0o600); err != nil {
		t.Fatal(err)
	}
	msg := filepath.Join(dir, "msg")
	if err := os.WriteFile(msg, []byte("a message\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(keygen, "-Y", "sign", "-f", keyFile, "-n", Namespace, msg).CombinedOutput(); err != nil {
		t.Fatalf("ssh-keygen -Y sign: %v\n%s", err, out)
	}
	theirs, err := os.ReadFile(msg + ".sig")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifySSH(theirs, Namespace, []byte("a message\n")); err != nil {
		t.Errorf("ssh-keygen's signature: %v", err)
	}
}

func pemEncode(kind string, der []byte) []byte {
	enc := base64.StdEncoding.EncodeToString(der)
	var b strings.Builder
	b.WriteString("-----BEGIN " + kind + "-----\n")
	for len(enc) > 70 {
		b.WriteString(enc[:70] + "\n")
		enc = enc[70:]
	}
	b.WriteString(enc + "\n-----END " + kind + "-----\n")
	return []byte(b.String())
}

func TestWriteRefusesAMismatch(t *testing.T) {
	t.Parallel()
	s := newSigner(t)
	for name, change := range map[string]func(*Input){
		"hash":  func(in *Input) { in.CastSHA256 = strings.Repeat("0", 64) },
		"short": func(in *Input) { in.CastSize++ },
		"audit": func(in *Input) { in.AuditSHA256 = strings.Repeat("0", 64) },
	} {
		in := input(s)
		change(&in)
		var b bytes.Buffer
		if _, err := Write(&b, in); !errors.Is(err, ErrMismatch) {
			t.Errorf("%s: Write = %v", name, err)
		}
		// What was written has no manifest, so it doesn't verify.
		if _, err := Verify(&b); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: Verify of what was written = %v", name, err)
		}
	}
	// Without a stored hash, any content of the size goes.
	in := input(s)
	in.CastSHA256 = ""
	write(t, in)
	// An RSA key can't sign.
	k, _ := rsa.GenerateKey(rand.Reader, 1024)
	rs, _ := ssh.NewSignerFromSigner(k)
	in = input(rs)
	if _, err := Write(io.Discard, in); err == nil || !strings.Contains(err.Error(), "Ed25519") {
		t.Errorf("an RSA signer = %v", err)
	}
}

type failWriter struct{ after int }

func (f *failWriter) Write(p []byte) (int, error) {
	if f.after <= 0 {
		return 0, errors.New("broken")
	}
	f.after -= len(p)
	return len(p), nil
}

func TestWriteFailures(t *testing.T) {
	t.Parallel()
	s := newSigner(t)
	for _, after := range []int{0, 10, 200, 400, 600, 1000, 1500} {
		in := input(s)
		in.Session = bytes.Repeat([]byte("x"), 100<<10)
		in.Audit, in.AuditSize = bytes.NewReader(bytes.Repeat([]byte("y"), 100<<10)), 100<<10
		_, _ = Write(&failWriter{after: after}, in)
	}
	in := input(s)
	in.Cast = io.MultiReader(strings.NewReader("{"), errReader{})
	if _, err := Write(io.Discard, in); err == nil {
		t.Error("a failing recording read succeeded")
	}
}

type errReader struct{}

func (errReader) Read([]byte) (int, error) { return 0, errors.New("broken") }

func TestVerifyRefuses(t *testing.T) {
	t.Parallel()
	s := newSigner(t)
	data, _ := write(t, input(s))
	names, files := entries(t, data)
	rebuild := func(change func(name string, data []byte) []entry) []byte {
		var list []entry
		for _, n := range names {
			list = append(list, change(n, files[n])...)
		}
		return pack(t, list)
	}
	other := newSigner(t)
	resigned := func(m Manifest) entry {
		b, _ := json.Marshal(m)
		return entry{name: ManifestName, data: b}
	}
	var m Manifest
	_ = json.Unmarshal(files[ManifestName], &m)
	cases := map[string][]byte{
		"not gzip": []byte("hello"),
		"not tar":  gzBytes([]byte(strings.Repeat("junk", 200))),
		"changed cast": rebuild(func(n string, d []byte) []entry {
			if n == CastName {
				d = bytes.Replace(d, []byte("hello"), []byte("HELLO"), 1)
			}
			return []entry{{name: n, data: d}}
		}),
		"missing audit": rebuild(func(n string, d []byte) []entry {
			if n == AuditName {
				return nil
			}
			return []entry{{name: n, data: d}}
		}),
		"extra file": rebuild(func(n string, d []byte) []entry {
			return []entry{{name: n, data: d}, {name: n + ".extra", data: []byte("x")}}
		}),
		"many files": rebuild(func(n string, d []byte) []entry {
			out := []entry{{name: n, data: d}}
			for i := range 20 {
				out = append(out, entry{name: fmt.Sprintf("%s.%d", n, i), data: d})
			}
			return out
		}),
		"long name": rebuild(func(n string, d []byte) []entry {
			return []entry{{name: n, data: d}, {name: strings.Repeat("x", 300), data: d}}
		}),
		"twice": rebuild(func(n string, d []byte) []entry {
			return []entry{{name: n, data: d}, {name: n, data: d}}
		}),
		"directory": rebuild(func(n string, d []byte) []entry {
			if n == AuditName {
				return []entry{{name: n, kind: tar.TypeDir}}
			}
			return []entry{{name: n, data: d}}
		}),
		"no signature": rebuild(func(n string, d []byte) []entry {
			if n == SigName {
				return nil
			}
			return []entry{{name: n, data: d}}
		}),
		"changed manifest": rebuild(func(n string, d []byte) []entry {
			if n == ManifestName {
				d = bytes.Replace(d, []byte(`"r1"`), []byte(`"r2"`), 1)
			}
			return []entry{{name: n, data: d}}
		}),
	}
	// A manifest signed properly but naming another key, a manifest of
	// another format, and one that isn't JSON.
	for name, mm := range map[string]func(Manifest) Manifest{
		"other signer": func(m Manifest) Manifest { m.Signer = SignerOf(other.PublicKey()); return m },
		"format":       func(m Manifest) Manifest { m.Format = 2; return m },
	} {
		e := resigned(mm(m))
		sig, _ := SignSSH(s, Namespace, e.data)
		cases[name] = rebuild(func(n string, d []byte) []entry {
			switch n {
			case ManifestName:
				return []entry{e}
			case SigName:
				return []entry{{name: n, data: sig}}
			}
			return []entry{{name: n, data: d}}
		})
	}
	junk := []byte("not json")
	junkSig, _ := SignSSH(s, Namespace, junk)
	cases["manifest not json"] = rebuild(func(n string, d []byte) []entry {
		switch n {
		case ManifestName:
			return []entry{{name: n, data: junk}}
		case SigName:
			return []entry{{name: n, data: junkSig}}
		}
		return []entry{{name: n, data: d}}
	})
	for name, data := range cases {
		_, err := Verify(bytes.NewReader(data))
		if !errors.Is(err, ErrInvalid) && !errors.Is(err, ErrSignature) {
			t.Errorf("%s: Verify = %v", name, err)
		}
	}
}

func gzBytes(b []byte) []byte {
	var out bytes.Buffer
	gz := gzip.NewWriter(&out)
	_, _ = gz.Write(b)
	_ = gz.Close()
	return out.Bytes()
}

func TestVerifySSHRefuses(t *testing.T) {
	t.Parallel()
	s := newSigner(t)
	msg := []byte("manifest")
	sig, err := SignSSH(s, Namespace, msg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifySSH(sig, "other", msg); err == nil || !strings.Contains(err.Error(), "was made for") {
		t.Errorf("another namespace = %v", err)
	}
	if _, err := VerifySSH(sig, Namespace, []byte("changed")); !errors.Is(err, ErrSignature) {
		t.Errorf("a changed message = %v", err)
	}
	blob := func(env envelope, magic string) []byte {
		enc := base64.StdEncoding.EncodeToString(append([]byte(magic), ssh.Marshal(env)...))
		return []byte(armorBegin + "\n" + enc + "\n" + armorEnd + "\n")
	}
	good := envelope{Version: 1, PublicKey: s.PublicKey().Marshal(), Namespace: Namespace, HashAlg: "sha512",
		Signature: ssh.Marshal(&ssh.Signature{Format: "ssh-ed25519", Blob: make([]byte, 64)})}
	for name, armored := range map[string][]byte{
		"no armor":   []byte("hello"),
		"not base64": []byte(armorBegin + "\n!!!\n" + armorEnd),
		"bad magic":  blob(good, "NOTSIG"),
		"version":    blob(func() envelope { e := good; e.Version = 2; return e }(), sigMagic),
		"short":      []byte(armorBegin + "\n" + base64.StdEncoding.EncodeToString([]byte(sigMagic+"x")) + "\n" + armorEnd),
		"bad key":    blob(func() envelope { e := good; e.PublicKey = []byte("x"); return e }(), sigMagic),
		"bad sig":    blob(func() envelope { e := good; e.Signature = []byte("x"); return e }(), sigMagic),
		"sha256":     blob(func() envelope { e := good; e.HashAlg = "sha256"; return e }(), sigMagic),
		"wrong sig":  blob(good, sigMagic),
	} {
		if _, err := VerifySSH(armored, Namespace, msg); !errors.Is(err, ErrSignature) {
			t.Errorf("%s: VerifySSH = %v", name, err)
		}
	}
}

// brokenSigner fails to sign.
type brokenSigner struct{ ssh.Signer }

func (brokenSigner) Sign(io.Reader, []byte) (*ssh.Signature, error) { return nil, errors.New("broken") }

func TestSignFails(t *testing.T) {
	t.Parallel()
	if _, err := SignSSH(brokenSigner{newSigner(t)}, Namespace, nil); err == nil {
		t.Error("a broken signer signed")
	}
	if _, err := Write(io.Discard, input(brokenSigner{newSigner(t)})); err == nil {
		t.Error("Write with a broken signer succeeded")
	}
}
