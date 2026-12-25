package commands

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/recording/bundle"
)

func exportSigner(t *testing.T) ssh.Signer {
	t.Helper()
	_, k, _ := ed25519.GenerateKey(rand.Reader)
	s, err := ssh.NewSignerFromSigner(k)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func testBundle(t *testing.T, s ssh.Signer) []byte {
	t.Helper()
	const cast = "{\"version\":2}\n"
	var b bytes.Buffer
	if _, err := bundle.Write(&b, bundle.Input{Signer: s, RecordingID: "r1", SessionID: "s1", CreatedAt: time.Now(),
		Session: []byte("{}\n"), Audit: nil, Cast: strings.NewReader(cast), CastSize: int64(len(cast))}); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// TestRecordingsExportCLI downloads and verifies bundles. It sets the
// environment and swaps stdout, so it isn't parallel.
func TestRecordingsExportCLI(t *testing.T) {
	signer, other := exportSigner(t), exportSigner(t)
	good, foreign := testBundle(t, signer), testBundle(t, other)
	hs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/recordings/r1/export":
			w.Header().Set("Content-Type", "application/gzip")
			_, _ = w.Write(good)
		case "/api/recordings/cut/export":
			w.Header().Set("Content-Type", "application/gzip")
			_, _ = w.Write(good[:len(good)/2])
		case "/api/recordings/export-key":
			w.Header().Set("Content-Type", "application/json")
			s := bundle.SignerOf(signer.PublicKey())
			_ = json.NewEncoder(w).Encode(gen.RecordingSigningKey{PublicKey: s.PublicKey, Fingerprint: s.Fingerprint,
				Namespace: bundle.Namespace})
		default:
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"code": "not_found", "message": "no recording"}})
		}
	}))
	t.Cleanup(hs.Close)
	dir := t.TempDir()
	token := filepath.Join(dir, "token")
	if err := os.WriteFile(token, []byte("bob"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TIDEPOOL_SERVER", hs.URL)
	t.Setenv("TIDEPOOL_TOKEN_FILE", token)
	t.Chdir(dir)
	fp := ssh.FingerprintSHA256(signer.PublicKey())

	if out := ok(t, "recordings", "export", "r1"); !strings.Contains(out, "to r1.tidepool-export.tar.gz, signed by "+fp) {
		t.Errorf("export = %q", out)
	}
	if out := ok(t, "recordings", "export", "r1", "-o", "b.tar.gz", "--json"); !strings.Contains(out, `"recording_id": "r1"`) {
		t.Errorf("export --json = %q", out)
	}
	if out := fail(t, "recordings", "export", "cut"); !strings.Contains(out, "isn't a valid bundle") {
		t.Errorf("a bundle cut short = %q", out)
	}
	if out := fail(t, "recordings", "export", "nope"); !strings.Contains(out, "no recording") {
		t.Errorf("a missing recording = %q", out)
	}
	if out := fail(t, "recordings", "export", "r1", "-o", filepath.Join(dir, "missing", "x")); !strings.Contains(out, "can't write") {
		t.Errorf("an unwritable file = %q", out)
	}

	// Verify against the server's key, and against --key.
	r := runCLI(t, "recordings", "verify", "r1.tidepool-export.tar.gz")
	if out := r.stdout + r.stderr; r.code != 0 || !strings.Contains(out, "is valid: recording r1 of session s1") ||
		!strings.Contains(out, "trusted by "+hs.URL) || !strings.Contains(out, "recording.cast") {
		t.Errorf("verify = %d %q", r.code, out)
	}
	pubFile := filepath.Join(dir, "tidepool.pub")
	line := "tidepool namespaces=\"" + bundle.Namespace + "\" " + bundle.SignerOf(signer.PublicKey()).PublicKey
	if err := os.WriteFile(pubFile, []byte("# allowed signers\n"+line+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if out := ok(t, "recordings", "verify", "r1.tidepool-export.tar.gz", "--signer", pubFile, "--json"); !strings.Contains(out, `"trusted_by": "--signer"`) {
		t.Errorf("verify --signer --json = %q", out)
	}
	if out := ok(t, "recordings", "verify", "r1.tidepool-export.tar.gz", "--signer", bundle.SignerOf(signer.PublicKey()).PublicKey); !strings.Contains(out, "is valid") {
		t.Errorf("verify --signer with the key = %q", out)
	}
	foreignFile := filepath.Join(dir, "foreign.tar.gz")
	if err := os.WriteFile(foreignFile, foreign, 0o600); err != nil {
		t.Fatal(err)
	}
	if out := fail(t, "recordings", "verify", foreignFile); !strings.Contains(out, "intact but signed by "+ssh.FingerprintSHA256(other.PublicKey())) {
		t.Errorf("a bundle of another key = %q", out)
	}
	if out := fail(t, "recordings", "verify", "r1.tidepool-export.tar.gz", "--signer", "not a key"); !strings.Contains(out, "holds no SSH public key") {
		t.Errorf("a bad --signer = %q", out)
	}
	if out := fail(t, "recordings", "verify", filepath.Join(dir, "absent")); !strings.Contains(out, "can't read the bundle") {
		t.Errorf("a missing file = %q", out)
	}
	if out := fail(t, "recordings", "verify", "r1.tidepool-export.tar.gz", "--server", hs.URL+"/nope"); !strings.Contains(out, "no recording") {
		t.Errorf("a server without the key = %q", out)
	}
}
