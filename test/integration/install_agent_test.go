//go:build integration

package integration

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/agentbin"
	"github.com/josegonzalez/tidepool/internal/exectest"
	"github.com/josegonzalez/tidepool/internal/vms"
)

// testCA makes a CA key and its certificate, as PEM.
func testCA(t *testing.T) (*ecdsa.PrivateKey, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return key, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// TestInstallScript runs the user-data's install script (§7.4.2) with
// curl and openssl against binaries an https server serves: it installs
// and starts only a binary whose hash and signature check out.
func TestInstallScript(t *testing.T) {
	t.Parallel()
	for _, tool := range []string{"sh", "curl", "openssl"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("no %s: %v", tool, err)
		}
	}
	key, caPEM := testCA(t)
	otherKey, otherPEM := testCA(t)
	_, thirdPEM := testCA(t)
	binary := []byte("#!/bin/sh\necho agent\n")
	sum := sha256.Sum256(binary)
	sign := func(k *ecdsa.PrivateKey, arch string) string {
		d := sha256.Sum256(agentbin.Message(arch, "1.2.3", sum))
		sig, err := ecdsa.SignASN1(rand.Reader, k, d[:])
		if err != nil {
			t.Fatal(err)
		}
		return base64.StdEncoding.EncodeToString(sig)
	}
	serve := func(hash, signature string) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set(agentbin.HeaderBinaryVersion, "1.2.3")
			w.Header().Set(agentbin.HeaderSHA256, hash)
			w.Header().Set(agentbin.HeaderSignature, signature)
			_, _ = w.Write(binary)
		}
	}
	plain := httptest.NewServer(serve(hex.EncodeToString(sum[:]), sign(key, "arm64")))
	t.Cleanup(plain.Close)
	mux := http.NewServeMux()
	mux.Handle("/good/agent/download", serve(hex.EncodeToString(sum[:]), sign(key, "arm64")))
	mux.Handle("/bad-hash/agent/download", serve(strings.Repeat("0", 64), sign(key, "arm64")))
	mux.Handle("/bad-signature/agent/download", serve(hex.EncodeToString(sum[:]), sign(otherKey, "arm64")))
	mux.Handle("/other-arch/agent/download", serve(hex.EncodeToString(sum[:]), sign(key, "amd64")))
	mux.Handle("/no-version/agent/download", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(binary)
	}))
	mux.Handle("/to-http/agent/download", http.RedirectHandler(plain.URL+"/agent/download", http.StatusFound))
	// The first download is told to come back in a second, as a control
	// server with too many downloads at once answers.
	var busy atomic.Bool
	good := serve(hex.EncodeToString(sum[:]), sign(key, "arm64"))
	mux.Handle("/busy/agent/download", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if busy.CompareAndSwap(false, true) {
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		good(w, r)
	}))
	srv := httptest.NewTLSServer(mux)
	t.Cleanup(srv.Close)

	dir := t.TempDir()
	write := func(name string, data []byte, mode os.FileMode) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, data, mode); err != nil {
			t.Fatal(err)
		}
		return path
	}
	script := write("install-agent.sh", []byte(vms.InstallScript), 0o700)
	ca := write("ca.pem", caPEM, 0o644)
	// During a TLS CA rotation ca.pem holds two roots (§8.7.4): a binary
	// signed by either installs, and one signed by neither doesn't.
	caSecondSigns := write("ca-two.pem", append(append([]byte{}, otherPEM...), caPEM...), 0o644)
	caNoneSigns := write("ca-none.pem", append(append([]byte{}, otherPEM...), thirdPEM...), 0o644)
	trust := write("server.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o644)
	// systemctl records its calls instead of starting anything.
	bin := filepath.Join(dir, "bin")
	if err := os.Mkdir(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	exectest.Write(t, filepath.Join(bin, "systemctl"), "#!/bin/sh\necho \"$*\" >> \"$SYSTEMCTL_LOG\"\n")

	for _, tc := range []struct {
		name, url, want, ca string
	}{
		{"good", srv.URL + "/good/agent/download?arch=arm64", "", ""},
		{"busy at first", srv.URL + "/busy/agent/download?arch=arm64", "", ""},
		{"a bad hash", srv.URL + "/bad-hash/agent/download?arch=arm64", "SHA-256", ""},
		{"a bad signature", srv.URL + "/bad-signature/agent/download?arch=arm64", "signature", ""},
		{"another arch's signature", srv.URL + "/other-arch/agent/download?arch=arm64", "signature", ""},
		{"no version", srv.URL + "/no-version/agent/download?arch=arm64", "version", ""},
		{"a redirect to http", srv.URL + "/to-http/agent/download?arch=arm64", "Protocol", ""},
		{"an http URL", plain.URL + "/agent/download?arch=arm64", "Protocol", ""},
		{"two roots, the second signing", srv.URL + "/good/agent/download?arch=arm64", "", caSecondSigns},
		{"two roots, neither signing", srv.URL + "/good/agent/download?arch=arm64", "signature", caNoneSigns},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			out := t.TempDir()
			dest := filepath.Join(out, "tidepool")
			log := filepath.Join(out, "systemctl.log")
			caFile := ca
			if tc.ca != "" {
				caFile = tc.ca
			}
			cmd := exec.Command("sh", script, tc.url, "arm64", caFile, dest)
			cmd.Env = append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"),
				"CURL_CA_BUNDLE="+trust, "SYSTEMCTL_LOG="+log)
			var stderr bytes.Buffer
			cmd.Stderr = &stderr
			err := cmd.Run()
			got, readErr := os.ReadFile(dest)
			calls, _ := os.ReadFile(log)
			if tc.want == "" {
				info, statErr := os.Stat(dest)
				if err != nil || readErr != nil || !bytes.Equal(got, binary) || statErr != nil || info.Mode().Perm() != 0o755 {
					t.Fatalf("install = %v, %v; stderr:\n%s", err, readErr, stderr.String())
				}
				if string(calls) != "daemon-reload\nenable --now tidepool-agent.service\n" {
					t.Errorf("systemctl calls = %q", calls)
				}
				return
			}
			if err == nil || readErr == nil || len(calls) != 0 {
				t.Fatalf("installed: %v, binary %v, systemctl %q; stderr:\n%s", err, readErr, calls, stderr.String())
			}
			if !strings.Contains(stderr.String(), tc.want) {
				t.Errorf("stderr = %q, want %q", stderr.String(), tc.want)
			}
			// Nothing is left beside the binary's path.
			if left, _ := os.ReadDir(out); len(left) != 0 {
				t.Errorf("left behind: %v", left)
			}
		})
	}
}
