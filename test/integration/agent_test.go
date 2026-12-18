//go:build integration

package integration

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// checkAgentListener checks the agent listener of a running server: its
// TLS certificate is signed by the TLS CA in the keys directory, the key
// files are mode 0600, and an agent route without a client certificate
// is refused.
func checkAgentListener(t *testing.T, addr, keysDir string) {
	t.Helper()
	dir, err := os.Stat(keysDir)
	if err != nil {
		t.Fatal(err)
	}
	if !dir.IsDir() || dir.Mode().Perm() != 0o700 {
		t.Errorf("the keys directory's mode = %v", dir.Mode())
	}
	for _, name := range []string{"ssh-ca.key", "tls-ca.key", "oidc-signing.key"} {
		fi, err := os.Stat(filepath.Join(keysDir, name))
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Errorf("%s mode = %v", name, fi.Mode().Perm())
		}
	}
	b, err := os.ReadFile(filepath.Join(keysDir, "tls-ca.key"))
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	for rest := b; ; {
		var blk *pem.Block
		if blk, rest = pem.Decode(rest); blk == nil {
			break
		}
		if blk.Type == "CERTIFICATE" {
			c, err := x509.ParseCertificate(blk.Bytes)
			if err != nil {
				t.Fatal(err)
			}
			pool.AddCert(c)
		}
	}
	// Without public_url or agent_url the certificate names localhost.
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: "localhost",
		MinVersion: tls.VersionTLS13}}}
	resp, err := client.Post("https://"+addr+"/agent/renew", "application/json", strings.NewReader(`{"csr":""}`))
	if err != nil {
		t.Fatalf("POST /agent/renew: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusUnauthorized || !strings.Contains(string(body), "certificate_required") {
		t.Errorf("POST /agent/renew without a certificate = %d %s", resp.StatusCode, body)
	}
}
