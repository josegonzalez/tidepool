package commands

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/api/apitest"
	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/clock"
)

// TestServerAgentJoin joins an agent through the real agent listener:
// TLS with the TLS CA's certificate, a join token, and the certificate
// it gets back.
func TestServerAgentJoin(t *testing.T) {
	t.Parallel()
	st := newServerTest(t, "server:\n  http_listen: \":8181\"\n  metrics_listen: \"off\"\n  agent_listen: \"127.0.0.1:8443\"\n")
	token := "tpj_" + strings.Repeat("ab", 32)
	sum := sha256.Sum256([]byte(token))
	now := st.cmd.clock.Now().UTC()
	st.exec(`INSERT INTO join_tokens (id, token_hash, kind, target_id, created_by, created_at, expires_at)
		VALUES ('T1', '` + hex.EncodeToString(sum[:]) + `', 'vm', 'vm1', 'system', '` + now.Format("2006-01-02 15:04:05") +
		`', '` + now.Add(15*time.Minute).Format("2006-01-02 15:04:05") + `')`)

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- st.cmd.run(ctx) }()
	st.nextListen(done)
	if addr := st.nextListen(done); addr != "127.0.0.1:8443" {
		t.Fatalf("listened on %q second", addr)
	}
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()

	// The agent trusts the CA user-data carries, here read from its file.
	b, err := os.ReadFile(filepath.Join(st.dir, "data", "keys", "tls-ca.key"))
	if err != nil {
		t.Fatal(err)
	}
	var ca *x509.Certificate
	for rest := b; ; {
		var blk *pem.Block
		if blk, rest = pem.Decode(rest); blk == nil {
			break
		}
		if blk.Type == "CERTIFICATE" {
			ca, _ = x509.ParseCertificate(blk.Bytes)
		}
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	fake := st.cmd.clock.(*clock.Fake)
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS13,
		ServerName: "localhost", Time: fake.Now}}}

	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, k)
	body, _ := json.Marshal(map[string]string{"token": token,
		"csr": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))})
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, "https://"+st.addr("127.0.0.1:8443")+"/agent/join", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	resp := apitest.New(t).Send(t, client, req)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("join = %d %s", resp.StatusCode, resp.Body)
	}
	var c gen.AgentCertificate
	resp.JSON(t, &c)
	if c.Agent.Id != "vm1" {
		t.Errorf("agent = %+v", c.Agent)
	}

	// The agent routes aren't on the main listener.
	r := st.get("http://" + st.addr(":8181") + "/healthz")
	if r.StatusCode != http.StatusOK {
		t.Errorf("healthz = %d", r.StatusCode)
	}
	plain, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, "http://"+st.addr(":8181")+"/agent/join", bytes.NewReader(body))
	plain.Header.Set("Content-Type", "application/json")
	pr, err := http.DefaultClient.Do(plain)
	if err != nil {
		t.Fatal(err)
	}
	_ = pr.Body.Close()
	if pr.StatusCode == http.StatusOK {
		t.Error("the main listener served /agent/join")
	}
}
