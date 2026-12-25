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
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/api/apitest"
	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/gateway"
	"github.com/josegonzalez/tidepool/internal/hosts"
	"github.com/josegonzalez/tidepool/internal/pki"
	"github.com/josegonzalez/tidepool/internal/store/storetest"
	"github.com/josegonzalez/tidepool/internal/tunnel"
)

// TestServerAgentJoin joins an agent through the real agent listener:
// TLS with the TLS CA's certificate, a join token, and the certificate
// it gets back.
func TestServerAgentJoin(t *testing.T) {
	t.Parallel()
	st := newServerTest(t, "server:\n  public_url: \"http://localhost:8181\"\n  http_listen: \":8181\"\n  metrics_listen: \"off\"\n  agent_listen: \"127.0.0.1:8443\"\n")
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
	client := newClient(&tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS13, ServerName: "localhost", Time: fake.Now})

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
	pr, err := newClient(nil).Do(plain)
	if err != nil {
		t.Fatal(err)
	}
	_ = pr.Body.Close()
	if pr.StatusCode == http.StatusOK {
		t.Error("the main listener served /agent/join")
	}

	// The OIDC issuer is public_url, warned about for being http, and
	// the identity-token route is on the agent listener, where it knows
	// no server until #39.
	var d gen.OIDCDiscovery
	r = st.get("http://" + st.addr(":8181") + "/.well-known/openid-configuration")
	r.JSON(t, &d)
	if r.StatusCode != http.StatusOK || d.Issuer != "http://localhost:8181" {
		t.Errorf("discovery = %d %+v", r.StatusCode, d)
	}
	if !strings.Contains(st.logs.String(), "accept identity tokens only from an https issuer") {
		t.Error("no warning about an http issuer")
	}
	b2, _ := pem.Decode([]byte(c.Certificate))
	agent := newClient(&tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS13,
		ServerName: "localhost", Time: fake.Now, Certificates: []tls.Certificate{{Certificate: [][]byte{b2.Bytes}, PrivateKey: k}}})
	req, _ = http.NewRequestWithContext(t.Context(), http.MethodPost, "https://"+st.addr("127.0.0.1:8443")+"/agent/identity-token",
		strings.NewReader(`{"store": "vault"}`))
	req.Header.Set("Content-Type", "application/json")
	resp = apitest.New(t).Send(t, agent, req)
	var e gen.Error
	resp.JSON(t, &e)
	if resp.StatusCode != http.StatusNotFound || e.Error.Code != "unknown_server" {
		t.Errorf("identity-token = %d %s", resp.StatusCode, resp.Body)
	}
}

// openedStore records whose accounts are looked at.
type openedStore struct {
	gateway.GuestStore
	looked chan string
}

func (s openedStore) Guests(_ context.Context, id, _ string, _ bool) ([]auth.Guest, error) {
	s.looked <- id
	return nil, nil
}

// A tunnel's opening is told to the accounts of its kind, a registered
// host's too.
func TestAgentOpenedChecksAccounts(t *testing.T) {
	t.Parallel()
	st := storetest.New(t)
	servers, registered := openedStore{looked: make(chan string, 2)}, openedStore{looked: make(chan string, 2)}
	guests := gateway.NewGuestAccounts(gateway.GuestOptions{Store: servers})
	hostAccounts := gateway.NewGuestAccounts(gateway.GuestOptions{Store: registered})
	var next []string
	opened := agentOpened(hosts.New(hosts.Options{Store: st, Clock: clock.New()}),
		func(_ context.Context, a pki.Identity, _ tunnel.Hello) { next = append(next, a.ID) }, guests, hostAccounts, slog.New(slog.DiscardHandler))
	opened(t.Context(), pki.Identity{Kind: pki.KindVM, ID: "vm1"}, tunnel.Hello{})
	opened(t.Context(), pki.Identity{Kind: pki.KindHost, ID: "h1"}, tunnel.Hello{})
	guests.Wait()
	hostAccounts.Wait()
	close(servers.looked)
	close(registered.looked)
	if vm, h := <-servers.looked, <-registered.looked; vm != "vm1" || h != "h1" || len(servers.looked)+len(registered.looked) != 0 || !slices.Equal(next, []string{"vm1"}) {
		t.Errorf("looked at %q and %q, next %q", vm, h, next)
	}
}
