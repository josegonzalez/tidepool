package commands

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/cli-skeleton/command"

	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/logtest"
)

// TestServerAndAgentTunnel runs `tidepool server` and `tidepool agent`
// together: the agent joins with the token in its file and opens its
// tunnel on the agent listener. The agent is of another version, so it
// downloads the server's binary from the folder
// TIDEPOOL_AGENT_BINARIES_DIR names and execs it (§7.6.4).
func TestServerAndAgentTunnel(t *testing.T) {
	t.Parallel()
	st := newServerTest(t, "server:\n  http_listen: \":8181\"\n  metrics_listen: \"off\"\n  agent_listen: \"127.0.0.1:8443\"\n")
	bins := t.TempDir()
	served := filepath.Join(bins, "linux", runtime.GOARCH, "tidepool")
	_ = os.MkdirAll(filepath.Dir(served), 0o755)
	_ = os.WriteFile(served, []byte("1.2.3"), 0o600)
	st.cmd.lookupEnv = func(k string) (string, bool) {
		if k == "TIDEPOOL_AGENT_BINARIES_DIR" {
			return bins, true
		}
		return "", false
	}
	token := "tpj_" + strings.Repeat("cd", 32)
	sum := sha256.Sum256([]byte(token))
	now := st.cmd.clock.Now().UTC()
	st.exec(`INSERT INTO join_tokens (id, token_hash, kind, target_id, created_by, created_at, expires_at)
		VALUES ('T1', '` + hex.EncodeToString(sum[:]) + `', 'vm', 'vm1', 'system', '` + now.Format("2006-01-02 15:04:05") +
		`', '` + now.Add(15*time.Minute).Format("2006-01-02 15:04:05") + `')`)

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- st.cmd.run(ctx) }()
	st.nextListen(done)
	st.nextListen(done)
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()

	// User-data carries the CA's certificate and the token.
	b, err := os.ReadFile(filepath.Join(st.dir, "data", "keys", "tls-ca.key"))
	if err != nil {
		t.Fatal(err)
	}
	var caPEM []byte
	for rest := b; ; {
		var blk *pem.Block
		if blk, rest = pem.Decode(rest); blk == nil {
			break
		}
		if blk.Type == "CERTIFICATE" {
			caPEM = pem.EncodeToMemory(blk)
		}
	}
	dir := t.TempDir()
	caFile, tokenFile := filepath.Join(dir, "ca.pem"), filepath.Join(dir, "join-token")
	_ = os.WriteFile(caFile, caPEM, 0o600)
	_ = os.WriteFile(tokenFile, []byte(token+"\n"), 0o600)

	agentAddr := st.addr("127.0.0.1:8443")
	agentLogs := &logtest.Buffer{}
	exe := filepath.Join(t.TempDir(), "tidepool")
	_ = os.WriteFile(exe, []byte("1.0.0"), 0o600)
	execed := make(chan string, 1)
	ac := &AgentCommand{Meta: *command.NewMeta(t.Context(), "tidepool", "1.0.0"),
		url: "https://localhost:8443", caFile: caFile, tokenFile: tokenFile, stateDir: filepath.Join(dir, "state"),
		stdout: agentLogs, clock: st.cmd.clock,
		executable: func() (string, error) { return exe, nil },
		runVersion: func(_ context.Context, path string) (string, error) {
			b, err := os.ReadFile(path)
			return string(b), err
		},
		exec: func(path string, _, _ []string) error {
			b, _ := os.ReadFile(path)
			select {
			case execed <- string(b):
			default:
			}
			return errors.New("not in a test")
		},
		dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, agentAddr)
		}}
	actx, acancel := context.WithCancel(t.Context())
	adone := make(chan error, 1)
	go func() { adone <- ac.run(actx) }()
	deadline := time.Now().Add(10 * time.Second)
	for !strings.Contains(st.logs.String(), "tunnel: open") && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	select {
	case b := <-execed:
		if b != "1.2.3" {
			t.Errorf("the agent execed %q", b)
		}
	case <-time.After(10 * time.Second):
		t.Errorf("the agent didn't upgrade; agent logs:\n%s", agentLogs.String())
	}
	// Cloud-init downloads the same binary from the main listener,
	// without credentials.
	if r := st.get("http://" + st.addr(":8181") + "/agent/download?arch=" + runtime.GOARCH); r.StatusCode != 200 || string(r.Body) != "1.2.3" {
		t.Errorf("GET /agent/download = %d %q", r.StatusCode, r.Body)
	}
	acancel()
	if err := <-adone; err != nil {
		t.Errorf("agent = %v", err)
	}
	if !strings.Contains(st.logs.String(), "tunnel: open") {
		t.Errorf("the tunnel didn't open; agent logs:\n%s", agentLogs.String())
	}
	if !strings.Contains(st.logs.String(), `"version":"1.0.0"`) {
		t.Error("the agent's hello wasn't logged")
	}
}

func TestAgentCommandChecks(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	ca := filepath.Join(dir, "ca.pem")
	_ = os.WriteFile(ca, []byte("not a certificate"), 0o600)
	for _, c := range []struct {
		name string
		cmd  AgentCommand
		want string
	}{
		{"no url", AgentCommand{caFile: ca}, "needs --agent-url"},
		{"no ca file", AgentCommand{url: "https://x", caFile: filepath.Join(dir, "missing")}, "reading the CA"},
		{"bad ca", AgentCommand{url: "https://x", caFile: ca, stateDir: dir}, "no PEM"},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			cmd := c.cmd
			cmd.Meta = *command.NewMeta(t.Context(), "tidepool", "dev")
			cmd.stdout = &logtest.Buffer{}
			cmd.clock = clock.NewFake(time.Now())
			if err := cmd.run(t.Context()); err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("run = %v", err)
			}
		})
	}
	// An agent that can't find its binary runs without upgrades.
	cmd0 := AgentCommand{Meta: *command.NewMeta(t.Context(), "tidepool", "dev"), url: "https://x", caFile: ca, stateDir: dir,
		stdout: &logtest.Buffer{}, executable: func() (string, error) { return "", errors.New("gone") }}
	if err := cmd0.run(t.Context()); err == nil || !strings.Contains(cmd0.stdout.(*logtest.Buffer).String(), "won't upgrade itself") {
		t.Errorf("run = %v", err)
	}
	if p, err := executable(); err != nil || p == "" {
		t.Errorf("executable = %q, %v", p, err)
	}
	// The real stdout when none is set.
	cmd := AgentCommand{Meta: *command.NewMeta(t.Context(), "tidepool", "dev")}
	if err := cmd.run(t.Context()); err == nil {
		t.Error("run without flags succeeded")
	}
	_ = cmd.AutocompleteArgs()
	if cmd.Synopsis() == "" || !strings.Contains(cmd.Help(), "TIDEPOOL_AGENT_URL") || len(cmd.Arguments()) != 0 ||
		cmd.AutocompleteFlags()["--state-dir"] == nil {
		t.Error("the command's text is incomplete")
	}
}

func TestAgentCommandRunsUntilCanceled(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	ca := filepath.Join(dir, "ca.pem")
	// Any certificate will do; the agent never reaches a server.
	_ = os.WriteFile(ca, []byte(testCertPEM(t)), 0o600)
	cmd := AgentCommand{Meta: *command.NewMeta(t.Context(), "tidepool", "dev"), url: "https://127.0.0.1:1", caFile: ca,
		stateDir: dir, stdout: &logtest.Buffer{}, clock: clock.NewFake(time.Now())}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := cmd.run(ctx); err != nil {
		t.Errorf("run = %v", err)
	}
	if code := (&AgentCommand{Meta: *command.NewMeta(ctx, "tidepool", "dev"), stdout: &logtest.Buffer{}}).Run([]string{"--quiet"}); code == 0 {
		t.Error("Run without flags succeeded")
	}
}

func TestAgentJoinTokenFile(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	c := &AgentCommand{}
	if tok, err := c.joinToken(); tok != "" || err != nil {
		t.Errorf("no file = %q, %v", tok, err)
	}
	c.tokenFile = filepath.Join(dir, "missing")
	if tok, err := c.joinToken(); tok != "" || err != nil {
		t.Errorf("missing = %q, %v", tok, err)
	}
	c.tokenFile = dir
	if _, err := c.joinToken(); err == nil {
		t.Error("a directory read as a token")
	}
	c.tokenFile = filepath.Join(dir, "t")
	_ = os.WriteFile(c.tokenFile, []byte(" tpj_x \n"), 0o600)
	if tok, _ := c.joinToken(); tok != "tpj_x" {
		t.Errorf("token = %q", tok)
	}
}

// testCertPEM is a self-signed certificate, PEM.
func testCertPEM(t *testing.T) string {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, k.Public(), k)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}
