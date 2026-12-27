package commands

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/cli-skeleton/command"

	"github.com/josegonzalez/tidepool/internal/agent"
	"github.com/josegonzalez/tidepool/internal/agent/agenttest"
	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/logtest"
)

// hostAgentRules are the agent rules a registered host's certificate is
// for. Every other one is a server's.
var hostAgentRules = map[string]bool{"POST /agent/renew": true, "GET /agent/tunnel": true, "GET /agent/bootstrap": true, "GET /agent/binary": true,
	"POST /agent/host-names": true, "POST /agent/host-direct": true,
	"POST /agent/sessions": true, "POST /agent/sessions/{id}/end": true, "POST /agent/recordings/{session}": true}

// TestHostEnrolls runs `tidepool server` and `tidepool agent enroll`
// together: the host joins the inventory, its sshd trusts the SSH CA and
// nothing else changes on it, and its certificate is refused by every
// endpoint made for servers.
func TestHostEnrolls(t *testing.T) {
	t.Parallel()
	st := newServerTest(t, "server:\n  http_listen: \":8181\"\n  metrics_listen: \"off\"\n  agent_listen: \"127.0.0.1:8443\"\n")
	st.cmd.Meta = *command.NewMeta(t.Context(), "tidepool", "1.0.0")
	token := "tpj_" + strings.Repeat("ab", 32)
	sum := sha256.Sum256([]byte(token))
	now := st.cmd.clock.Now().UTC()
	at := now.Format("2006-01-02 15:04:05")
	st.exec(`INSERT INTO users (id, username, role, source, must_change_password, uid, gid, created_at)
		VALUES ('u1', 'root1', 'admin', 'builtin', 0, 10900, 10900, '` + at + `');
		INSERT INTO host_profiles (id, name, current_version, created_at, updated_at) VALUES ('p1', 'web', 1, '` + at + `', '` + at + `');
		INSERT INTO host_profile_versions (profile_id, version, spec, published_by, published_at) VALUES ('p1', 1, '{}', 'u1', '` + at + `');
		INSERT INTO join_tokens (id, token_hash, kind, profile_id, labels, created_by, created_at, expires_at)
		VALUES ('T1', '` + hex.EncodeToString(sum[:]) + `', 'host', 'p1', '{"env":"prod"}', 'u1', '` + at + `', '` +
		now.Add(15*time.Minute).Format("2006-01-02 15:04:05") + `')`)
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

	b, err := os.ReadFile(filepath.Join(st.dir, "data", "keys", "tls-ca.key"))
	if err != nil {
		t.Fatal(err)
	}
	var caPEM []byte
	for blk, rest := pem.Decode(b); blk != nil; blk, rest = pem.Decode(rest) {
		if blk.Type == "CERTIFICATE" {
			caPEM = pem.EncodeToMemory(blk)
		}
	}
	dir := t.TempDir()
	caFile, state := filepath.Join(dir, "ca.pem"), filepath.Join(dir, "state")
	_ = os.WriteFile(caFile, caPEM, 0o600)
	agentAddr := st.addr("127.0.0.1:8443")
	dial := func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, agentAddr)
	}
	m := agenttest.New(t)
	logs := &logtest.Buffer{}
	ac := &AgentEnrollCommand{AgentCommand: AgentCommand{Meta: *command.NewMeta(t.Context(), "tidepool", "1.0.0"),
		url: "https://localhost:8443", caFile: caFile, tokenFile: "-", stateDir: state, stdout: logs, clock: st.cmd.clock, dial: dial,
		executable: func() (string, error) { return "", errors.New("no upgrades") },
		system:     agent.HostSystem{Root: m.Root, Command: m.Run, Kill: m.Kill}},
		stdin: strings.NewReader(token + "\n"), hostname: func() (string, error) { return "web1", nil }, root: func() bool { return true }}
	actx, acancel := context.WithCancel(t.Context())
	adone := make(chan error, 1)
	go func() { adone <- ac.enrollAndRun(actx) }()
	defer func() {
		acancel()
		if err := <-adone; err != nil {
			t.Errorf("agent enroll = %v", err)
		}
	}()

	db, err := sql.Open("sqlite", filepath.Join(st.dir, "data", databaseFile))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	var name, mode, version string
	deadline := time.Now().Add(15 * time.Second)
	for (version == "" || !strings.Contains(logs.String(), "sshd trusts the SSH CA")) && time.Now().Before(deadline) {
		_ = db.QueryRow(`SELECT name, mode, coalesce(agent_version, '') FROM hosts WHERE agent_last_seen_at IS NOT NULL`).Scan(&name, &mode, &version)
		time.Sleep(10 * time.Millisecond)
	}
	if name != "web1" || mode != "agent" || version != "1.0.0" {
		t.Fatalf("host = %q %q %q; agent logs:\n%s\nserver logs:\n%s", name, mode, version, logs.String(), st.logs.String())
	}
	if m.Read(agent.SSHDDropIn) != "TrustedUserCAKeys "+agent.SSHCAFile+"\n" || !strings.HasPrefix(m.Read(agent.SSHCAFile), "ssh-") {
		t.Errorf("drop-in = %q, CA = %q", m.Read(agent.SSHDDropIn), m.Read(agent.SSHCAFile))
	}

	// The host's certificate at each endpoint of the agent listener.
	id, err := os.ReadFile(filepath.Join(state, "agent.pem"))
	if err != nil {
		t.Fatal(err)
	}
	cert, err := tls.X509KeyPair(id, id)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(caPEM)
	client := &http.Client{Transport: &http.Transport{DialContext: dial, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13,
		RootCAs: roots, Certificates: []tls.Certificate{cert}, Time: st.cmd.clock.Now}}}
	tried := 0
	for key, rule := range auth.DefaultRules {
		if !rule.Agent || hostAgentRules[key] {
			continue
		}
		tried++
		method, path, _ := strings.Cut(key, " ")
		path = strings.NewReplacer("{id}", "x", "{session}", "x").Replace(path)
		req, err := http.NewRequestWithContext(t.Context(), method, "https://localhost:8443"+path, bytes.NewReader([]byte(`{}`)))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("%s: %v", key, err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden || !strings.Contains(string(body), `"not_a_server"`) {
			t.Errorf("a host at %s = %d %s", key, resp.StatusCode, body)
		}
	}
	if tried < 8 {
		t.Errorf("tried %d endpoints", tried)
	}
}

func TestAgentEnrollChecks(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	tok := filepath.Join(dir, "token")
	_ = os.WriteFile(tok, []byte("tpj_x"), 0o600)
	loose := filepath.Join(dir, "loose")
	_ = os.WriteFile(loose, []byte("tpj_x"), 0o600)
	_ = os.Chmod(loose, 0o640) //nolint:gosec // G302: the mode the command refuses.
	ts := httptest.NewTLSServer(http.NotFoundHandler())
	t.Cleanup(ts.Close)
	ca := filepath.Join(dir, "ca.pem")
	_ = os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ts.Certificate().Raw}), 0o600)
	at := func(tokenFile string) AgentCommand {
		return AgentCommand{url: "https://127.0.0.1:1", caFile: ca, stateDir: filepath.Join(dir, "state"), tokenFile: tokenFile}
	}
	for _, c := range []struct {
		name string
		cmd  AgentEnrollCommand
		want string
	}{
		{"no token", AgentEnrollCommand{AgentCommand: at("")}, "standard input is no terminal"},
		{"a broken prompt", AgentEnrollCommand{AgentCommand: at(""), ask: func(string) (string, error) { return "", errors.New("broken") }}, "reading the join token"},
		{"an empty stdin", AgentEnrollCommand{AgentCommand: at("-"), stdin: strings.NewReader("\n")}, "no join token was given"},
		{"a broken stdin", AgentEnrollCommand{AgentCommand: at("-"), stdin: brokenReader{}}, "reading the join token"},
		{"a token others read", AgentEnrollCommand{AgentCommand: at(loose)}, "other users can read"},
		{"not root", AgentEnrollCommand{AgentCommand: at(tok), root: func() bool { return false }}, "needs root"},
		{"no hostname", AgentEnrollCommand{AgentCommand: AgentCommand{tokenFile: tok}, hostname: func() (string, error) { return "", errors.New("gone") }}, "can't be read"},
		{"no url", AgentEnrollCommand{AgentCommand: AgentCommand{tokenFile: tok}, name: "web1"}, "needs --agent-url"},
	} {
		c.cmd.Meta = *command.NewMeta(t.Context(), "tidepool", "dev")
		c.cmd.stdout = &logtest.Buffer{}
		if err := c.cmd.enrollAndRun(t.Context()); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s = %v", c.name, err)
		}
	}
	cmd := &AgentEnrollCommand{AgentCommand: AgentCommand{Meta: *command.NewMeta(t.Context(), "tidepool", "dev")}}
	if code := cmd.Run([]string{"--quiet"}); code == 0 {
		t.Error("Run without flags succeeded")
	}
	if cmd.Synopsis() == "" || !strings.Contains(cmd.Help(), "TIDEPOOL_AGENT_URL") || cmd.AutocompleteFlags()["--name"] == nil {
		t.Error("the command's text is incomplete")
	}
}

type brokenReader struct{}

func (brokenReader) Read([]byte) (int, error) { return 0, errors.New("broken") }

// TestAgentEnrollRefused: a refusal ends the command and says what to
// do.
func TestAgentEnrollRefused(t *testing.T) {
	t.Parallel()
	for code, hint := range map[string]string{"name_taken": "another --name", "invalid_name": "another --name",
		"token_name_taken": "a new token with another --name", "invalid_token": "hosts enroll-token --host <id>"} {
		ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusConflict)
			_, _ = io.WriteString(w, `{"error":{"code":"`+code+`","message":"refused"}}`)
		}))
		t.Cleanup(ts.Close)
		dir := t.TempDir()
		ca := filepath.Join(dir, "ca.pem")
		_ = os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ts.Certificate().Raw}), 0o600)
		cmd := &AgentEnrollCommand{AgentCommand: AgentCommand{Meta: *command.NewMeta(t.Context(), "tidepool", "dev"), url: ts.URL,
			caFile: ca, stateDir: filepath.Join(dir, "s"), tokenFile: "-", stdout: &logtest.Buffer{}}, stdin: strings.NewReader("tpj_x"), root: func() bool { return true }}
		err := cmd.enrollAndRun(t.Context())
		var ue *command.UserError
		if !errors.As(err, &ue) || !strings.Contains(err.Error(), "refused") || !strings.Contains(ue.Hint, hint) {
			t.Errorf("%s = %v", code, err)
		}
	}
}

// TestEnrollErrorHints: each error that ends the agent says what to do.
func TestEnrollErrorHints(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		err  error
		want string
	}{
		{agent.ErrStateDir, "--state-dir"},
		{agent.ErrNotRoot, "sudo"},
		{&agent.OtherHostError{ID: "h1", Name: "web1"}, "--host h1"},
		{&agent.OtherHostError{ID: "h1", Cloned: true}, "remove the state directory"},
	} {
		ue, ok := errors.AsType[*command.UserError](enrollError(fmt.Errorf("x: %w", c.err)))
		if !ok || !strings.Contains(ue.Hint, c.want) {
			t.Errorf("%v = %+v", c.err, ue)
		}
	}
	if err := enrollError(io.ErrUnexpectedEOF); err != io.ErrUnexpectedEOF {
		t.Errorf("another error = %v", err)
	}
}

// TestAskToken: the prompt and the file, and one read of the token.
func TestAskToken(t *testing.T) {
	t.Parallel()
	c := &AgentEnrollCommand{ask: func(string) (string, error) { return " tpj_x\n", nil }}
	if got, err := c.askToken(); got != "tpj_x" || err != nil {
		t.Errorf("askToken = %q, %v", got, err)
	}
	c.tokenFile = filepath.Join(t.TempDir(), "token")
	if got, err := c.fileToken(); got != "" || err != nil {
		t.Errorf("no file = %q, %v", got, err)
	}
	_ = os.WriteFile(c.tokenFile, []byte("tpj_y\n"), 0o600)
	if got, err := c.fileToken(); got != "tpj_y" || err != nil {
		t.Errorf("fileToken = %q, %v", got, err)
	}
}
