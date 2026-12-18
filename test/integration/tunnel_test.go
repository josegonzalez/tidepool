//go:build integration

package integration

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/pem"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	_ "modernc.org/sqlite" // the database driver
)

// logBuffer collects a process's log lines as they come.
type logBuffer struct {
	mu sync.Mutex
	b  strings.Builder
}

func (l *logBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *logBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// waitFor waits up to 30 seconds for logs to hold want.
func waitFor(t *testing.T, logs *logBuffer, want string) {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for !strings.Contains(logs.String(), want) {
		if time.Now().After(deadline) {
			t.Fatalf("no %q within 30s in:\n%s", want, logs.String())
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// checkAgentTunnel runs `tidepool agent` against the running server: it
// joins with a join token written into the database, as the spawn flow
// will make one, and opens its tunnel, which the server logs.
func checkAgentTunnel(t *testing.T, bin, agentAddr, dataDir string, serverLogs *logBuffer) {
	t.Helper()
	token := "tpj_" + strings.Repeat("5a", 32)
	sum := sha256.Sum256([]byte(token))
	q := url.Values{}
	q.Add("_pragma", "busy_timeout(5000)")
	db, err := sql.Open("sqlite", "file:"+filepath.Join(dataDir, "tidepool.db")+"?"+q.Encode())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	_, err = db.Exec(`INSERT INTO join_tokens (id, token_hash, kind, target_id, created_by, created_at, expires_at)
		VALUES ('IT1', ?, 'vm', 'vm-it', 'system', ?, ?)`, hex.EncodeToString(sum[:]), now, now.Add(15*time.Minute))
	_ = db.Close()
	if err != nil {
		t.Fatal(err)
	}

	b, err := os.ReadFile(filepath.Join(dataDir, "keys", "tls-ca.key"))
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
	caFile, tokenFile := filepath.Join(dir, "ca.pem"), filepath.Join(dir, "token")
	if err := os.WriteFile(caFile, caPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tokenFile, []byte(token+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Without public_url or agent_url the listener's certificate names
	// localhost.
	_, port, _ := strings.Cut(agentAddr, ":")
	cmd := exec.Command(bin, "agent", "--agent-url", "https://localhost:"+port, "--ca-file", caFile,
		"--join-token-file", tokenFile, "--state-dir", filepath.Join(dir, "state"))
	agentLogs := &logBuffer{}
	cmd.Stdout, cmd.Stderr = agentLogs, agentLogs
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill() })

	waitFor(t, agentLogs, "the tunnel is open")
	waitFor(t, serverLogs, `"msg":"tunnel: open"`)
	fi, err := os.Stat(filepath.Join(dir, "state", "agent.pem"))
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("agent.pem = %v, %v", fi, err)
	}

	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()
	select {
	case err := <-exited:
		if err != nil {
			t.Errorf("tidepool agent after SIGTERM: %v\n%s", err, agentLogs.String())
		}
	case <-time.After(30 * time.Second):
		t.Fatalf("tidepool agent didn't stop within 30s of SIGTERM\n%s", agentLogs.String())
	}
	waitFor(t, serverLogs, `"msg":"tunnel: closed"`)
}
