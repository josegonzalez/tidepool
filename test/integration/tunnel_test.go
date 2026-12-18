//go:build integration

package integration

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/pem"
	"fmt"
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

// waitForLine waits up to 30 seconds for a line of logs holding every
// one of parts.
func waitForLine(t *testing.T, logs *logBuffer, parts ...string) {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for {
		for _, line := range strings.Split(logs.String(), "\n") {
			all := true
			for _, p := range parts {
				all = all && strings.Contains(line, p)
			}
			if all {
				return
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("no line with %q within 30s in:\n%s", parts, logs.String())
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// agentFiles writes a join token for server id into the database, as the
// spawn flow will make one, and the TLS CA's certificate and the token
// into files, as user-data carries them; it returns their folder.
func agentFiles(t *testing.T, dataDir, id string) (dir, caFile, tokenFile string) {
	t.Helper()
	token := "tpj_" + fmt.Sprintf("%064x", sha256.Sum256([]byte(id)))
	sum := sha256.Sum256([]byte(token))
	q := url.Values{}
	q.Add("_pragma", "busy_timeout(5000)")
	db, err := sql.Open("sqlite", "file:"+filepath.Join(dataDir, "tidepool.db")+"?"+q.Encode())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	_, err = db.Exec(`INSERT INTO join_tokens (id, token_hash, kind, target_id, created_by, created_at, expires_at)
		VALUES (?, ?, 'vm', ?, 'system', ?, ?)`, "IT-"+id, hex.EncodeToString(sum[:]), id, now, now.Add(15*time.Minute))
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
	dir = t.TempDir()
	caFile, tokenFile = filepath.Join(dir, "ca.pem"), filepath.Join(dir, "token")
	if err := os.WriteFile(caFile, caPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tokenFile, []byte(token+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir, caFile, tokenFile
}

// checkAgentTunnel runs `tidepool agent` against the running server: it
// joins with a join token written into the database and opens its
// tunnel, which the server logs, and reads its bootstrap plan.
func checkAgentTunnel(t *testing.T, bin, agentAddr, dataDir string, serverLogs *logBuffer) {
	t.Helper()
	dir, caFile, tokenFile := agentFiles(t, dataDir, "vm-it")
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
	// vm-it is no server's, so it has no bootstrap and leaves the machine
	// alone.
	waitFor(t, agentLogs, "the control server has no plan for this agent")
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

// checkAgentUpgrade runs an agent of another version than the server,
// from a copy of its binary: it downloads the server's binary, puts it
// in place of its own and execs it, and the new agent opens its tunnel
// (§7.6.4).
func checkAgentUpgrade(t *testing.T, oldBin, agentAddr, dataDir string, serverLogs *logBuffer) {
	t.Helper()
	dir, caFile, tokenFile := agentFiles(t, dataDir, "vm-up")
	exe := filepath.Join(t.TempDir(), "tidepool")
	data, err := os.ReadFile(oldBin)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(exe, data, 0o755); err != nil { // #nosec G306 -- an executable.
		t.Fatal(err)
	}
	_, port, _ := strings.Cut(agentAddr, ":")
	cmd := exec.Command(exe, "agent", "--agent-url", "https://localhost:"+port, "--ca-file", caFile,
		"--join-token-file", tokenFile, "--state-dir", filepath.Join(dir, "state"))
	agentLogs := &logBuffer{}
	cmd.Stdout, cmd.Stderr = agentLogs, agentLogs
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill() })

	waitFor(t, agentLogs, "installed the new binary; restarting")
	waitFor(t, agentLogs, `"msg":"starting the tidepool agent","version":"`+testVersion+`"`)
	waitFor(t, agentLogs, "running an upgraded binary on trial")
	waitForLine(t, serverLogs, `"msg":"tunnel: the agent said hello"`, `"agent":"vm:vm-up"`, `"version":"`+testVersion+`"`)
	out, err := exec.Command(exe, "version").Output()
	if err != nil || strings.TrimSpace(string(out)) != testVersion {
		t.Errorf("the binary after the upgrade is %q, %v", out, err)
	}
	if _, err := os.Stat(exe + ".old"); err != nil {
		t.Errorf("the old binary isn't kept during the trial: %v", err)
	}
	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Wait(); err != nil {
		t.Errorf("the upgraded agent after SIGTERM: %v\n%s", err, agentLogs.String())
	}
}
