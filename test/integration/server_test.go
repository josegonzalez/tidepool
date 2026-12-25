//go:build integration

package integration

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"
)

// freePort returns a loopback address with a port nothing listens on,
// for programs that need their port before they start, such as sshd.
// Another process can take the port before the program binds it, so
// tidepool itself listens on port 0 instead.
func freePort(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func httpGet(t *testing.T, url string) (int, string, string) {
	t.Helper()
	resp, err := http.Get(url)
	if err != nil {
		t.Fatalf("GET %s: %v", url, err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, resp.Header.Get("Content-Type"), string(body)
}

// signIn signs in as the bootstrap admin, changes the temporary password
// and calls an endpoint that needs a session.
func signIn(t *testing.T, base string) {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	c := &http.Client{Jar: jar}
	send := func(method, path, body string) (int, string) {
		t.Helper()
		req, err := http.NewRequest(method, base+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := c.Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", method, path, err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	if status, _ := send(http.MethodGet, "/api/me", ""); status != http.StatusUnauthorized {
		t.Errorf("GET /api/me signed out = %d", status)
	}
	if status, body := send(http.MethodPost, "/api/session", `{"username":"admin","password":"a temporary password"}`); status != http.StatusOK ||
		!strings.Contains(body, `"must_change_password":true`) {
		t.Fatalf("sign in = %d %s", status, body)
	}
	if status, body := send(http.MethodGet, "/api/admin/audit", ""); status != http.StatusForbidden || !strings.Contains(body, "password_change_required") {
		t.Errorf("audit log before the password change = %d %s", status, body)
	}
	if status, body := send(http.MethodPost, "/api/me/password", `{"new_password":"the admin's own password"}`); status != http.StatusNoContent {
		t.Fatalf("password change = %d %s", status, body)
	}
	if status, body := send(http.MethodGet, "/api/admin/audit", ""); status != http.StatusOK || !strings.Contains(body, `"action":"auth.sign_in"`) {
		t.Errorf("GET /api/admin/audit = %d %s", status, body)
	}
	// http_listen has no /metrics, even for a signed-in admin.
	if status, _ := send(http.MethodGet, "/metrics", ""); status != http.StatusNotFound {
		t.Errorf("http_listen serves /metrics with %d, want 404", status)
	}
	if status, _ := send(http.MethodDelete, "/api/session", ""); status != http.StatusNoContent {
		t.Errorf("sign out = %d", status)
	}
	if status, _ := send(http.MethodGet, "/api/me", ""); status != http.StatusUnauthorized {
		t.Errorf("GET /api/me after signing out = %d", status)
	}
}

// TestServer starts `tidepool server` with a temporary data directory,
// checks /healthz and /metrics, signs in as the bootstrap admin, and stops
// it with SIGTERM.
func TestServer(t *testing.T) {
	t.Parallel()
	bin := buildTidepool(t)
	dir := t.TempDir()
	// Every listener takes a free port of its own (port 0), read back from
	// the server's log, so no two can share one. agent_url must be set
	// then; the agents below are given the agent listener's address.
	config := filepath.Join(dir, "tidepool.yml")
	yaml := fmt.Sprintf("server:\n  http_listen: \"127.0.0.1:0\"\n  metrics_listen: \"127.0.0.1:0\"\n  agent_listen: \"127.0.0.1:0\"\n  agent_url: \"https://localhost\"\n  ssh_listen: \"127.0.0.1:0\"\nstorage:\n  data_dir: %q\nauth:\n  bootstrap_admin: \"admin:a temporary password\"\n", filepath.Join(dir, "data"))
	if err := os.WriteFile(config, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}

	// The server serves its own binary to agents of this platform, as
	// the image's for linux.
	bins := filepath.Join(dir, "agent")
	_ = os.MkdirAll(filepath.Join(bins, "linux", runtime.GOARCH), 0o755)
	if err := os.Link(bin, filepath.Join(bins, "linux", runtime.GOARCH, "tidepool")); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bin, "server")
	cmd.Env = append(os.Environ(), "TIDEPOOL_CONFIG="+config, "TIDEPOOL_AGENT_BINARIES_DIR="+bins)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	var stderr strings.Builder
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill() })

	// Wait for the HTTP, metrics and agent listeners' addresses from the
	// JSON log on stdout, for at most 30 seconds, so a server that hangs
	// fails with its logs.
	type scanResult struct {
		logs  string
		addrs map[string]string
		err   error
	}
	started := make(chan scanResult, 1)
	serverLogs := &logBuffer{}
	go func() {
		lines := bufio.NewScanner(stdout)
		addrs := map[string]string{}
		listening := func() bool { return addrs["http"] != "" && addrs["metrics"] != "" && addrs["agent"] != "" }
		var logs strings.Builder
		for !listening() && lines.Scan() {
			logs.WriteString(lines.Text() + "\n")
			var entry struct {
				Msg      string `json:"msg"`
				Listener string `json:"listener"`
				Addr     string `json:"addr"`
			}
			if err := json.Unmarshal(lines.Bytes(), &entry); err != nil {
				started <- scanResult{logs.String(), nil, fmt.Errorf("log line is not JSON: %q", lines.Text())}
				return
			}
			if entry.Msg == "listening" {
				addrs[entry.Listener] = entry.Addr
			}
		}
		var err error
		if !listening() {
			err = fmt.Errorf("the server stopped before listening")
		}
		started <- scanResult{logs.String(), addrs, err}
		_, _ = io.Copy(serverLogs, stdout)
	}()
	var httpAddr, metricsAddr, agentAddr string
	select {
	case res := <-started:
		if res.err != nil {
			t.Fatalf("%v\nstdout:\n%s\nstderr:\n%s", res.err, res.logs, stderr.String())
		}
		httpAddr, metricsAddr, agentAddr = res.addrs["http"], res.addrs["metrics"], res.addrs["agent"]
	case <-time.After(30 * time.Second):
		_ = cmd.Process.Kill()
		t.Fatalf("the server didn't listen within 30s\nstderr:\n%s", stderr.String())
	}

	status, ctype, body := httpGet(t, "http://"+httpAddr+"/healthz")
	if status != http.StatusOK || ctype != "application/json" || !strings.Contains(body, `"database":"ok"`) {
		t.Errorf("GET /healthz = %d %s %s", status, ctype, body)
	}
	status, _, body = httpGet(t, "http://"+metricsAddr+"/metrics")
	if status != http.StatusOK || !strings.Contains(body, `tidepool_build_info{goversion=`) || !strings.Contains(body, `version="`+testVersion+`"`) {
		t.Errorf("GET /metrics = %d\n%s", status, body)
	}

	signIn(t, "http://"+httpAddr)
	checkAgentListener(t, agentAddr, filepath.Join(dir, "data", "keys"))
	checkAgentTunnel(t, bin, agentAddr, filepath.Join(dir, "data"), serverLogs)
	checkAgentUpgrade(t, buildVersion(t, "0.0.0-old"), agentAddr, filepath.Join(dir, "data"), serverLogs)

	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()
	select {
	case err := <-exited:
		if err != nil {
			t.Fatalf("tidepool server after SIGTERM: %v\nstderr:\n%s", err, stderr.String())
		}
	case <-time.After(30 * time.Second):
		t.Fatalf("tidepool server didn't stop within 30s of SIGTERM\nstderr:\n%s", stderr.String())
	}
	if _, err := os.Stat(filepath.Join(dir, "data", "tidepool.db")); err != nil {
		t.Errorf("database file: %v", err)
	}
}
