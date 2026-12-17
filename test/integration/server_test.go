//go:build integration

package integration

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// freePort returns a loopback address with a port nothing listens on.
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

// TestServer starts `tidepool server` with a temporary data directory,
// checks /healthz and /metrics, and stops it with SIGTERM.
func TestServer(t *testing.T) {
	t.Parallel()
	bin := buildTidepool(t)
	dir := t.TempDir()
	httpAddr, metricsAddr := freePort(t), freePort(t)
	config := filepath.Join(dir, "tidepool.yml")
	yaml := fmt.Sprintf("server:\n  http_listen: %q\n  metrics_listen: %q\n  ssh_listen: \":2222\"\nstorage:\n  data_dir: %q\n", httpAddr, metricsAddr, filepath.Join(dir, "data"))
	if err := os.WriteFile(config, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}

	cmd := exec.Command(bin, "server")
	cmd.Env = append(os.Environ(), "TIDEPOOL_CONFIG="+config)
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

	// Wait for both listeners from the JSON log on stdout, for at most 30
	// seconds, so a server that hangs fails with its logs.
	type scanResult struct {
		logs string
		err  error
	}
	started := make(chan scanResult, 1)
	go func() {
		lines := bufio.NewScanner(stdout)
		listening := 0
		var logs strings.Builder
		for listening < 2 && lines.Scan() {
			logs.WriteString(lines.Text() + "\n")
			var entry struct {
				Msg string `json:"msg"`
			}
			if err := json.Unmarshal(lines.Bytes(), &entry); err != nil {
				started <- scanResult{logs.String(), fmt.Errorf("log line is not JSON: %q", lines.Text())}
				return
			}
			if entry.Msg == "listening" {
				listening++
			}
		}
		var err error
		if listening < 2 {
			err = fmt.Errorf("the server stopped before listening")
		}
		started <- scanResult{logs.String(), err}
		_, _ = io.Copy(io.Discard, stdout)
	}()
	select {
	case res := <-started:
		if res.err != nil {
			t.Fatalf("%v\nstdout:\n%s\nstderr:\n%s", res.err, res.logs, stderr.String())
		}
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
	if status, _, _ := httpGet(t, "http://"+httpAddr+"/metrics"); status != http.StatusNotFound {
		t.Errorf("http_listen serves /metrics with %d, want 404", status)
	}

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
