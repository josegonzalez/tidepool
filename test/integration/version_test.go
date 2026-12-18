//go:build integration

package integration

import (
	"encoding/json"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

const testVersion = "0.0.0-integration"

// buildTidepool builds cmd/tidepool with testVersion into a temp directory
// and returns the binary's path.
func buildTidepool(t *testing.T) string { return buildVersion(t, testVersion) }

// buildVersion builds cmd/tidepool with version.
func buildVersion(t *testing.T, version string) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "tidepool")
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}
	cmd := exec.Command("go", "build", "-ldflags", "-X main.Version="+version, "-o", bin, "../../cmd/tidepool")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}
	return bin
}

func TestVersion(t *testing.T) {
	t.Parallel()
	bin := buildTidepool(t)

	out, err := exec.Command(bin, "version").Output()
	if err != nil {
		t.Fatalf("tidepool version: %v", err)
	}
	if got := strings.TrimSpace(string(out)); got != testVersion {
		t.Fatalf("tidepool version printed %q, want %q", got, testVersion)
	}

	out, err = exec.Command(bin, "version", "--json").Output()
	if err != nil {
		t.Fatalf("tidepool version --json: %v", err)
	}
	var info struct {
		Version string `json:"version"`
	}
	if err := json.Unmarshal(out, &info); err != nil {
		t.Fatalf("tidepool version --json printed invalid JSON: %v\n%s", err, out)
	}
	if info.Version != testVersion {
		t.Fatalf("tidepool version --json version = %q, want %q", info.Version, testVersion)
	}
}
