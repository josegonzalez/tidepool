package dockerprovider

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/josegonzalez/tidepool/internal/config"
)

// allowable are the settings the README suggests listing in
// providers_allowed_env, for a provider managed in the database (PRD
// §7.25.1, §7.3.5).
var allowable = []string{
	"DOCKER_PROVIDER_SIZES",
	"DOCKER_PROVIDER_TLS_CA",
	"DOCKER_PROVIDER_TLS_CERT",
	"DOCKER_PROVIDER_TLS_KEY",
	"DOCKER_PROVIDER_SSH_KEY",
	"DOCKER_PROVIDER_SSH_KNOWN_HOSTS",
}

// declaredOnly are the settings the README keeps to declared providers:
// the operator's limits on templates, and the hosts, host paths and
// image that would give the admins who manage providers root on a host.
var declaredOnly = []string{
	"DOCKER_HOST",
	"DOCKER_PROVIDER_HOSTS",
	"DOCKER_PROVIDER_RUNTIMES",
	"DOCKER_PROVIDER_NETWORKS",
	"DOCKER_PROVIDER_BIND_ROOT",
	"DOCKER_PROVIDER_AGENT_BINARY",
	"DOCKER_PROVIDER_HELPER_IMAGE",
}

func readExample(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "examples", "providers", "docker", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// TestSettingsGuidance checks that every setting the script reads is
// either one the README suggests allowing, which providers_allowed_env
// accepts, or one it keeps to declared providers, and that the README's
// allowlist is exactly the first.
func TestSettingsGuidance(t *testing.T) {
	t.Parallel()
	names := regexp.MustCompile(`\bDOCKER_(?:HOST|PROVIDER_[A-Z_]*[A-Z])\b`).FindAllString(readExample(t, "provider.sh"), -1)
	slices.Sort(names)
	names = slices.Compact(names)
	known := slices.Sorted(slices.Values(append(slices.Clone(allowable), declaredOnly...)))
	if !slices.Equal(names, known) {
		t.Errorf("the script reads %v, the guidance covers %v", names, known)
	}
	for _, n := range allowable {
		if p := config.ProviderEnvProblem(n); p != "" || config.DangerousEnv(n) {
			t.Errorf("%s can't be allowed: %q, dangerous %v", n, p, config.DangerousEnv(n))
		}
	}

	readme := readExample(t, "README.md")
	block := regexp.MustCompile("(?s)```yaml\nproviders_allowed_env:\n(.*?)```").FindStringSubmatch(readme)
	if block == nil {
		t.Fatal("the README has no providers_allowed_env example")
	}
	var listed []string
	for line := range strings.Lines(block[1]) {
		listed = append(listed, strings.TrimPrefix(strings.TrimSpace(line), "- "))
	}
	if !slices.Equal(listed, allowable) {
		t.Errorf("the README allows %v, want %v", listed, allowable)
	}
	// Each declared-only setting is named in the guidance after the list.
	_, guidance, _ := strings.Cut(readme, block[0])
	guidance, _, _ = strings.Cut(guidance, "\n## ")
	for _, n := range declaredOnly {
		if !strings.Contains(guidance, "`"+n+"`") {
			t.Errorf("the README's guidance doesn't name %s", n)
		}
	}
}
