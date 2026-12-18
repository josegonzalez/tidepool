package tofudocker

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/josegonzalez/tidepool/internal/config"
)

func readExample(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "examples", "providers", "opentofu-docker", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// allowable are the settings the README suggests listing in
// providers_allowed_env, for a provider managed in the database (PRD
// §7.25.1).
var allowable = []string{"TF_VAR_sizes", "TF_VAR_stop_timeout"}

// declaredOnly are the settings the README keeps to declared providers.
var declaredOnly = []string{"TF_VAR_runtimes", "TF_VAR_networks", "DOCKER_HOST", "DOCKER_CERT_PATH", "DOCKER_TLS_VERIFY"}

// TestSettingsGuidance checks that every operator variable of the module
// is documented and is either one the README suggests allowing, which
// providers_allowed_env accepts, or one it keeps to declared providers.
func TestSettingsGuidance(t *testing.T) {
	t.Parallel()
	var vars []string
	for _, m := range regexp.MustCompile(`(?m)^variable "([a-z_]+)"`).FindAllStringSubmatch(readExample(t, "variables.tf"), -1) {
		if !strings.HasPrefix(m[1], "tidepool_") {
			vars = append(vars, "TF_VAR_"+m[1])
		}
	}
	var known []string
	for _, n := range append(slices.Clone(allowable), declaredOnly...) {
		if strings.HasPrefix(n, "TF_VAR_") {
			known = append(known, n)
		}
	}
	slices.Sort(vars)
	slices.Sort(known)
	if !slices.Equal(vars, known) {
		t.Errorf("the module's settings are %v, the guidance covers %v", vars, known)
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
	_, guidance, _ := strings.Cut(readme, block[0])
	guidance, _, _ = strings.Cut(guidance, "\n## ")
	for _, n := range declaredOnly {
		if !strings.Contains(guidance, "`"+n+"`") {
			t.Errorf("the README's guidance doesn't name %s", n)
		}
	}
	for _, v := range vars {
		if !strings.Contains(readme, "| `"+strings.TrimPrefix(v, "TF_VAR_")+"` |") {
			t.Errorf("the README's settings table doesn't have %s", v)
		}
	}
}

// TestContract checks the module declares the contract's inputs, with the
// user-data sensitive, and outputs (PRD §7.3.2), and configures no
// backend of its own.
func TestContract(t *testing.T) {
	t.Parallel()
	vars := readExample(t, "variables.tf")
	for _, name := range []string{"tidepool_vm", "tidepool_template", "tidepool_provider_options", "tidepool_user_data", "tidepool_volumes", "tidepool_power"} {
		if !strings.Contains(vars, `variable "`+name+`" {`) {
			t.Errorf("the module doesn't declare %s", name)
		}
	}
	userData := regexp.MustCompile(`(?s)variable "tidepool_user_data" \{(.*?)\n\}`).FindStringSubmatch(vars)
	if userData == nil || !regexp.MustCompile(`\bsensitive\s*=\s*true\b`).MatchString(userData[1]) {
		t.Error("tidepool_user_data isn't sensitive")
	}
	outputs := readExample(t, "outputs.tf")
	for _, name := range []string{"instance_id", "addresses", "cost_estimate"} {
		if !strings.Contains(outputs, `output "`+name+`" {`) {
			t.Errorf("the module has no %s output", name)
		}
	}
	for _, f := range []string{"versions.tf", "main.tf", "variables.tf", "outputs.tf"} {
		if regexp.MustCompile(`(?m)^\s*(backend|cloud)\s*("|\{)`).MatchString(readExample(t, f)) {
			t.Errorf("%s configures a backend", f)
		}
	}
	lock := readExample(t, ".terraform.lock.hcl")
	if !strings.Contains(lock, `provider "registry.opentofu.org/kreuzwerker/docker"`) {
		t.Errorf("the lock file doesn't pin kreuzwerker/docker: %s", lock)
	}
}
