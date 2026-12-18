package tofudocker

import (
	"encoding/json"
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
var declaredOnly = []string{"TF_VAR_runtimes", "TF_VAR_networks", "TF_VAR_helper_image", "DOCKER_HOST", "DOCKER_CERT_PATH", "DOCKER_TLS_VERIFY"}

// variableFiles are the module's files that declare variables: the
// root's, and its volume, snapshot and catalog folders'.
var variableFiles = []string{"variables.tf", "volume/variables.tf", "snapshot/variables.tf", "catalog/main.tf"}

// TestSettingsGuidance checks that every operator variable of the module
// is documented and is either one the README suggests allowing, which
// providers_allowed_env accepts, or one it keeps to declared providers.
func TestSettingsGuidance(t *testing.T) {
	t.Parallel()
	var vars []string
	for _, f := range variableFiles {
		for _, m := range regexp.MustCompile(`(?m)^variable "([a-z_]+)"`).FindAllStringSubmatch(readExample(t, f), -1) {
			if v := "TF_VAR_" + m[1]; !strings.HasPrefix(m[1], "tidepool_") && !slices.Contains(vars, v) {
				vars = append(vars, v)
			}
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
	for _, f := range []string{".terraform.lock.hcl", "volume/.terraform.lock.hcl", "snapshot/.terraform.lock.hcl"} {
		if lock := readExample(t, f); !strings.Contains(lock, `provider "registry.opentofu.org/kreuzwerker/docker"`) {
			t.Errorf("%s doesn't pin kreuzwerker/docker: %s", f, lock)
		}
	}
}

// TestVolumeContract checks the module's tidepool.json lists the modes
// its volume, snapshot and catalog folders support, as the Docker script
// does, and that each folder declares the contract's inputs and outputs
// and no backend (PRD §7.3.2).
func TestVolumeContract(t *testing.T) {
	t.Parallel()
	var m struct {
		Modes []string `json:"modes"`
	}
	if err := json.Unmarshal([]byte(readExample(t, "tidepool.json")), &m); err != nil {
		t.Fatal(err)
	}
	slices.Sort(m.Modes)
	want := []string{"regions", "sizes", "snapshot-create", "snapshot-delete", "volume-create", "volume-delete", "volume-from-snapshot"}
	if !slices.Equal(m.Modes, want) {
		t.Errorf("tidepool.json lists %v, want %v", m.Modes, want)
	}
	folders := []struct {
		dir             string
		inputs, outputs []string
	}{
		{"volume", []string{"tidepool_volume", "tidepool_region", "tidepool_labels", "tidepool_template", "tidepool_provider_options", "tidepool_snapshot_id", "tidepool_instance_id"}, []string{"volume_id"}},
		{"snapshot", []string{"tidepool_volume", "tidepool_region", "tidepool_labels"}, []string{"snapshot_id"}},
		{"catalog", []string{"tidepool_region"}, []string{"regions", "sizes"}},
	}
	for _, f := range folders {
		entries, err := os.ReadDir(filepath.Join("..", "..", "examples", "providers", "opentofu-docker", f.dir))
		if err != nil {
			t.Fatal(err)
		}
		all := ""
		for _, e := range entries {
			if strings.HasSuffix(e.Name(), ".tf") {
				all += readExample(t, filepath.Join(f.dir, e.Name()))
			}
		}
		for _, name := range f.inputs {
			if !strings.Contains(all, `variable "`+name+`" {`) {
				t.Errorf("%s doesn't declare %s", f.dir, name)
			}
		}
		for _, name := range f.outputs {
			if !strings.Contains(all, `output "`+name+`" {`) {
				t.Errorf("%s has no %s output", f.dir, name)
			}
		}
		if regexp.MustCompile(`(?m)^\s*(backend|cloud)\s*("|\{)`).MatchString(all) {
			t.Errorf("%s configures a backend", f.dir)
		}
	}
}
