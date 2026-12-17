package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
)

// Providers (PRD §7.3, §7.25.1). A provider is a configured way to
// create and destroy servers. They are declared in the configuration
// file; a template names one by its provider field.

// Provider types.
const (
	// ProviderTypeScript is an executable run once per call (§7.3.1).
	ProviderTypeScript = "script"
)

// DefaultProviderTimeout is how long one call to a provider may run when
// its timeout isn't set.
const DefaultProviderTimeout = Duration(10 * time.Minute)

// ProvidersDir is the directory under storage.data_dir that relative
// provider paths are read from, and that the scripts of providers managed
// in the database are chosen from (§9).
const ProvidersDir = "providers"

// ProviderRunsDir is the directory under storage.data_dir that provider
// calls get their working directories in, apart from the scripts.
const ProviderRunsDir = "provider-runs"

// Provider is a provider declared in the configuration file.
type Provider struct {
	// Name is what templates give as their provider: 1-64 letters,
	// digits and . _ -, starting with a letter or digit, unique without
	// regard to case.
	Name string `yaml:"name" json:"name"`
	// Type is ProviderTypeScript.
	Type   string         `yaml:"type" json:"type"`
	Script ProviderScript `yaml:"script" json:"script"`
	// Env is set in the script's environment. Its values are secret:
	// they hold provider credentials.
	Env EnvVars `yaml:"env" json:"env" secret:"true"`
	// PassEnv names variables of the control server's own environment
	// that the script gets too; nothing else is inherited.
	PassEnv []string `yaml:"pass_env" json:"pass_env"`
}

// ProviderScript is a script provider's executable.
type ProviderScript struct {
	// Path is the executable. A relative path is under
	// storage.data_dir/providers; it is resolved when the configuration
	// is read.
	Path string `yaml:"path" json:"path"`
	// Timeout is how long one call may run before it is stopped; 10m
	// when unset or off.
	Timeout Duration `yaml:"timeout" json:"timeout"`
}

// EnvVar is one environment variable a provider sets.
type EnvVar struct {
	Name  string `yaml:"name" secret:"false"`
	Value Secret `yaml:"value"`
}

// EnvVars are environment variables, sorted by name. In the file and in
// JSON they are a mapping of names to values.
type EnvVars []EnvVar

// fromMap sets e from a mapping of names to values.
func (e *EnvVars) fromMap(m map[string]string) {
	out := make(EnvVars, 0, len(m))
	for k, v := range m {
		out = append(out, EnvVar{Name: k, Value: Secret(v)})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	*e = out
}

// UnmarshalYAML reads a mapping of names to values.
func (e *EnvVars) UnmarshalYAML(n *yaml.Node) error {
	var m map[string]string
	if err := n.Decode(&m); err != nil {
		return errors.New("env must be a mapping of variable names to values")
	}
	e.fromMap(m)
	return nil
}

// UnmarshalJSON reads an object of names to values.
func (e *EnvVars) UnmarshalJSON(b []byte) error {
	var m map[string]string
	if err := json.Unmarshal(b, &m); err != nil {
		return errors.New("env must be an object of variable names to string values")
	}
	e.fromMap(m)
	return nil
}

// MarshalJSON writes the names with their values hidden.
func (e EnvVars) MarshalJSON() ([]byte, error) {
	m := make(map[string]Secret, len(e))
	for _, v := range e {
		m[v.Name] = v.Value
	}
	return json.Marshal(m)
}

// Providers are the declared providers. In the environment,
// TIDEPOOL_PROVIDERS holds them as a JSON array.
type Providers []Provider

// UnmarshalText reads TIDEPOOL_PROVIDERS, refusing unknown fields.
func (p *Providers) UnmarshalText(text []byte) error {
	var out []Provider
	dec := json.NewDecoder(bytes.NewReader(text))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&out); err != nil {
		return fmt.Errorf("must be a JSON array of providers: %w", err)
	}
	*p = out
	return nil
}

// Find returns the declared provider called name, matched without regard
// to case.
func (p Providers) Find(name string) (Provider, bool) {
	for _, d := range p {
		if strings.EqualFold(d.Name, name) {
			return d, true
		}
	}
	return Provider{}, false
}

// finish resolves relative script paths against dataDir and fills in
// default timeouts.
func (p Providers) finish(dataDir string) {
	for i := range p {
		s := &p[i].Script
		if s.Path != "" && !filepath.IsAbs(s.Path) {
			s.Path = filepath.Join(dataDir, ProvidersDir, s.Path)
		}
		if s.Timeout == 0 {
			s.Timeout = DefaultProviderTimeout
		}
	}
}

var envNameRE = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)

// ValidProviderName reports whether s is a valid provider name.
func ValidProviderName(s string) bool { return providerRE.MatchString(s) }

// reservedEnv reports whether a provider may not set or pass the
// variable: HOME and TMPDIR are the call's own directory, and TIDEPOOL_*
// is the control server's configuration and the call's details.
func reservedEnv(name string) bool {
	return name == "HOME" || name == "TMPDIR" || strings.HasPrefix(strings.ToUpper(name), EnvPrefix)
}

// ProviderEnvProblem returns what is wrong with a variable name a
// provider sets or passes, or "" when it may.
func ProviderEnvProblem(name string) string {
	switch {
	case !envNameRE.MatchString(name):
		return fmt.Sprintf("%q must be 1-128 letters, digits and _, not starting with a digit", name)
	case reservedEnv(name):
		return fmt.Sprintf("%q is set by Tidepool and can't be given", name)
	}
	return ""
}

// dangerousEnvNames, dangerousEnvPrefixes and dangerousEnvSuffixes are
// variables whose value a shell, an interpreter, the dynamic loader or a
// tool a script runs reads as code, as a program to run, as flags, or as
// a file or folder to load settings or code from. The list is best
// effort: providers_allowed_env is meant for credential and endpoint
// names only.
var (
	dangerousEnvNames = []string{"ENV", "SHELLOPTS", "BASHOPTS", "PS4", "IFS", "GLOBIGNORE", "PROMPT_COMMAND",
		"CLASSPATH", "PHPRC", "CC", "CXX", "PAGER", "MANPAGER", "EDITOR", "VISUAL", "BROWSER", "SHELL", "LESSOPEN",
		"LESSCLOSE", "ZDOTDIR", "KUBECONFIG", "NODE_TLS_REJECT_UNAUTHORIZED", "GLIBC_TUNABLES", "MALLOC_CONF",
		"JAVA_TOOL_OPTIONS", "NLSPATH", "LOCPATH", "GCONV_PATH"}
	dangerousEnvPrefixes = []string{"BASH_", "LD_", "DYLD_", "OPENSSL_", "TF_CLI_", "CGO_", "GO", "ERL_", "DOTNET_",
		"CORECLR_", "NPM_CONFIG_", "PYTHON", "PERL", "RUBY", "GEM_", "GIT_", "LUA_", "PHP_INI_"}
	dangerousEnvSuffixes = []string{"_OPTS", "_OPTIONS", "_RSH", "_COMMAND", "ASKPASS", "FLAGS", "_CONFIG",
		"_CONFIG_FILE", "CONFIG_HOME", "PATH", "_HOME", "DIR"}
	// safeEnvPrefixes are credentials that a dangerous prefix would
	// otherwise catch: GOOGLE_* starts with GO.
	safeEnvPrefixes = []string{"GOOGLE_"}
)

// DangerousEnv reports whether a variable can make the script, or a tool
// it runs, run code or load settings of the setter's choosing (§7.25.1):
// PATH and any *PATH, LD_* and DYLD_*, BASH_*, ENV, SHELLOPTS, the *_OPTS,
// *_OPTIONS and *_FLAGS of runtimes and compilers, *_RSH, *_COMMAND and
// *ASKPASS, *_CONFIG, *_HOME and *DIR locations, PAGER, EDITOR, SHELL, CC,
// GO*, DOTNET_*, TF_CLI_*, OPENSSL_*, the PYTHON*, PERL*, RUBY*, GIT_*
// and similar families, and a few others. Providers managed in the
// database can't set them, even when providers_allowed_env lists them.
// Names are compared in upper case. The list is best effort.
func DangerousEnv(name string) bool {
	u := strings.ToUpper(name)
	if slices.Contains(dangerousEnvNames, u) {
		return true
	}
	for _, p := range safeEnvPrefixes {
		if strings.HasPrefix(u, p) {
			return false
		}
	}
	for _, p := range dangerousEnvPrefixes {
		if strings.HasPrefix(u, p) {
			return true
		}
	}
	for _, x := range dangerousEnvSuffixes {
		if strings.HasSuffix(u, x) {
			return true
		}
	}
	return false
}

// validateAllowedEnv checks providers_allowed_env.
func validateAllowedEnv(ch *checker, names []string) {
	for i, n := range names {
		key := fmt.Sprintf("providers_allowed_env[%d]", i)
		switch {
		case ProviderEnvProblem(n) != "":
			ch.add(key, "%s", ProviderEnvProblem(n))
		case DangerousEnv(n):
			ch.add(key, "%q can make a script run other code, so providers in the database can't set it", n)
		}
	}
}

func checkEnvName(ch *checker, key, name string) {
	if p := ProviderEnvProblem(name); p != "" {
		ch.add(key, "%s", p)
	}
}

// Map returns the variables as a mapping of names to values.
func (e EnvVars) Map() map[string]string {
	m := make(map[string]string, len(e))
	for _, v := range e {
		m[v.Name] = string(v.Value)
	}
	return m
}

// EnvFromMap returns the variables of a mapping of names to values.
func EnvFromMap(m map[string]string) EnvVars {
	var e EnvVars
	e.fromMap(m)
	return e
}

func (p Providers) validate(ch *checker) {
	seen := map[string]bool{}
	for i, d := range p {
		key := fmt.Sprintf("providers[%d]", i)
		if !ValidProviderName(d.Name) {
			ch.add(key+".name", "must be 1-64 letters, digits and . _ -, starting with a letter or digit")
		}
		if seen[strings.ToLower(d.Name)] {
			ch.add(key+".name", "repeats the name %q", d.Name)
		}
		seen[strings.ToLower(d.Name)] = true
		ch.oneOf(key+".type", d.Type, ProviderTypeScript)
		ch.required(key+".script.path", d.Script.Path)
		for _, e := range d.Env {
			checkEnvName(ch, key+".env", e.Name)
		}
		for j, n := range d.PassEnv {
			checkEnvName(ch, fmt.Sprintf("%s.pass_env[%d]", key, j), n)
		}
	}
}
