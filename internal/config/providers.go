package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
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
	// ProviderTypeOpenTofu is an OpenTofu module run with the
	// opentofu.binary once per call (§7.3.2).
	ProviderTypeOpenTofu = "opentofu"
)

// ProviderTypes lists the provider types.
var ProviderTypes = []string{ProviderTypeScript, ProviderTypeOpenTofu}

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

// ProviderCacheDir is the directory under storage.data_dir where provider
// calls keep downloads between calls, such as OpenTofu's plugin cache in
// its tofu folder.
const ProviderCacheDir = "provider-cache"

// Provider is a provider declared in the configuration file.
type Provider struct {
	// Name is what templates give as their provider: 1-64 letters,
	// digits and . _ -, starting with a letter or digit, unique without
	// regard to case.
	Name string `yaml:"name" json:"name"`
	// Type is ProviderTypeScript or ProviderTypeOpenTofu.
	Type string `yaml:"type" json:"type"`
	// Script is a script provider's executable.
	Script ProviderScript `yaml:"script" json:"script"`
	// Module is an OpenTofu provider's module.
	Module ProviderModule `yaml:"module" json:"module"`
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

// ProviderModule is an OpenTofu provider's module (§7.3.2): a folder,
// or a module source address OpenTofu fetches.
type ProviderModule struct {
	// Path is the module's folder. A relative path is under
	// storage.data_dir/providers; it is resolved when the configuration
	// is read.
	Path string `yaml:"path" json:"path"`
	// Source is a module source address, such as a registry address or a
	// git URL, that OpenTofu fetches on every call (tofu init
	// -from-module). Only one of Path and Source is set.
	Source string `yaml:"source" json:"source"`
	// Timeout is how long one call may run before it is stopped; 10m
	// when unset or off.
	Timeout Duration `yaml:"timeout" json:"timeout"`
	// Strict marks a database provider's module, which is checked like a
	// script: no links anywhere in it. A declared module may hold links,
	// such as a mounted ConfigMap's, which are followed.
	Strict bool `yaml:"-" json:"-"`
}

// ShownSource is the module's source as it may be shown: without the
// credentials it can carry (RedactModuleSource).
func (m ProviderModule) ShownSource() string { return RedactModuleSource(m.Source) }

// RedactModuleSource hides what a module source address can carry
// secretly: a URL's user and password and its query values become
// "***", as does a query of any other address. A forced getter prefix
// (git::) and the address otherwise stay, so the source can still be
// recognized.
func RedactModuleSource(s string) string {
	prefix, rest := "", s
	if p, r, ok := strings.Cut(s, "::"); ok && !strings.ContainsAny(p, "/:") {
		prefix, rest = p+"::", r
	}
	if strings.Contains(rest, "://") {
		u, err := url.Parse(rest)
		if err != nil {
			return prefix + RedactedValue
		}
		if u.User != nil {
			u.User = url.User(RedactedValue)
		}
		if u.RawQuery != "" {
			q := u.Query()
			for k := range q {
				q[k] = []string{RedactedValue}
			}
			u.RawQuery = q.Encode()
		}
		return prefix + strings.ReplaceAll(u.String(), "%2A%2A%2A", RedactedValue)
	}
	if base, _, ok := strings.Cut(rest, "?"); ok {
		return prefix + base + "?" + RedactedValue
	}
	return s
}

// Timeout returns how long one call to the provider may run.
func (p Provider) Timeout() Duration {
	if p.Type == ProviderTypeOpenTofu {
		return p.Module.Timeout
	}
	return p.Script.Timeout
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
		s, m := &p[i].Script, &p[i].Module
		if s.Path != "" && !filepath.IsAbs(s.Path) {
			s.Path = filepath.Join(dataDir, ProvidersDir, s.Path)
		}
		if m.Path != "" && !filepath.IsAbs(m.Path) {
			m.Path = filepath.Join(dataDir, ProvidersDir, m.Path)
		}
		if s.Timeout == 0 {
			s.Timeout = DefaultProviderTimeout
		}
		if m.Timeout == 0 {
			m.Timeout = DefaultProviderTimeout
		}
	}
}

var envNameRE = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)

// ValidProviderName reports whether s is a valid provider name.
func ValidProviderName(s string) bool { return providerRE.MatchString(s) }

// TofuEnv are the variables Tidepool sets for OpenTofu (§7.3.2), besides
// TF_HTTP_*: its encryption, data and plugin cache folders, its CLI
// configuration and automation settings, and its provider plugins'
// socket folder.
var TofuEnv = []string{"TF_DATA_DIR", "TF_PLUGIN_CACHE_DIR", "TF_ENCRYPTION", "TF_IN_AUTOMATION", "TF_INPUT",
	"TF_CLI_CONFIG_FILE", "PLUGIN_UNIX_SOCKET_DIR"}

// reservedEnv reports whether a provider may not set or pass the
// variable: HOME and TMPDIR are the call's own directory, TIDEPOOL_* is
// the control server's configuration and the call's details, and
// TofuEnv and TF_HTTP_* are how OpenTofu reaches its state.
func reservedEnv(name string) bool {
	u := strings.ToUpper(name)
	return name == "HOME" || name == "TMPDIR" || strings.HasPrefix(u, EnvPrefix) ||
		slices.Contains(TofuEnv, u) || strings.HasPrefix(u, "TF_HTTP_")
}

// ProviderEnvProblem returns what is wrong with a variable name a
// provider sets or passes, or "" when it may.
func ProviderEnvProblem(name string) string {
	switch {
	case !envNameRE.MatchString(name):
		return fmt.Sprintf("%q must be 1-128 letters, digits and _, not starting with a digit", name)
	case reservedEnv(name):
		return fmt.Sprintf("%q is set by Tidepool and can't be given", name)
	case strings.HasPrefix(strings.ToUpper(name), "TF_CLI_ARGS"):
		return fmt.Sprintf("%q adds flags to the OpenTofu commands Tidepool runs, and can't be given", name)
	case strings.EqualFold(name, "TF_PLUGIN_CACHE_MAY_BREAK_DEPENDENCY_LOCK_FILE"):
		return fmt.Sprintf("%q lets OpenTofu skip the lock file's checksums, and can't be given", name)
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
		"JAVA_TOOL_OPTIONS", "NLSPATH", "LOCPATH", "GCONV_PATH", "XDG_DATA_DIRS", "SSL_CERT_FILE", "SSL_CERT_DIR",
		"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY"}
	dangerousEnvPrefixes = []string{"BASH_", "LD_", "DYLD_", "OPENSSL_", "TF_", "CGO_", "GO", "ERL_", "DOTNET_",
		"CORECLR_", "NPM_CONFIG_", "PYTHON", "PERL", "RUBY", "GEM_", "GIT_", "LUA_", "PHP_INI_"}
	dangerousEnvSuffixes = []string{"_OPTS", "_OPTIONS", "_RSH", "_COMMAND", "ASKPASS", "FLAGS", "_CONFIG",
		"_CONFIG_FILE", "CONFIG_HOME", "PATH", "_HOME", "DIR"}
	// safeEnvPrefixes are credentials and inputs that a dangerous prefix
	// would otherwise catch: GOOGLE_* starts with GO, and OpenTofu's
	// variables (TF_VAR_*) and registry tokens (TF_TOKEN_*) start with
	// TF_, whose other variables can point OpenTofu at other plugins
	// (TF_REATTACH_PROVIDERS) or another state, or add flags.
	safeEnvPrefixes = []string{"GOOGLE_", "TF_VAR_", "TF_TOKEN_"}
)

// DangerousEnv reports whether a variable can make the script, or a tool
// it runs, run code or load settings of the setter's choosing (§7.25.1):
// PATH and any *PATH, LD_* and DYLD_*, BASH_*, ENV, SHELLOPTS, the *_OPTS,
// *_OPTIONS and *_FLAGS of runtimes and compilers, *_RSH, *_COMMAND and
// *ASKPASS, *_CONFIG, *_HOME and *DIR locations, PAGER, EDITOR, SHELL, CC,
// GO*, DOTNET_*, TF_* but TF_VAR_* and TF_TOKEN_*, OPENSSL_*, the PYTHON*, PERL*, RUBY*, GIT_*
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
		ch.oneOf(key+".type", d.Type, ProviderTypes...)
		switch d.Type {
		case ProviderTypeScript:
			ch.required(key+".script.path", d.Script.Path)
			if d.Module.Path != "" || d.Module.Source != "" {
				ch.add(key+".module", "is for opentofu providers; a script provider has a script")
			}
		case ProviderTypeOpenTofu:
			if (d.Module.Path == "") == (d.Module.Source == "") {
				ch.add(key+".module", "must set one of path and source")
			}
			if d.Script.Path != "" {
				ch.add(key+".script", "is for script providers; an opentofu provider has a module")
			}
		}
		for _, e := range d.Env {
			checkEnvName(ch, key+".env", e.Name)
		}
		for j, n := range d.PassEnv {
			checkEnvName(ch, fmt.Sprintf("%s.pass_env[%d]", key, j), n)
		}
	}
}
