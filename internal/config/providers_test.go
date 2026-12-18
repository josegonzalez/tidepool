package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestProvidersFromFile(t *testing.T) {
	t.Parallel()
	p := writeConfig(t, `
storage:
  data_dir: /srv/tidepool
providers:
  - name: docker
    type: script
    script:
      path: docker/provider.sh
    env:
      DOCKER_HOST: unix:///var/run/docker.sock
      API_TOKEN: very-secret
    pass_env: [AWS_PROFILE]
  - name: do
    type: script
    script: { path: /opt/do.sh, timeout: 30m }
`)
	c, err := LoadWith(p, noEnv)
	if err != nil {
		t.Fatal(err)
	}
	d, ok := c.Providers.Find("DOCKER")
	if !ok {
		t.Fatal("docker not found")
	}
	if d.Script.Path != filepath.Join("/srv/tidepool", ProvidersDir, "docker/provider.sh") || d.Script.Timeout != DefaultProviderTimeout {
		t.Errorf("docker = %+v", d)
	}
	if len(d.Env) != 2 || d.Env[0].Name != "API_TOKEN" || d.Env[0].Value.Reveal() != "very-secret" || d.Env[1].Name != "DOCKER_HOST" {
		t.Errorf("env = %+v", d.Env)
	}
	if len(d.PassEnv) != 1 || d.PassEnv[0] != "AWS_PROFILE" {
		t.Errorf("pass_env = %v", d.PassEnv)
	}
	do, _ := c.Providers.Find("do")
	if do.Script.Path != "/opt/do.sh" || do.Script.Timeout.Std() != 30*time.Minute {
		t.Errorf("do = %+v", do)
	}
	if _, ok := c.Providers.Find("aws"); ok {
		t.Error("found a provider that isn't declared")
	}

	// The secret shows nowhere a configuration is logged or encoded.
	var buf bytes.Buffer
	slog.New(slog.NewJSONHandler(&buf, nil)).Info("loaded", "config", c, "providers", c.Providers)
	fmt.Fprintf(&buf, "%v %+v %#v", *c, c.Providers, c.Providers)
	j, _ := json.Marshal(c)
	buf.Write(j)
	if strings.Contains(buf.String(), "very-secret") {
		t.Errorf("output shows the secret: %s", buf.String())
	}
	eff := c.Effective()["providers"].([]any)[0].(map[string]any)
	env := eff["env"].([]any)
	if env[0].(map[string]any)["name"] != "API_TOKEN" || env[0].(map[string]any)["value"] != RedactedValue ||
		eff["name"] != "docker" || eff["script"].(map[string]any)["timeout"] != "10m" {
		t.Errorf("effective = %v", eff)
	}
	if r := c.Redacted(); r.Providers[0].Env[0].Value != RedactedValue || r.Providers[0].Script.Path != d.Script.Path {
		t.Errorf("redacted = %+v", r.Providers[0])
	}
}

func TestProvidersFromEnv(t *testing.T) {
	t.Parallel()
	c, err := LoadWith(emptyConfig(t), envMap(map[string]string{
		"TIDEPOOL_PROVIDERS": `[{"name":"x","type":"script","script":{"path":"/x.sh","timeout":"1m"},"env":{"K":"v"}}]`,
	}))
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Providers) != 1 || c.Providers[0].Script.Timeout.Std() != time.Minute || c.Providers[0].Env[0].Value.Reveal() != "v" {
		t.Errorf("providers = %+v", c.Providers)
	}
	for _, bad := range []string{`[{"name":"x","bogus":1}]`, `[{"name":"x","env":{"K":1}}]`} {
		_, err = LoadWith(emptyConfig(t), envMap(map[string]string{"TIDEPOOL_PROVIDERS": bad}))
		if err == nil || !strings.Contains(err.Error(), "TIDEPOOL_PROVIDERS") {
			t.Errorf("%s: err = %v", bad, err)
		}
	}
	// No providers is an empty list.
	c, err = LoadWith(emptyConfig(t), noEnv)
	if err != nil || c.Providers == nil {
		t.Errorf("providers = %#v, %v", c.Providers, err)
	}
}

func TestProvidersValidation(t *testing.T) {
	t.Parallel()
	p := writeConfig(t, `
providers:
  - name: "-bad"
    type: tofu
    script: { timeout: off }
  - name: dup
    type: script
    script: { path: /a }
    env: { "1X": a, HOME: b, TIDEPOOL_AUTH_SESSION_SECRET: c, OK: d }
    pass_env: [tidepool_x, TMPDIR, "A-B", FINE]
  - name: DUP
    type: script
    script: { path: /b }
  - name: tofu-none
    type: opentofu
    script: { path: /s }
    env: { TF_HTTP_ADDRESS: a, tf_encryption: b, TF_DATA_DIR: c, TF_VAR_ok: d, TF_CLI_ARGS_apply: e,
      TF_PLUGIN_CACHE_MAY_BREAK_DEPENDENCY_LOCK_FILE: f, plugin_unix_socket_dir: g }
  - name: tofu-both
    type: opentofu
    module: { path: a, source: b }
  - name: script-module
    type: script
    script: { path: /s }
    module: { source: x }
`)
	_, err := LoadWith(p, noEnv)
	var ve *ValidationError
	if !errors.As(err, &ve) {
		t.Fatalf("err = %v", err)
	}
	got := strings.Join(ve.Problems, "\n")
	for _, want := range []string{
		"providers[0].name:", "providers[0].type:",
		"providers[3].module: must set one of path and source", "providers[3].script: is for script providers",
		`providers[3].env: "TF_HTTP_ADDRESS" is set by Tidepool`, `providers[3].env: "tf_encryption" is set by Tidepool`,
		`providers[3].env: "TF_DATA_DIR" is set by Tidepool`, `providers[3].env: "TF_CLI_ARGS_apply" adds flags`,
		`providers[3].env: "TF_PLUGIN_CACHE_MAY_BREAK_DEPENDENCY_LOCK_FILE" lets OpenTofu skip`,
		`providers[3].env: "plugin_unix_socket_dir" is set by Tidepool`,
		"providers[4].module: must set one of path and source", "providers[5].module: is for opentofu providers",
		`providers[1].env: "1X"`, `providers[1].env: "HOME" is set by Tidepool`, `providers[1].env: "TIDEPOOL_AUTH_SESSION_SECRET"`,
		`providers[1].pass_env[0]: "tidepool_x"`, `providers[1].pass_env[1]: "TMPDIR"`, `providers[1].pass_env[2]: "A-B"`,
		`providers[2].name: repeats the name "DUP"`,
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in:\n%s", want, got)
		}
	}
	for _, ok := range []string{`"OK"`, `"FINE"`, "TF_VAR_ok"} {
		if strings.Contains(got, ok) {
			t.Errorf("%s refused:\n%s", ok, got)
		}
	}
}

func TestProvidersAllowedEnv(t *testing.T) {
	t.Parallel()
	p := writeConfig(t, "providers_allowed_env: [DOCKER_HOST, AWS_ACCESS_KEY_ID, BASH_ENV, shellopts, LD_PRELOAD, NODE_OPTIONS, HOME, 1X]\n")
	_, err := LoadWith(p, noEnv)
	var ve *ValidationError
	if !errors.As(err, &ve) {
		t.Fatalf("err = %v", err)
	}
	got := strings.Join(ve.Problems, "\n")
	for _, want := range []string{
		`providers_allowed_env[2]: "BASH_ENV" can make a script run other code`, `providers_allowed_env[3]: "shellopts"`,
		`providers_allowed_env[4]: "LD_PRELOAD"`, `providers_allowed_env[5]: "NODE_OPTIONS"`,
		`providers_allowed_env[6]: "HOME" is set by Tidepool`, `providers_allowed_env[7]: "1X" must be`,
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in:\n%s", want, got)
		}
	}
	if strings.Contains(got, "[0]") || strings.Contains(got, "[1]") {
		t.Errorf("an allowed name was refused:\n%s", got)
	}
	c, err := LoadWith(emptyConfig(t), envMap(map[string]string{"TIDEPOOL_PROVIDERS_ALLOWED_ENV": "DOCKER_HOST, AWS_REGION"}))
	if err != nil || !slices.Equal(c.ProvidersAllowedEnv, []string{"DOCKER_HOST", "AWS_REGION"}) {
		t.Errorf("from the environment = %v, %v", c.ProvidersAllowedEnv, err)
	}
}

func TestDangerousEnv(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"PATH", "BASH_ENV", "ENV", "SHELLOPTS", "BASHOPTS", "PS4", "LD_PRELOAD", "LD_LIBRARY_PATH",
		"DYLD_INSERT_LIBRARIES", "NODE_OPTIONS", "JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS", "PYTHONPATH", "PYTHONSTARTUP",
		"PERL5OPT", "PERL5LIB", "RUBYOPT", "GIT_SSH_COMMAND", "BASH_FUNC_x%%", "ifs", "Path",
		// Values that run code, name a program or load settings.
		"JAVA_OPTS", "MAVEN_OPTS", "RSYNC_RSH", "CVS_RSH", "SSH_ASKPASS", "SUDO_ASKPASS", "GIT_ASKPASS", "PAGER", "MANPAGER",
		"EDITOR", "VISUAL", "BROWSER", "SHELL", "CC", "CXX", "CFLAGS", "LDFLAGS", "GOFLAGS", "GOPROXY", "CGO_LDFLAGS",
		"DOTNET_STARTUP_HOOKS", "CORECLR_PROFILER", "TF_CLI_ARGS", "TF_CLI_ARGS_apply", "TF_CLI_CONFIG_FILE",
		"TF_REATTACH_PROVIDERS", "TF_ENCRYPTION", "TF_HTTP_ADDRESS", "TF_WORKSPACE", "TF_LOG", "tf_cli_args",
		"OPENSSL_CONF", "OPENSSL_ENGINES", "KUBECONFIG", "DOCKER_CONFIG", "AWS_CONFIG_FILE", "XDG_CONFIG_HOME",
		"JAVA_HOME", "ZDOTDIR", "TMPDIR", "GLIBC_TUNABLES", "LESSOPEN", "LESSCLOSE", "NODE_TLS_REJECT_UNAUTHORIZED",
		"ERL_FLAGS", "NPM_CONFIG_PREFIX", "PROMPT_COMMAND", "NODE_PATH", "CLASSPATH", "malloc_conf",
		// Where TLS trust, data files and proxies come from.
		"XDG_DATA_DIRS", "SSL_CERT_FILE", "SSL_CERT_DIR", "HTTP_PROXY", "https_proxy", "ALL_PROXY", "no_proxy"} {
		if !DangerousEnv(name) {
			t.Errorf("%s isn't dangerous", name)
		}
	}
	// The credentials and endpoints providers take still pass.
	for _, name := range []string{"DOCKER_HOST", "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "AWS_REGION",
		"AWS_DEFAULT_REGION", "AWS_PROFILE", "DIGITALOCEAN_TOKEN", "DIGITALOCEAN_ACCESS_TOKEN", "HCLOUD_TOKEN", "LINODE_TOKEN",
		"VULTR_API_KEY", "SCW_ACCESS_KEY", "SCW_SECRET_KEY", "ARM_CLIENT_ID", "ARM_CLIENT_SECRET", "ARM_TENANT_ID",
		"ARM_SUBSCRIPTION_ID", "AZURE_CLIENT_SECRET", "GOOGLE_CREDENTIALS", "GOOGLE_PROJECT", "CLOUDSDK_CORE_PROJECT",
		"OS_PASSWORD", "OS_AUTH_URL", "OS_USERNAME", "PROXMOX_URL", "PROXMOX_TOKEN", "INCUS_REMOTE", "API_TOKEN",
		"OPTIONS_FILE", "TF_VAR_region", "TF_TOKEN_app_terraform_io", "VSPHERE_SERVER", "VSPHERE_PASSWORD", "ORB_MACHINE"} {
		if DangerousEnv(name) {
			t.Errorf("%s is dangerous", name)
		}
	}
}

func TestRedactModuleSource(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{
		"":                       "",
		"example/mod/aws":        "example/mod/aws",
		"github.com/org/mod":     "github.com/org/mod",
		"git@github.com:org/mod": "git@github.com:org/mod",
		"git::https://user:pass@git.example.com/mod.git?ref=v1.2":    "git::https://***@git.example.com/mod.git?ref=***",
		"https://example.com/mod.zip?token=abc":                      "https://example.com/mod.zip?token=***",
		"s3::https://s3.amazonaws.com/b/mod.zip?aws_access_key_id=k": "s3::https://s3.amazonaws.com/b/mod.zip?aws_access_key_id=***",
		"github.com/org/mod?ref=secret":                              "github.com/org/mod?***",
		"git::https://%zz":                                           "git::***",
	} {
		if got := (ProviderModule{Source: in}).ShownSource(); got != want {
			t.Errorf("%q = %q, want %q", in, got, want)
		}
	}
}

func TestProvidersEnvShape(t *testing.T) {
	t.Parallel()
	p := writeConfig(t, `
providers:
  - name: x
    type: script
    script: { path: /x }
    env: [A, B]
`)
	if _, err := LoadWith(p, noEnv); err == nil || !strings.Contains(err.Error(), "mapping") {
		t.Errorf("err = %v", err)
	}
	b, err := json.Marshal(EnvVars{{Name: "A", Value: "secret"}})
	if err != nil || string(b) != `{"A":"***"}` {
		t.Errorf("json = %s, %v", b, err)
	}
	if !ValidProviderName("do-1.prod") || ValidProviderName("") || ValidProviderName("a b") {
		t.Error("ValidProviderName is wrong")
	}
}

func TestProviderModules(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	p := writeConfig(t, "storage: {data_dir: "+dir+"}\nproviders:\n"+
		"  - {name: a, type: opentofu, module: {path: do, timeout: 5m}}\n"+
		"  - {name: b, type: opentofu, module: {source: /abs/mod}}\n"+
		"  - {name: c, type: opentofu, module: {path: /abs/dir}}\n"+
		"  - {name: d, type: script, script: {path: s.sh, timeout: 1m}}\n")
	c, err := LoadWith(p, noEnv)
	if err != nil {
		t.Fatal(err)
	}
	a, b, cc, d := c.Providers[0], c.Providers[1], c.Providers[2], c.Providers[3]
	if a.Module.Path != filepath.Join(dir, "providers", "do") || a.Timeout() != Duration(5*time.Minute) {
		t.Errorf("a = %+v", a)
	}
	if b.Module.Source != "/abs/mod" || b.Module.Path != "" || b.Timeout() != DefaultProviderTimeout {
		t.Errorf("b = %+v", b)
	}
	if cc.Module.Path != "/abs/dir" {
		t.Errorf("c = %+v", cc)
	}
	if d.Timeout() != Duration(time.Minute) {
		t.Errorf("d = %+v", d)
	}
}

func TestStateKeyPath(t *testing.T) {
	t.Parallel()
	if got := (OpenTofu{}).StateKeyPath("/d"); got != "/d/keys/tofu-state.key" {
		t.Errorf("default = %s", got)
	}
	if got := (OpenTofu{StateKeyFile: "/k"}).StateKeyPath("/d"); got != "/k" {
		t.Errorf("set = %s", got)
	}
}

func TestProvidersReload(t *testing.T) {
	t.Parallel()
	p := writeConfig(t, "providers: [{name: a, type: script, script: {path: /a}}]\n")
	m, err := NewManager(p, noEnv)
	if err != nil {
		t.Fatal(err)
	}
	rewrite(t, p, "providers: [{name: a, type: script, script: {path: /b}}]\n")
	res, err := m.Reload()
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Applied) != 1 || res.Applied[0] != "providers" || m.Current().Providers[0].Script.Path != "/b" {
		t.Errorf("reload = %+v", res)
	}
}
