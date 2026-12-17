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
`)
	_, err := LoadWith(p, noEnv)
	var ve *ValidationError
	if !errors.As(err, &ve) {
		t.Fatalf("err = %v", err)
	}
	got := strings.Join(ve.Problems, "\n")
	for _, want := range []string{
		"providers[0].name:", "providers[0].type:", "providers[0].script.path: must be set",
		`providers[1].env: "1X"`, `providers[1].env: "HOME" is set by Tidepool`, `providers[1].env: "TIDEPOOL_AUTH_SESSION_SECRET"`,
		`providers[1].pass_env[0]: "tidepool_x"`, `providers[1].pass_env[1]: "TMPDIR"`, `providers[1].pass_env[2]: "A-B"`,
		`providers[2].name: repeats the name "DUP"`,
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in:\n%s", want, got)
		}
	}
	for _, ok := range []string{`"OK"`, `"FINE"`} {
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
		"OPENSSL_CONF", "OPENSSL_ENGINES", "KUBECONFIG", "DOCKER_CONFIG", "AWS_CONFIG_FILE", "XDG_CONFIG_HOME",
		"JAVA_HOME", "ZDOTDIR", "TMPDIR", "GLIBC_TUNABLES", "LESSOPEN", "LESSCLOSE", "NODE_TLS_REJECT_UNAUTHORIZED",
		"ERL_FLAGS", "NPM_CONFIG_PREFIX", "PROMPT_COMMAND", "NODE_PATH", "CLASSPATH", "malloc_conf"} {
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
		"OPTIONS_FILE", "TF_VAR_region", "VSPHERE_SERVER", "VSPHERE_PASSWORD", "ORB_MACHINE"} {
		if DangerousEnv(name) {
			t.Errorf("%s is dangerous", name)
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
