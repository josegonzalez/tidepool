package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"path/filepath"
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
