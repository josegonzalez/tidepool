package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestParseTemplateSpec(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{
		`{}`:                   `{}`,
		`{"b": 1, "a": "<x>"}`: `{"a":"<x>","b":1}`,
		`{"pause": {"max": null}, "image": null}`:   `{}`,
		`{"pause": {"max": "2h", "allowed": null}}`: `{"pause":{"max":"2h"}}`,
		`{"regions": ["a", null]}`:                  `{"regions":["a",null]}`,
		`{"agent_load": {"cpu_percent": 12.0}}`:     `{"agent_load":{"cpu_percent":12.0}}`,
	} {
		got, err := ParseTemplateSpec([]byte(in))
		if err != nil || string(got) != want {
			t.Errorf("ParseTemplateSpec(%s) = %s, %v; want %s", in, got, err, want)
		}
	}
	for _, in := range []string{``, `[]`, `"x"`, `{} {}`, `{`} {
		if _, err := ParseTemplateSpec([]byte(in)); err == nil {
			t.Errorf("ParseTemplateSpec(%q) took it", in)
		}
	}
	if _, err := SpecFromMap(map[string]any{"x": func() {}}); err == nil {
		t.Error("SpecFromMap took a function")
	}
	spec, _ := ParseTemplateSpec([]byte(`{"pause":{"max":"2h","allowed":true},"image":"x","regions":["a"]}`))
	if got := fmt.Sprint(spec.Keys()); got != "[image pause.allowed pause.max regions]" {
		t.Errorf("Keys = %s", got)
	}
	if len(EmptyTemplateSpec.Keys()) != 0 {
		t.Error("the empty spec has keys")
	}
}

func resolve(t *testing.T, c *Config, spec string) (TemplateSettings, error) {
	t.Helper()
	s, err := ParseTemplateSpec([]byte(spec))
	if err != nil {
		t.Fatal(err)
	}
	return c.ResolveTemplate(s)
}

func TestResolveTemplate(t *testing.T) {
	t.Parallel()
	c := Default()
	c.finish()
	s, err := resolve(t, c, `{"provider":"docker","idle_timeout":"2h","pause":{"max":"8h"},
		"warnings":["5m"],"regions":["local","remote"],"home_seed":{"mode":"volume","snapshot":"abcdefghijklmnopqrstuvwxyz"},
		"agent_load":{"cpu_percent":20,"processes":["make"]},"devcontainers":true}`)
	if err != nil {
		t.Fatal(err)
	}
	if s.Provider != "docker" || s.IdleTimeout.Std() != 2*time.Hour || s.Pause.Max.Std() != 8*time.Hour ||
		!s.Pause.Allowed || !s.Pause.HoldsLifetime || s.MaxLifetime.Std() != Day || len(s.Warnings) != 1 ||
		s.Regions[1] != "remote" || s.HomeSeed.Mode != "volume" || s.AgentLoad.CPUPercent != 20 ||
		s.AgentLoad.Processes[0] != "make" || !s.Devcontainers || s.Arch != "amd64" ||
		s.AgentInstall != "cloud_init" || s.Connect.OnStopped != "create" {
		t.Errorf("settings = %+v", s)
	}
	// The defaults in effect are not changed through the settings.
	s.Home.Excludes[0] = "changed"
	if c.Defaults.Home.Excludes[0] != "~/.cache" || len(c.Defaults.Warnings) != 2 {
		t.Error("resolving shared the defaults' lists")
	}
	v := s.Values()
	if v["idle_timeout"] != "2h" || v["home"].(map[string]any)["size"] != "20G" || v["provider"] != "docker" {
		t.Errorf("Values = %v", v)
	}
	if regions, _ := json.Marshal(v["regions"]); string(regions) != `["local","remote"]` {
		t.Errorf("regions = %s", regions)
	}
	base, _ := resolve(t, c, `{"provider":"docker"}`)
	if r, _ := json.Marshal(base.Values()["regions"]); string(r) != "[]" {
		t.Errorf("no regions = %s", r)
	}
	flat := s.FlatValues()
	if flat["pause.max"] != "8h" || flat["regions"] != "local, remote" || flat["devcontainers"] != "true" {
		t.Errorf("FlatValues = %v", flat)
	}
	if got := fmt.Sprint(ChangedKeys(base, s)); !strings.Contains(got, "idle_timeout") || strings.Contains(got, "max_lifetime") {
		t.Errorf("ChangedKeys = %s", got)
	}
	if len(ChangedKeys(s, s)) != 0 {
		t.Error("a template differs from itself")
	}
}

func TestResolveTemplateProblems(t *testing.T) {
	t.Parallel()
	c := Default()
	c.finish()
	for spec, want := range map[string]string{
		`{}`:                                                          "provider: must be set",
		`{"provider":"no spaces"}`:                                    "provider: must be a provider name",
		`{"provider":"d","bogus":1}`:                                  "bogus: is not a template field",
		`{"provider":"d","pause":{"bogus":1}}`:                        "pause.bogus: is not a template field",
		`{"provider":"d","pause":"x"}`:                                "pause: must be an object",
		`{"provider":1}`:                                              "provider: must be text",
		`{"provider":"d","devcontainers":"y"}`:                        "devcontainers: must be true or false",
		`{"provider":"d","agent_load":{"cpu_percent":1.5}}`:           "agent_load.cpu_percent: must be a whole number",
		`{"provider":"d","agent_load":{"cpu_percent":"x"}}`:           "agent_load.cpu_percent: must be a whole number",
		`{"provider":"d","regions":"a"}`:                              "regions: must be a list",
		`{"provider":"d","regions":[1]}`:                              "regions[0]: must be text",
		`{"provider":"d","idle_timeout":5}`:                           "idle_timeout: must be text",
		`{"provider":"d","idle_timeout":"soon"}`:                      `idle_timeout: invalid duration "soon"`,
		`{"provider":"d","idle_timeout":"5m"}`:                        "warnings[0]: must be shorter than idle_timeout",
		`{"provider":"d","description":"a\nb"}`:                       "description: must be at most 256",
		`{"provider":"d","image":"` + strings.Repeat("x", 257) + `"}`: "image: must be at most 256",
		`{"provider":"d","size":"a\tb"}`:                              "size: must be at most 256",
		`{"provider":"d","arch":"x86"}`:                               "arch: must be one of amd64, arm64",
		`{"provider":"d","regions":["a b"]}`:                          "regions[0]: must be a region name",
		`{"provider":"d","regions":["a","a"]}`:                        `regions[1]: "a" is listed twice`,
		`{"provider":"d","agent_install":"magic"}`:                    "agent_install: must be one of prebaked, cloud_init",
		`{"provider":"d","setup_script":"` + strings.Repeat("x", MaxSetupScript+1) + `"}`:                                                                 "setup_script: must be UTF-8",
		`{"provider":"d","home_seed":{"mode":"both"}}`:                                                                                                    "home_seed.mode: must be one of files, volume",
		`{"provider":"d","home_seed":{"mode":"volume","snapshot":"s"},"home":{"mode":"sync"}}`:                                                            "home_seed.mode: volume needs home.mode block",
		`{"provider":"d","home_seed":{"mode":"volume"}}`:                                                                                                  "home_seed.snapshot: must be set unless",
		`{"provider":"d","home_seed":{"snapshot":"s"}}`:                                                                                                   "home_seed.snapshot: applies only",
		`{"provider":"d","home_seed":{"user_snapshots":true}}`:                                                                                            "home_seed.user_snapshots: applies only",
		`{"provider":"d","home_seed":{"snapshot":"a\u0000"}}`:                                                                                             "home_seed.snapshot: must be a snapshot's id",
		`{"provider":"d","connect":{"on_stopped":"wait"}}`:                                                                                                "connect.on_stopped: must be one of",
		`{"provider":"d","home":{"second_server":"require_network"}}`:                                                                                     "require_network needs home.mode network",
		`{"provider":"d","home":{"mode":"network"}}`:                                                                                                      "home_network.mount_script: must be set for home.mode network",
		`{"provider":"d","home":{"mode":"network"},"home_network":{"mount_script":" \n"}}`:                                                                "home_network.mount_script: must be set",
		`{"provider":"d","home_network":{"mount_script":"mount"}}`:                                                                                        `home_network.mount_script: applies only to home.mode network; got "block"`,
		`{"provider":"d","home_network":{"unmount_script":"umount"}}`:                                                                                     "home_network.unmount_script: applies only",
		`{"provider":"d","home_network":{"unreachable":"retry"}}`:                                                                                         "home_network.unreachable: must be one of fail, local",
		`{"provider":"d","home":{"mode":"network"},"home_network":{"mount_script":"a\u0000"}}`:                                                            "home_network.mount_script: must be UTF-8",
		`{"provider":"d","home":{"mode":"network"},"home_network":{"mount_script":"m","unmount_script":"` + strings.Repeat("x", MaxSetupScript+1) + `"}}`: "home_network.unmount_script: must be UTF-8",
	} {
		_, err := resolve(t, c, spec)
		var ve *ValidationError
		if !errors.As(err, &ve) || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: err = %v, want %q", spec, err, want)
		}
	}
	many := make([]string, MaxTemplateRegions+1)
	for i := range many {
		many[i] = fmt.Sprintf("r%d", i)
	}
	b, _ := json.Marshal(map[string]any{"provider": "d", "regions": many})
	if _, err := resolve(t, c, string(b)); err == nil || !strings.Contains(err.Error(), "regions: must have at most") {
		t.Errorf("too many regions: %v", err)
	}
	if _, err := resolve(t, c, `{"provider":"d","home_seed":{"mode":"volume","user_snapshots":true}}`); err != nil {
		t.Errorf("user snapshots alone: %v", err)
	}
	// A network home with its scripts, shared live by the owner's
	// servers, is valid, and unreachable defaults to fail.
	set, err := resolve(t, c, `{"provider":"d","home":{"mode":"network","second_server":"require_network"},
		"home_network":{"mount_script":"mount","unmount_script":"umount","unreachable":"local","credentials":["keytab"]}}`)
	if err != nil || !reflect.DeepEqual(set.HomeNetwork, HomeNetwork{MountScript: "mount", UnmountScript: "umount", Unreachable: "local",
		Credentials: []string{"keytab"}}) {
		t.Errorf("network home = %+v, %v", set.HomeNetwork, err)
	}
	if set, err := resolve(t, c, `{"provider":"d","home":{"mode":"network"},"home_network":{"mount_script":"m"}}`); err != nil ||
		set.HomeNetwork.Unreachable != "fail" || len(set.HomeNetwork.Credentials) != 0 {
		t.Errorf("default = %+v, %v", set.HomeNetwork, err)
	}
	// Credential names are checked, and belong to network homes.
	for name, raw := range map[string]string{
		"credentials elsewhere": `{"provider":"d","home_network":{"credentials":["keytab"]}}`,
		"bad name":              `{"provider":"d","home":{"mode":"network"},"home_network":{"mount_script":"m","credentials":["Key-Tab"]}}`,
		"twice":                 `{"provider":"d","home":{"mode":"network"},"home_network":{"mount_script":"m","credentials":["a","a"]}}`,
		"too many": `{"provider":"d","home":{"mode":"network"},"home_network":{"mount_script":"m",` +
			`"credentials":["a","b","c","d","e","f","g","h","i"]}}`,
	} {
		if _, err := resolve(t, c, raw); err == nil || !strings.Contains(err.Error(), "home_network.credentials") {
			t.Errorf("%s: err = %v", name, err)
		}
	}
}

// sampleValue returns a valid JSON value for a template field of type t.
func sampleValue(t reflect.Type) any {
	switch {
	case t == reflect.TypeFor[Duration]():
		return "1m"
	case t == reflect.TypeFor[Size]():
		return "1G"
	case t.Kind() == reflect.Struct:
		m := map[string]any{}
		for k, f := range specFields(t) {
			m[k] = sampleValue(f.Type)
		}
		return m
	case t.Kind() == reflect.Slice:
		return []any{sampleValue(t.Elem())}
	case t.Kind() == reflect.Map:
		return map[string]any{"NAME": sampleValue(t.Elem())}
	case t.Kind() == reflect.String:
		return "x"
	case t.Kind() == reflect.Bool:
		return true
	case t.Kind() == reflect.Int:
		return 1
	}
	panic(t.Kind().String())
}

// TestEveryTemplateField sets every field, so a field of a kind the spec
// can't set fails here rather than in a running server.
func TestEveryTemplateField(t *testing.T) {
	t.Parallel()
	c := Default()
	c.finish()
	spec, err := SpecFromMap(sampleValue(reflect.TypeFor[TemplateSettings]()).(map[string]any))
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.ResolveTemplate(spec)
	if err != nil && strings.Contains(err.Error(), "not a template field") {
		t.Errorf("err = %v", err)
	}
	if len(spec.Keys()) < 40 {
		t.Errorf("only %d keys", len(spec.Keys()))
	}
}

func TestIsPolicyKey(t *testing.T) {
	t.Parallel()
	for key, want := range map[string]bool{"idle_timeout": true, "pause.max": true, "warnings[0]": true,
		"connect.on_stopped": true, "image": false, "home.mode": false, "regions": false} {
		if IsPolicyKey(key) != want {
			t.Errorf("IsPolicyKey(%s) = %t", key, !want)
		}
	}
}

func TestTemplatesFromFile(t *testing.T) {
	t.Parallel()
	c, err := LoadWith(writeConfig(t, `
defaults:
  idle_timeout: 3h
templates:
  - name: go-dev
    description: Go development
    provider: docker
    regions: [local]
    pause: { max: 2h }
  - name: plain
    provider: docker
`), noEnv)
	if err != nil {
		t.Fatal(err)
	}
	tpl, ok := c.Templates.Find("GO-DEV")
	if !ok || tpl.Name != "go-dev" || tpl.Spec != `{"description":"Go development","pause":{"max":"2h"},"provider":"docker","regions":["local"]}` {
		t.Fatalf("template = %+v", tpl)
	}
	if _, ok := c.Templates.Find("nope"); ok {
		t.Error("found a template that isn't declared")
	}
	s, err := c.ResolveTemplate(tpl.Spec)
	if err != nil || s.IdleTimeout.Std() != 3*time.Hour {
		t.Errorf("settings = %+v, %v", s, err)
	}
	if got := effectiveFlat(c)["templates"]; !strings.Contains(got, "go-dev") {
		t.Errorf("effective view = %q", got)
	}
}

func TestTemplatesFromEnv(t *testing.T) {
	t.Parallel()
	c, err := LoadWith(emptyConfig(t), envMap(map[string]string{
		"TIDEPOOL_TEMPLATES": `[{"name":"go","provider":"docker","idle_timeout":"2h"}]`,
	}))
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Templates) != 1 || c.Templates[0].Spec != `{"idle_timeout":"2h","provider":"docker"}` {
		t.Errorf("templates = %+v", c.Templates)
	}
	for _, env := range []string{`{}`, `[{"provider":"docker"}]`} {
		if _, err := LoadWith(emptyConfig(t), envMap(map[string]string{"TIDEPOOL_TEMPLATES": env})); err == nil ||
			!strings.Contains(err.Error(), "TIDEPOOL_TEMPLATES") {
			t.Errorf("%s: err = %v", env, err)
		}
	}
}

func TestTemplatesValidation(t *testing.T) {
	t.Parallel()
	_, err := LoadWith(writeConfig(t, `
templates:
  - name: " bad"
    provider: d
  - name: dup
    provider: d
  - name: DUP
    provider: d
  - name: wrong
    provider: d
    idle_timeout: never
`), noEnv)
	var ve *ValidationError
	if !errors.As(err, &ve) {
		t.Fatalf("err = %v", err)
	}
	for _, want := range []string{"templates[0].name", "templates[2].name", "templates[3].idle_timeout"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("missing %s in %s", want, err)
		}
	}
	for _, doc := range []string{"templates:\n  - just-a-name\n", "templates:\n  - provider: d\n", "templates:\n  - name: x\n    f: .inf\n"} {
		if _, err := LoadWith(writeConfig(t, doc), noEnv); err == nil {
			t.Errorf("%q loaded", doc)
		}
	}
}

func TestTemplateSecretsRefreshInterval(t *testing.T) {
	t.Parallel()
	for in, ok := range map[string]bool{"off": true, "15m": true, "36h": true, "7d": true, "14m": false, "8d": false} {
		set, err := resolve(t, Default(), `{"provider":"d","secrets":{"refresh_interval":"`+in+`"}}`)
		if refused := err != nil && strings.Contains(err.Error(), "secrets.refresh_interval: must be off, or from 15m to 7d"); refused == ok {
			t.Errorf("%s: %v", in, err)
		}
		if want, _ := ParseDuration(in); set.Secrets.RefreshInterval.Std() != want {
			t.Errorf("%s = %v", in, set.Secrets)
		}
	}
}
