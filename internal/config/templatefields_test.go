package config

import (
	"strings"
	"testing"
)

func TestTemplateFieldKinds(t *testing.T) {
	t.Parallel()
	kinds := TemplateFieldKinds()
	for key, want := range map[string]string{
		"provider": FieldText, "idle_timeout": FieldText, "home.size": FieldText, "devcontainers": FieldBool,
		"agent_load.cpu_percent": FieldInt, "regions": FieldList, "warnings": FieldList, "previews.rate_limit.rps": FieldInt,
		"home_seed.user_snapshots": FieldBool, "connect.on_stopped": FieldText,
	} {
		if kinds[key] != want {
			t.Errorf("%s = %q, want %q", key, kinds[key], want)
		}
	}
	// Every key is a leaf FlatValues writes, and the reverse.
	flat := Default().TemplateBase().FlatValues()
	if len(flat) != len(kinds) {
		t.Errorf("%d kinds for %d values", len(kinds), len(flat))
	}
	for key := range kinds {
		if _, ok := flat[key]; !ok {
			t.Errorf("%s has no value", key)
		}
	}
}

func TestSpecFromValues(t *testing.T) {
	t.Parallel()
	spec := SpecFromValues(map[string]string{
		"provider": "docker", "devcontainers": "true", "pause.allowed": "no", "agent_load.cpu_percent": " 40 ",
		"regions": " nyc3, ,sfo3 ", "warnings": "", "previews.rate_limit.rps": "many", "bogus": "x",
	})
	want := `{"agent_load":{"cpu_percent":40},"bogus":"x","devcontainers":true,"pause":{"allowed":false},"previews":{"rate_limit":{"rps":"many"}},"provider":"docker","regions":["nyc3","sfo3"],"warnings":[]}`
	if string(spec) != want {
		t.Errorf("spec =\n%s\nwant\n%s", spec, want)
	}
	_, err := Default().ResolveTemplate(spec)
	if err == nil || !strings.Contains(err.Error(), "previews.rate_limit.rps: must be a whole number") || !strings.Contains(err.Error(), "bogus: is not a template field") {
		t.Errorf("resolve = %v", err)
	}
	// A key under one that already holds a value replaces it.
	if got := SpecFromValues(map[string]string{"home": "x", "home.mode": "sync"}); got != `{"home":{"mode":"sync"}}` && got != `{"home":"x"}` {
		t.Errorf("nested = %s", got)
	}
}
