package config

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
)

func TestTemplateProviderOptions(t *testing.T) {
	t.Parallel()
	c := Default()
	c.finish()
	s, err := resolve(t, c, `{"provider":"docker","provider_options":{"runtime":"runsc","storage":"volume"}}`)
	if err != nil {
		t.Fatal(err)
	}
	if s.ProviderOptions["runtime"] != "runsc" || len(s.ProviderOptions) != 2 {
		t.Errorf("options = %v", s.ProviderOptions)
	}
	if got := s.FlatValues()["provider_options"]; got != "runtime=runsc\nstorage=volume" {
		t.Errorf("flat = %q", got)
	}
	if got, ok := s.Values()["provider_options"].(ProviderOptions); !ok || got["storage"] != "volume" {
		t.Errorf("values = %#v", s.Values()["provider_options"])
	}
	// Unset, the options are an empty object rather than null.
	base := c.TemplateBase()
	base.ProviderOptions = nil
	if b, _ := json.Marshal(base.Values()["provider_options"]); string(b) != "{}" {
		t.Errorf("unset options = %s", b)
	}
	if got := c.TemplateBase().FlatValues()["provider_options"]; got != "" {
		t.Errorf("default = %q", got)
	}

	// The options are one key, for the editor and for what a version
	// changes.
	spec, _ := ParseTemplateSpec([]byte(`{"provider":"d","provider_options":{"a":"1","b":"2"},"bogus":{"x":{"y":1}}}`))
	if got := spec.Keys(); !slices.Equal(got, []string{"bogus.x.y", "provider", "provider_options"}) {
		t.Errorf("keys = %v", got)
	}
	other, _ := resolve(t, c, `{"provider":"docker","provider_options":{"runtime":"runc"}}`)
	if got := ChangedKeys(s, other); !slices.Equal(got, []string{"provider_options"}) {
		t.Errorf("changed = %v", got)
	}
	if IsPolicyKey("provider_options") {
		t.Error("provider_options is policy")
	}
}

func TestTemplateProviderOptionsInvalid(t *testing.T) {
	t.Parallel()
	c := Default()
	c.finish()
	many := map[string]string{}
	for i := range MaxProviderOptions + 1 {
		many[fmt.Sprintf("o%d", i)] = "x"
	}
	b, _ := json.Marshal(map[string]any{"provider": "d", "provider_options": many})
	for spec, want := range map[string]string{
		`{"provider":"d","provider_options":"runtime=runc"}`:                                 "provider_options: must be an object",
		`{"provider":"d","provider_options":{"runtime":1}}`:                                  "provider_options.runtime: must be text",
		`{"provider":"d","provider_options":{"9lives":"x"}}`:                                 "provider_options.9lives: the name must be",
		`{"provider":"d","provider_options":{"a-b":"x"}}`:                                    "provider_options.a-b: the name must be",
		`{"provider":"d","provider_options":{"runtime":""}}`:                                 "provider_options.runtime: must be 1-256 characters",
		`{"provider":"d","provider_options":{"runtime":"a\nb"}}`:                             "provider_options.runtime: must be 1-256 characters",
		`{"provider":"d","provider_options":{"runtime":" runc"}}`:                            "provider_options.runtime: must not start or end with a space",
		`{"provider":"d","provider_options":{"runtime":"runc "}}`:                            "provider_options.runtime: must not start or end with a space",
		`{"provider":"d","provider_options":{"runtime":"` + strings.Repeat("x", 257) + `"}}`: "provider_options.runtime: must be 1-256",
		string(b): "provider_options: must have at most 32 options",
	} {
		if _, err := resolve(t, c, spec); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%.60s: err = %v, want %q", spec, err, want)
		}
	}
}

func TestProviderOptionLines(t *testing.T) {
	t.Parallel()
	spec := SpecFromValues(map[string]string{"provider": "d", "provider_options": " storage = bind \r\n\nruntime=runsc=x\nflag\n"})
	if want := `{"provider":"d","provider_options":{"flag":"","runtime":"runsc=x","storage":"bind"}}`; string(spec) != want {
		t.Errorf("spec = %s, want %s", spec, want)
	}
	// Blank lines alone set nothing, so the options inherit.
	if spec := SpecFromValues(map[string]string{"provider_options": "\n \n"}); spec != EmptyTemplateSpec {
		t.Errorf("blank = %s", spec)
	}
	if got := NormalizeOptionLines("b=2\n a = 1\n\n"); got != "a=1\nb=2" {
		t.Errorf("normalized = %q", got)
	}
	if TemplateFieldKinds()["provider_options"] != FieldMap {
		t.Error("provider_options isn't a map field")
	}
}
