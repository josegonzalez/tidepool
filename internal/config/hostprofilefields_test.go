package config

import (
	"encoding/json"
	"slices"
	"testing"

	"github.com/josegonzalez/tidepool/internal/homeseed"
	"github.com/josegonzalez/tidepool/internal/secrets"
)

func TestHostProfileSpecFromValues(t *testing.T) {
	t.Parallel()
	got := HostProfileSpecFromValues(map[string]string{"approvers": "label_approvers, admins", "approvals_required": "2", "sudo": "true",
		"sessions.max_duration": "120m", "jobs.allowed": "false"})
	want, err := ParseHostProfileSpec([]byte(`{"approvals_required":2,"approvers":["admins","label_approvers"],"jobs":{"allowed":false},"sessions":{"max_duration":"2h"},"sudo":true}`))
	if err != nil || got != want {
		t.Errorf("spec = %s, want %s (%v)", got, want, err)
	}
	if got := HostProfileSpecFromValues(nil); got != EmptyHostProfileSpec {
		t.Errorf("no values = %s", got)
	}
	kinds := HostProfileFieldKinds()
	for key, want := range map[string]string{"approvers": FieldList, "sudo": FieldBool, "approvals_required": FieldInt, "previews.rate_limit.rps": FieldInt, "jit_max_duration": FieldText} {
		if kinds[key] != want {
			t.Errorf("%s is %q, want %s", key, kinds[key], want)
		}
	}
}

// TestNumbersOfForms checks that a number a form gives is set however it is
// written, and that values that make no spec don't make an empty one.
func TestNumbersOfForms(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{"010": "10", "+10": "10", "-0": "0", " 7 ": "7", "1e3": `"1e3"`, "0x10": `"0x10"`} {
		if got := HostProfileSpecFromValues(map[string]string{"approvals_required": in}); string(got) != `{"approvals_required":`+want+`}` {
			t.Errorf("profile, %q = %s", in, got)
		}
		if got := SpecFromValues(map[string]string{"snapshots.keep": in}); string(got) != `{"snapshots":{"keep":`+want+`}}` {
			t.Errorf("template, %q = %s", in, got)
		}
	}
	bad := map[string]any{"approvals_required": json.Number("010")}
	if text, err := canonicalJSON(hostProfileType, bad); err == nil || text != "" {
		t.Errorf("no JSON = %q, %v", text, err)
	}
	none := TemplateSpec("")
	if none.WithHomeFiles([]homeseed.File{{Path: "a"}}) != "" || none.WithSecretRefs([]secrets.Ref{{Name: "a"}}) != "" {
		t.Error("no spec becomes one")
	}
}

func TestUnknownHostProfileKeys(t *testing.T) {
	t.Parallel()
	got := HostProfileSpec(`{"jobs":{"allowed":true,"tries":{"most":2}},"previews":5,"relay_selector":{},"sudo":true}`).UnknownKeys()
	if want := []string{"jobs.tries", "previews", "relay_selector"}; !slices.Equal(got, want) {
		t.Errorf("unknown keys = %v, want %v", got, want)
	}
}

// TestUnknownTemplateKeys: fields in a list's entries are named with the entry,
// and the names in provider_options are the provider's, so none is unknown.
func TestUnknownTemplateKeys(t *testing.T) {
	t.Parallel()
	for spec, want := range map[TemplateSpec][]string{
		`{"home_files":[{"path":"a"},{"path":"b","owner":"x"},"c"],"pool":{"mode":"off","burst":{"most":2}},"relay":{},"secret_refs":[{"name":"a","ttl":"1h"}]}`: {
			"home_files[1].owner", "pool.burst", "relay", "secret_refs[0].ttl"},
		`{"provider":"docker","provider_options":{"x":"y"},"regions":["a"]}`: nil,
		// A known field with a value of another kind isn't unknown, nor is what
		// a list of texts holds.
		`{"home_files":5,"pool":5,"previews":{"rate_limit":[]},"secret_refs":{"a":1}}`: nil,
		`{"pool":{"schedule":["daily 08:00-18:00 3",{"from":"08:00"}]}}`:               nil,
		"": nil,
	} {
		if got := spec.UnknownKeys(); !slices.Equal(got, want) {
			t.Errorf("unknown keys of %s = %v, want %v", spec, got, want)
		}
	}
}
