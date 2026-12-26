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
