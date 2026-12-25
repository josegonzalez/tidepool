package config

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

func defaultConfig(t *testing.T) *Config {
	t.Helper()
	c, err := LoadWith(emptyConfig(t), noEnv)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// TestHostProfileBase checks that an empty spec is host_defaults with
// the defaults block's session limits, previews and job runtime and the
// global recording retention.
func TestHostProfileBase(t *testing.T) {
	t.Parallel()
	c := defaultConfig(t)
	s, err := c.ResolveHostProfile(EmptyHostProfileSpec)
	if err != nil {
		t.Fatal(err)
	}
	if s.Enforcement != "gateway_only" || s.LoginMode != "mapped" || s.Recording != "output_input" || !s.StandingAccess ||
		s.JITMaxDuration != Duration(8*time.Hour) || s.ApprovalsRequired != 1 || s.GrantExpiry != "end" || s.Breakglass || s.Sudo {
		t.Errorf("host defaults = %+v", s.HostDefaults)
	}
	if !slices.Equal(s.Approvers, []string{"admins", "label_approvers"}) {
		t.Errorf("approvers = %v", s.Approvers)
	}
	if s.Sessions.MaxDuration != c.Defaults.Sessions.MaxDuration || s.Previews != c.Defaults.Previews ||
		s.Jobs.MaxRuntime != c.Defaults.Jobs.MaxRuntime || !s.Jobs.Allowed ||
		s.RecordingRetention != c.Retention.Recordings.RetentionTimes() {
		t.Errorf("inherited = %+v", s)
	}
	// The base must not share the configuration's lists.
	s.Approvers[0] = "changed"
	if c.HostDefaults.Approvers[0] != "admins" {
		t.Error("the base shares host_defaults.approvers")
	}
}

// TestHostProfileSpec checks a spec's canonical text, its keys and its
// application.
func TestHostProfileSpec(t *testing.T) {
	t.Parallel()
	c := defaultConfig(t)
	spec, err := ParseHostProfileSpec([]byte(`{"jit_max_duration":"120m","approvers":["label_approvers","admins"],
		"sessions":{"idle_disconnect":"30m","max_duration":null},"jobs":{},"breakglass":true,"description":"Prod"}`))
	if err != nil {
		t.Fatal(err)
	}
	want := `{"approvers":["admins","label_approvers"],"breakglass":true,"description":"Prod","jit_max_duration":"2h","sessions":{"idle_disconnect":"30m"}}`
	if string(spec) != want {
		t.Errorf("spec = %s, want %s", spec, want)
	}
	if got := strings.Join(spec.Keys(), " "); got != "approvers breakglass description jit_max_duration sessions.idle_disconnect" {
		t.Errorf("keys = %s", got)
	}
	s, err := c.ResolveHostProfile(spec)
	if err != nil {
		t.Fatal(err)
	}
	if !s.Breakglass || s.JITMaxDuration != Duration(2*time.Hour) || s.Sessions.IdleDisconnect != Duration(30*time.Minute) ||
		s.Description != "Prod" {
		t.Errorf("settings = %+v", s)
	}
	base, _ := c.ResolveHostProfile(EmptyHostProfileSpec)
	changed := ChangedHostProfileKeys(base, s, EmptyHostProfileSpec, spec)
	if got := strings.Join(changed, " "); got != "approvers breakglass description jit_max_duration sessions.idle_disconnect" {
		t.Errorf("changed = %s", got)
	}
	if v := s.Values(); v["enforcement"] != "gateway_only" {
		t.Errorf("values = %v", v)
	}
	for _, bad := range []string{`[]`, `{} {}`, `nope`} {
		if _, err := ParseHostProfileSpec([]byte(bad)); err == nil {
			t.Errorf("%s parsed", bad)
		}
	}
	if empty, _ := ParseHostProfileSpec([]byte(`{"jobs":{},"sessions":null,"previews":{"rate_limit":{"rps":null}}}`)); empty != EmptyHostProfileSpec {
		t.Errorf("empty = %s", empty)
	}
}

// TestHostProfileProblems checks that every rule names its key.
func TestHostProfileProblems(t *testing.T) {
	t.Parallel()
	c := defaultConfig(t)
	c.Retention.Recordings.Floor.Local = Duration(24 * time.Hour)
	for spec, want := range map[string]string{
		`{"nope":1}`:              "nope: is not a host profile field",
		`{"secret_refs":{}}`:      "secret_refs: is not a host profile field",
		`{"relay_selector":null}`: "relay_selector: is not a host profile field",
		`{"injected_credentials":{"a":{}},"sudo":"yes"}`:     "injected_credentials: is not a host profile field; sudo: must be",
		`{"sessions":{"nope":null}}`:                         "sessions.nope: is not a host profile field",
		`{"enforcement":"open"}`:                             "enforcement: must be one of gateway_only, direct_allowed",
		`{"login_mode":"x"}`:                                 "login_mode: must be one of",
		`{"recording":"all"}`:                                "recording: must be one of",
		`{"jit_max_duration":"0s"}`:                          "jit_max_duration: must be a duration above 0",
		`{"approvers":[]}`:                                   "approvers: must list admins",
		`{"approvers":["bob"]}`:                              "approvers",
		`{"approvers":["admins","admins"]}`:                  `approvers[1]: "admins" is listed twice`,
		`{"approvals_required":3}`:                           "approvals_required: must be 1 or 2",
		`{"grant_expiry":"never"}`:                           "grant_expiry: must be one of",
		`{"sessions":{"max_duration":"0s"}}`:                 "sessions.max_duration",
		`{"previews":{"access":"x"}}`:                        "previews.access",
		`{"previews":{"rate_limit":{"rps":0}}}`:              "previews.rate_limit.rps",
		`{"previews":{"rate_limit":{"burst":0}}}`:            "previews.rate_limit.burst",
		`{"recording_retention":{"local":"0s"}}`:             "recording_retention.local",
		`{"recording_retention":{"local":"1h"}}`:             "recording_retention.local",
		`{"jobs":{"max_runtime":"0s"}}`:                      "jobs.max_runtime",
		`{"description":"` + strings.Repeat("x", 257) + `"}`: "description: must be at most 256",
		`{"sudo":"yes"}`:                                     "sudo: must be true or false",
	} {
		spec, err := ParseHostProfileSpec([]byte(spec))
		if err != nil {
			t.Fatal(err)
		}
		_, err = c.ResolveHostProfile(spec)
		var ve *ValidationError
		if !errors.As(err, &ve) || !strings.Contains(strings.Join(ve.Problems, "; "), want) {
			t.Errorf("%s: %v, want %q", spec, err, want)
		}
	}
}

// TestDuplicateApprover checks that an approver listed twice is one
// problem.
func TestDuplicateApprover(t *testing.T) {
	t.Parallel()
	spec, err := ParseHostProfileSpec([]byte(`{"approvers":["admins","admins"]}`))
	if err != nil {
		t.Fatal(err)
	}
	_, err = defaultConfig(t).ResolveHostProfile(spec)
	var ve *ValidationError
	if !errors.As(err, &ve) || len(ve.Problems) != 1 {
		t.Errorf("problems = %v", err)
	}
}

// TestHostDefaultsProblems checks host_defaults' own keys.
func TestHostDefaultsProblems(t *testing.T) {
	t.Parallel()
	ch := &checker{}
	HostDefaults{Enforcement: "x", LoginMode: "mapped", Recording: "off", JITMaxDuration: 1, Approvers: []string{"admins"},
		ApprovalsRequired: 1, GrantExpiry: "end"}.validate(ch)
	if len(ch.problems) != 1 || !strings.HasPrefix(ch.problems[0], "host_defaults.enforcement:") {
		t.Errorf("problems = %v", ch.problems)
	}
}
