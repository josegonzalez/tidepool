package config

import (
	"encoding/json"
	"log/slog"
	"strings"
	"testing"
)

func TestSpecCanonical(t *testing.T) {
	t.Parallel()
	// The same settings in other spellings and orders make the same spec.
	a, err := ParseTemplateSpec([]byte(`{"idle_timeout":"120m","warnings":["1m","15m"],"activity_signals":["sessions","input"],
		"home":{"size":"20480M","excludes":["b","a"]},"agent_load":{"processes":["make","go"]},"regions":["sfo3","nyc3"],
		"setup_script":"echo hi\r\necho bye\r\n"}`))
	if err != nil {
		t.Fatal(err)
	}
	b, err := ParseTemplateSpec([]byte(`{"idle_timeout":"2h","warnings":["15m","1m"],"activity_signals":["input","sessions"],
		"home":{"size":"20G","excludes":["a","b"]},"agent_load":{"processes":["go","make"]},"regions":["sfo3","nyc3"],
		"setup_script":"echo hi\necho bye\n"}`))
	if err != nil {
		t.Fatal(err)
	}
	if a != b {
		t.Errorf("specs differ:\n%s\n%s", a, b)
	}
	if !strings.Contains(string(a), `"regions":["sfo3","nyc3"]`) {
		t.Errorf("regions were reordered: %s", a)
	}

	// Values that don't parse, or are of the wrong kind, are kept for
	// validation to report.
	c, err := ParseTemplateSpec([]byte(`{"idle_timeout":"soon","max_lifetime":5,"warnings":["x",3,"1m"],"activity_signals":"input",
		"home":"big","setup_script":7}`))
	if err != nil {
		t.Fatal(err)
	}
	want := `{"activity_signals":"input","home":"big","idle_timeout":"soon","max_lifetime":5,"setup_script":7,"warnings":["1m","x",3]}`
	if string(c) != want {
		t.Errorf("spec = %s, want %s", c, want)
	}
}

func TestSpecRedacted(t *testing.T) {
	t.Parallel()
	spec, _ := ParseTemplateSpec([]byte(`{"provider":"docker","setup_script":"export TOKEN=hunter2"}`))
	red := string(spec.Redacted())
	if strings.Contains(red, "hunter2") || !strings.Contains(red, `"size":20`) || !strings.Contains(red, `"sha256":"`) {
		t.Errorf("redacted = %s", red)
	}
	plain, _ := ParseTemplateSpec([]byte(`{"provider":"docker"}`))
	if plain.Redacted() != plain {
		t.Errorf("redacted = %s", plain.Redacted())
	}
	if m := spec.AuditMap(); m["provider"] != "docker" || m["setup_script"].(map[string]any)["size"] != json.Number("20") {
		t.Errorf("audit map = %v", m)
	}
	if m := plain.AuditMap(); m["setup_script"] != nil {
		t.Errorf("audit map = %v", m)
	}
	// A network home's scripts are redacted too, and stored with LF line
	// endings.
	net, err := ParseTemplateSpec([]byte(`{"provider":"docker","home":{"mode":"network"},
		"home_network":{"mount_script":"mount -o password=hunter2\r\n","unmount_script":"umount secret-share","unreachable":"local"}}`))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(net), `"mount_script":"mount -o password=hunter2\n"`) {
		t.Errorf("spec = %s", net)
	}
	red = string(net.Redacted())
	if strings.Contains(red, "hunter2") || strings.Contains(red, "secret-share") || !strings.Contains(red, `"unreachable":"local"`) ||
		strings.Count(red, `"sha256":"`) != 2 {
		t.Errorf("redacted = %s", red)
	}
	m := net.AuditMap()
	hn, _ := m["home_network"].(map[string]any)
	if mount, _ := hn["mount_script"].(map[string]any); mount["size"] != json.Number("26") || hn["unreachable"] != "local" {
		t.Errorf("audit map = %v", m)
	}
	// A home_network that isn't an object is left for validation.
	odd, _ := ParseTemplateSpec([]byte(`{"provider":"docker","home_network":"x"}`))
	if odd.Redacted() != odd {
		t.Errorf("redacted = %s", odd.Redacted())
	}

	// The configuration's log value shows a declared template without its
	// script.
	c := validDefault()
	c.Templates = Templates{{Name: "go", Spec: spec}}
	var buf strings.Builder
	slog.New(slog.NewJSONHandler(&buf, nil)).Info("config", slog.Any("config", c))
	if strings.Contains(buf.String(), "hunter2") || !strings.Contains(buf.String(), "docker") {
		t.Errorf("log = %s", buf.String())
	}
}

func TestParseSchedule(t *testing.T) {
	t.Parallel()
	for _, s := range []string{"off", "@daily", "0 3 * * *", "*/15 0-6,22-23 1 jan-mar MON-fri", "0 0 * * 7", "0 0 1-31/2 * sun"} {
		if err := ParseSchedule(s); err != nil {
			t.Errorf("%q: %v", s, err)
		}
	}
	for _, s := range []string{"", "daily", "* * * *", "60 * * * *", "* * 0 * *", "* * * 13 *", "* * * * 8", "1-x * * * *", "*/x * * * *", "5-1 * * * *"} {
		if err := ParseSchedule(s); err == nil {
			t.Errorf("%q: no error", s)
		}
	}
}

func TestTemplateFieldRules(t *testing.T) {
	t.Parallel()
	c := validDefault()
	for spec, want := range map[string]string{
		`{"provider":"docker","image":"ghcr.io/acme/go:1.24@sha256:ab","size":"s-4vcpu-8gb"}`:            "",
		`{"provider":"docker","image":"x; rm -rf /"}`:                                                    "image: must be at most",
		`{"provider":"docker","size":"../../etc"}`:                                                       "size: must be at most",
		`{"provider":"docker","home":{"mode":"block"},"home_seed":{"mode":"volume","snapshot":"$(id)"}}`: "home_seed.snapshot: must be a snapshot's id",
		`{"provider":"docker","setup_script":"echo\u0000"}`:                                              "setup_script: must be UTF-8 text",
		`{"provider":"docker","setup_script":"echo\ta\r\nb\n"}`:                                          "",
		`{"provider":"docker","data":{"mount_path":"/work space"}}`:                                      "data.mount_path: must be a clean absolute path",
		`{"provider":"docker","snapshots":{"schedule":"hourly"}}`:                                        "snapshots.schedule: must be off",
		`{"provider":"docker","data_seed":{"snapshot":"snap-0f1e"}}`:                                     "data_seed.snapshot: must be a snapshot's id",
		`{"provider":"docker","data_seed":{"snapshot":"abcdefghijklmnopqrstuvwxyz"}}`:                    "",
	} {
		s, err := ParseTemplateSpec([]byte(spec))
		if err != nil {
			t.Fatal(err)
		}
		_, err = c.ResolveTemplate(s)
		switch {
		case want == "" && err != nil:
			t.Errorf("%s: %v", spec, err)
		case want != "" && (err == nil || !strings.Contains(err.Error(), want)):
			t.Errorf("%s: error = %v, want %q", spec, err, want)
		}
	}
}
