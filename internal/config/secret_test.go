package config

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"reflect"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

func TestRedactURL(t *testing.T) {
	t.Parallel()
	tests := map[string]string{
		"https://tidepool.example.com":               "https://tidepool.example.com",
		"https://u:p@host:9000/path":                 "https://***@host:9000/path",
		"https://u@host/":                            "https://***@host/",
		"https://host/p?token=abc&x=1":               "https://host/p?token=***&x=***",
		"https://host/p#frag":                        "https://host/p#***",
		"https://u:p@host/p?token=abc#access=secret": "https://***@host/p?token=***#***",
		"http://[::1]:namedport":                     RedactedValue,
		"AKIAX:secret@s3.example.com":                RedactedValue,
		"https://u:12/ss@host":                       RedactedValue,
		"s3://key:secret@host":                       RedactedValue,
		"mailto:user:pw@example.com":                 RedactedValue,
		"https:opaque:secret":                        RedactedValue,
		"https:///path":                              RedactedValue,
		"minio:9000":                                 RedactedValue,
	}
	for in, want := range tests {
		if got := RedactURL(in); got != want {
			t.Errorf("RedactURL(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestRedactStringModes(t *testing.T) {
	t.Parallel()
	tests := []struct {
		in   string
		mode secretMode
		want string
	}{
		{"", modeSecret, ""},
		{"x", modeSecret, RedactedValue},
		{"x", modePublic, "x"},
		{"https://u:p@h", modeURL, "https://***@h"},
	}
	for _, tt := range tests {
		if got := redactString(tt.in, tt.mode); got != tt.want {
			t.Errorf("redactString(%q, %d) = %q, want %q", tt.in, tt.mode, got, tt.want)
		}
	}
}

func TestSecretNeverShows(t *testing.T) {
	t.Parallel()
	s := Secret("hunter2-value")
	if s.Reveal() != "hunter2-value" {
		t.Errorf("Reveal = %q", s.Reveal())
	}
	type holder struct {
		Key Secret `json:"key" yaml:"key"`
	}
	var outs []string
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%d"} {
		outs = append(outs, fmt.Sprintf(verb, s), fmt.Sprintf(verb, holder{s}))
	}
	outs = append(outs, s.String(), s.GoString(), s.LogValue().String(), fmt.Sprint(&holder{s}))
	j, _ := json.Marshal(holder{s})
	y, _ := yaml.Marshal(holder{s})
	text, _ := s.MarshalText()
	outs = append(outs, string(j), string(y), string(text))
	for _, o := range outs {
		if strings.Contains(o, "hunter2") {
			t.Errorf("shows the secret: %s", o)
		}
	}
	if got := fmt.Sprintf("%q|%#v|%s", s, s, s); got != `"***"|config.Secret("***")|***` {
		t.Errorf("formats = %s", got)
	}
	if string(j) != `{"key":"***"}` {
		t.Errorf("json = %s", j)
	}
	if got := fmt.Sprint(Secret("")); got != "" {
		t.Errorf("an empty secret prints %q", got)
	}

	var back holder
	if err := yaml.Unmarshal([]byte("key: from-yaml\n"), &back); err != nil || back.Key.Reveal() != "from-yaml" {
		t.Errorf("yaml load = %q, %v", back.Key.Reveal(), err)
	}
	if err := yaml.Unmarshal([]byte("key: [a]\n"), &back); err == nil || !strings.Contains(err.Error(), "must be a single value") {
		t.Errorf("yaml list error = %v", err)
	}
}

func TestBootstrapAdmin(t *testing.T) {
	t.Parallel()
	b := admin("root:correct-horse-battery")
	if b.Name != "root" || b.Password.Reveal() != "correct-horse-battery" || !b.IsSet() {
		t.Errorf("admin = %+v", b)
	}
	if out, _ := b.MarshalText(); string(out) != "root:***" {
		t.Errorf("MarshalText = %s", out)
	}
	if out, _ := admin("root").MarshalText(); string(out) != "root" {
		t.Errorf("MarshalText = %s", out)
	}
	if admin("").IsSet() {
		t.Error("empty admin is set")
	}
	var c Config
	if err := yaml.Unmarshal([]byte("auth:\n  bootstrap_admin: {name: x, password: y}\n"), &c); err == nil ||
		!strings.Contains(err.Error(), "must be a single value") {
		t.Errorf("mapping error = %v", err)
	}
}

// fillStrings sets every string in v, including list entries, to s, and
// gives every list of strings one entry.
func fillStrings(v reflect.Value, s string) {
	switch v.Kind() {
	case reflect.String:
		v.SetString(s)
	case reflect.Slice:
		if v.Type().Elem().Kind() == reflect.String {
			v.Set(reflect.MakeSlice(v.Type(), 1, 1))
			fillStrings(v.Index(0), s)
		}
	case reflect.Struct:
		for i := range v.NumField() {
			fillStrings(v.Field(i), s)
		}
	}
}

// publicKeys are the only keys whose strings the redacted view shows. A
// new string field must be added here on purpose, or the test fails.
var publicKeys = []string{
	"server.http_listen", "server.metrics_listen", "server.ssh_listen", "server.agent_listen", "server.time_zone",
	"users.login_shells", "users.preview.domain", "users.preview.tls_cert_file", "users.preview.tls_key_file",
	"storage.data_dir", "storage.object_storage.bucket", "storage.object_storage.prefix", "storage.object_storage.region",
	"archive.backend", "archive.script.path",
	"opentofu.binary", "opentofu.state_key_file",
	"keys.kms.provider", "keys.kms.aws.key_id", "keys.kms.aws.region", "keys.kms.gcp.key_name",
	"keys.kms.azure.key_name", "keys.kms.vault.mount", "keys.kms.vault.key_name",
	"connect.on_missing", "connect.on_stopped",
	"auth.bootstrap_admin", "auth.session.secure_cookie",
	"auth.proxy.user_header", "auth.proxy.groups_header", "auth.proxy.admin_group", "auth.proxy.trusted_proxies",
	"defaults.idle_action", "defaults.lifetime_action", "defaults.activity_signals", "defaults.agent_load.processes",
	"defaults.recording", "defaults.home.mode", "defaults.home.second_server", "defaults.home.excludes",
	"defaults.data.mount_path", "defaults.snapshots.schedule", "defaults.network.mode", "defaults.network.reachability",
	"defaults.previews.access", "defaults.agent.offline_action", "defaults.pool.mode", "defaults.pool.time_zone", "defaults.pool.region",
	"quotas.concurrent_vms.action", "quotas.storage.action", "quotas.vm_hours.action", "quotas.cost.action",
	"quotas.concurrent_jobs.action", "quotas.job_hours.action",
	"host_defaults.enforcement", "host_defaults.login_mode", "host_defaults.recording", "host_defaults.approvers",
	"host_defaults.grant_expiry", "providers_allowed_env", "gateway.advertise_addr",
}

// TestRedactionCoversEveryString sets every string in the config to a
// marker and checks the marker shows only in publicKeys.
func TestRedactionCoversEveryString(t *testing.T) {
	t.Parallel()
	const marker = "MARKER"
	c := Default()
	fillStrings(reflect.ValueOf(c).Elem(), marker)
	got := effectiveFlat(c)
	for k, v := range got {
		shown := strings.Contains(v, marker)
		public := slices.Contains(publicKeys, k)
		if shown && !public {
			t.Errorf("%s = %q is not a public key but shows its value", k, v)
		}
		if public && !shown {
			t.Errorf("%s = %q is listed as public but hidden", k, v)
		}
	}
	if got["auth.bootstrap_admin"] != "MARKER:***" {
		t.Errorf("auth.bootstrap_admin = %q", got["auth.bootstrap_admin"])
	}
	r := c.Redacted()
	if r.OpenTofu.StateKey.Reveal() != RedactedValue || r.Auth.BootstrapAdmin.Password.Reveal() != RedactedValue ||
		r.Server.PublicURL != RedactedValue || r.Server.TimeZone != marker {
		t.Errorf("Redacted = %+v", r)
	}
}

func TestRedactedSecrets(t *testing.T) {
	t.Parallel()
	c := validDefault()
	c.Auth.BootstrapAdmin = admin("admin:correct-horse-battery")
	c.Auth.Session.Secret = Secret(strings.Repeat("s", 32))
	c.Storage.ObjectStorage.SecretAccessKey = "AKIA-secret"
	c.Storage.ObjectStorage.AccessKeyID = "key-id"
	c.OpenTofu.StateKey = "tofu-key"
	r := c.Redacted()
	if r.Auth.BootstrapAdmin.Name != "admin" || r.Auth.BootstrapAdmin.Password != RedactedValue ||
		r.Auth.Session.Secret != RedactedValue || r.Storage.ObjectStorage.SecretAccessKey != RedactedValue ||
		r.Storage.ObjectStorage.AccessKeyID != RedactedValue || r.OpenTofu.StateKey != RedactedValue {
		t.Errorf("Redacted = %+v", r)
	}
	if c.Auth.Session.Secret == RedactedValue {
		t.Error("Redacted changed the original")
	}

	// Every way a config, or part of one, reaches a log or an encoder.
	var buf bytes.Buffer
	jsonLog := slog.New(slog.NewJSONHandler(&buf, nil))
	textLog := slog.New(slog.NewTextHandler(&buf, nil))
	for _, l := range []*slog.Logger{jsonLog, textLog} {
		l.Info("loaded", "config", c, "value", *c, "auth", c.Auth, "storage", c.Storage, "tofu", c.OpenTofu)
	}
	fmt.Fprintf(&buf, "%v %+v %#v", *c, c.Auth, c.Storage)
	j, _ := json.Marshal(c)
	buf.Write(j)
	out := buf.String()
	for _, s := range []string{"correct-horse", "sssss", "AKIA", "key-id", "tofu-key"} {
		if strings.Contains(out, s) {
			t.Errorf("output shows %q: %s", s, out)
		}
	}

	buf.Reset()
	jsonLog.Info("loaded", "config", c)
	var parsed struct {
		Config map[string]any `json:"config"`
	}
	if err := json.Unmarshal(buf.Bytes(), &parsed); err != nil {
		t.Fatal(err)
	}
	server, _ := parsed.Config["server"].(map[string]any)
	if server["mosh_udp_ports"] != "60000-61000" {
		t.Errorf("logged server = %v", server)
	}
}

func TestRedactPanicsOnUnknownKind(t *testing.T) {
	t.Parallel()
	defer func() {
		if r := recover(); r == nil || !strings.Contains(r.(string), "chan values can't be redacted") {
			t.Errorf("recover = %v", r)
		}
	}()
	redactCopy(reflect.ValueOf(make(chan int)), modeSecret)
}

func TestRedactPanicsOnUnknownTag(t *testing.T) {
	t.Parallel()
	type bad struct {
		X string `secret:"maybe"`
	}
	defer func() {
		if r := recover(); r == nil || !strings.Contains(r.(string), `unknown secret tag "maybe"`) {
			t.Errorf("recover = %v", r)
		}
	}()
	redactCopy(reflect.ValueOf(bad{}), modeSecret)
}

func TestRedactNilSlice(t *testing.T) {
	t.Parallel()
	c := validDefault()
	c.Defaults.Warnings = nil
	if r := c.Redacted(); r.Defaults.Warnings != nil {
		t.Error("nil list should stay nil")
	}
}

func TestTrustsForwardedHeaders(t *testing.T) {
	t.Parallel()
	tests := []struct {
		yaml string
		want bool
	}{
		{"", false},
		{"auth:\n  proxy:\n    trusted_proxies: []\n", false},
		{"auth:\n  proxy:\n    trusted_proxies: [10.0.0.5]\n", true},
	}
	for _, tt := range tests {
		c, err := LoadWith(writeConfig(t, tt.yaml), noEnv)
		if err != nil {
			t.Fatal(err)
		}
		if got := c.Auth.Proxy.TrustsForwardedHeaders(); got != tt.want {
			t.Errorf("%q: TrustsForwardedHeaders = %v, want %v", tt.yaml, got, tt.want)
		}
	}
}
