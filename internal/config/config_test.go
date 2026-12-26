package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
)

// noEnv is an environment with nothing set.
func noEnv(string) (string, bool) { return "", false }

// envMap is an environment holding exactly m.
func envMap(m map[string]string) LookupEnv {
	return func(k string) (string, bool) {
		v, ok := m[k]
		return v, ok
	}
}

// writeConfig writes a config file in a temp dir and returns its path.
func writeConfig(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "tidepool.yml")
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// emptyConfig is an empty config file, which loads as the defaults.
func emptyConfig(t *testing.T) string { return writeConfig(t, "") }

// flatten turns an Effective view into dotted paths and printed values.
func flatten(prefix string, v any, out map[string]string) {
	switch x := v.(type) {
	case map[string]any:
		for k, e := range x {
			flatten(joinPath(prefix, k), e, out)
		}
	default:
		out[prefix] = fmt.Sprint(x)
	}
}

func effectiveFlat(c *Config) map[string]string {
	out := map[string]string{}
	flatten("", c.Effective(), out)
	return out
}

// TestDefaults pins every default from PRD §7.25.1 and §7.35.2.
func TestDefaults(t *testing.T) {
	t.Parallel()
	c, err := LoadWith(emptyConfig(t), noEnv)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"server.public_url":                        "",
		"server.http_listen":                       ":8080",
		"server.metrics_listen":                    "127.0.0.1:9464",
		"server.ssh_listen":                        ":22",
		"server.agent_listen":                      ":8443",
		"server.agent_url":                         "",
		"server.mosh_udp_ports":                    "60000-61000",
		"server.time_zone":                         "UTC",
		"users.uid_base":                           "10000",
		"users.login_shells":                       "[bash zsh fish]",
		"users.preview.domain":                     "",
		"users.preview.tls_cert_file":              "",
		"users.preview.tls_key_file":               "",
		"storage.data_dir":                         "/data",
		"storage.object_storage.endpoint":          "",
		"storage.object_storage.bucket":            "",
		"storage.object_storage.prefix":            "tidepool",
		"storage.object_storage.region":            "",
		"storage.object_storage.access_key_id":     "",
		"storage.object_storage.secret_access_key": "",
		"archive.backend":                          "s3",
		"archive.script.path":                      "",
		"backup.snapshot_interval":                 "1d",
		"backup.replication":                       "true",
		"opentofu.binary":                          "tofu",
		"opentofu.state_encryption":                "true",
		"opentofu.state_key_file":                  "",
		"opentofu.cancel_grace":                    "2m",
		"keys.kms.provider":                        "",
		"keys.kms.aws.key_id":                      "",
		"keys.kms.aws.region":                      "",
		"keys.kms.gcp.key_name":                    "",
		"keys.kms.azure.vault_url":                 "",
		"keys.kms.azure.key_name":                  "",
		"keys.kms.vault.address":                   "",
		"keys.kms.vault.mount":                     "transit",
		"keys.kms.vault.key_name":                  "",
		"keys.rotation.ssh_ca.publish":             "1h",
		"keys.rotation.ssh_ca.retire_after":        "61m",
		"keys.rotation.tls_ca.publish":             "1h",
		"keys.rotation.tls_ca.retire_after":        "1445m",
		"keys.rotation.oidc.publish":               "2h",
		"keys.rotation.oidc.retire_after":          "11m",
		"connect.on_missing":                       "prompt",
		"connect.on_stopped":                       "create",
		"auth.bootstrap_admin":                     "",
		"auth.session.idle_timeout":                "7d",
		"auth.session.max_lifetime":                "30d",
		"auth.session.secure_cookie":               "auto",
		"auth.session.secret":                      "",
		"auth.proxy.user_header":                   "",
		"auth.proxy.groups_header":                 "",
		"auth.proxy.admin_group":                   "",
		"auth.proxy.token_sign_in_window":          "7d",
		"auth.proxy.trusted_proxies":               "[127.0.0.0/8 ::1/128 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 fc00::/7]",
		"defaults.idle_timeout":                    "1h",
		"defaults.max_lifetime":                    "1d",
		"defaults.idle_action":                     "stop",
		"defaults.lifetime_action":                 "terminate",
		"defaults.warnings":                        "[15m 1m]",
		"defaults.activity_signals":                "[sessions input agent_load previews]",
		"defaults.agent_load.cpu_percent":          "10",
		"defaults.agent_load.window":               "5m",
		"defaults.agent_load.processes":            "[]",
		"defaults.pause.allowed":                   "true",
		"defaults.pause.holds_lifetime":            "true",
		"defaults.pause.max":                       "1d",
		"defaults.pause.max_total":                 "7d",
		"defaults.extend.allowed":                  "true",
		"defaults.extend.max_total":                "1d",
		"defaults.recording":                       "output",
		"defaults.sessions.max_per_user":           "20",
		"defaults.sessions.max_duration":           "1d",
		"defaults.sessions.idle_disconnect":        "off",
		"defaults.home.mode":                       "block",
		"defaults.home.size":                       "20G",
		"defaults.home.second_server":              "fresh",
		"defaults.home.excludes":                   "[~/.cache node_modules]",
		"defaults.data.size":                       "50G",
		"defaults.data.mount_path":                 "/workspace",
		"defaults.data.expiry":                     "30d",
		"defaults.snapshots.schedule":              "off",
		"defaults.snapshots.keep":                  "7",
		"defaults.sync.push_interval":              "15m",
		"defaults.network.mode":                    "private",
		"defaults.network.direct_access":           "false",
		"defaults.network.reachability":            "tunnel",
		"defaults.previews.access":                 "owner_choice",
		"defaults.previews.rate_limit.rps":         "100",
		"defaults.previews.rate_limit.burst":       "200",
		"defaults.agent.offline_grace":             "6h",
		"defaults.agent.offline_action":            "stop",
		"defaults.pool.mode":                       "off",
		"defaults.pool.max_age":                    "1d",
		"defaults.pool.size":                       "0",
		"defaults.pool.schedule":                   "[]",
		"defaults.pool.time_zone":                  "",
		"defaults.pool.region":                     "",
		"defaults.retries.attempts":                "5",
		"defaults.retries.initial_backoff":         "15s",
		"defaults.jobs.max_runtime":                "2h",
		"defaults.jobs.use_pool":                   "false",
		"defaults.jobs.attach_volumes":             "false",
		"quotas.concurrent_vms.limit":              "3",
		"quotas.concurrent_vms.action":             "block",
		"quotas.storage.limit":                     "500G",
		"quotas.storage.action":                    "block",
		"quotas.vm_hours.limit":                    "unlimited",
		"quotas.vm_hours.action":                   "",
		"quotas.cost.limit":                        "unlimited",
		"quotas.cost.action":                       "",
		"quotas.concurrent_jobs.limit":             "5",
		"quotas.concurrent_jobs.action":            "block",
		"quotas.job_hours.limit":                   "unlimited",
		"quotas.job_hours.action":                  "",
		"quotas.warn_at":                           "80%",
		"quotas.pool_budget_cents":                 "off",
		"host_defaults.enforcement":                "gateway_only",
		"host_defaults.gateway_sshd":               "false",
		"host_defaults.login_mode":                 "mapped",
		"host_defaults.sudo":                       "false",
		"host_defaults.recording":                  "output_input",
		"host_defaults.standing_access":            "true",
		"host_defaults.jit_max_duration":           "8h",
		"host_defaults.approvers":                  "[admins label_approvers]",
		"host_defaults.approvals_required":         "1",
		"host_defaults.breakglass":                 "false",
		"host_defaults.grant_expiry":               "end",
		"hosts.check_interval":                     "5m",
		"discovery.gone_grace":                     "1d",
		"reconcile.interval":                       "10m",
		"gateway.advertise_addr":                   "",
		"retention.recordings.archive_after":       "7d",
		"retention.recordings.local":               "30d",
		"retention.recordings.archive":             "1y",
		"retention.recordings.disk_reserve":        "5G",
		"retention.recordings.floor.local":         "off",
		"retention.recordings.floor.archive":       "off",
		"retention.audit":                          "1y",
		"retention.activity":                       "90d",
		"retention.offboarded_volumes":             "30d",
		"jobs.artifacts_max_size":                  "1G",
		"jobs.artifacts_max_total":                 "10G",
		"jobs.retention":                           "30d",
		"permission_sets":                          "[]",
		"templates":                                "[]",
		"providers":                                "[]",
		"providers_allowed_env":                    "[]",
		"discovery_sources":                        "[]",
		"secret_stores":                            "[]",
	}
	got := effectiveFlat(c)
	for k, w := range want {
		if got[k] != w {
			t.Errorf("%s = %q, want %q", k, got[k], w)
		}
	}
	for k := range got {
		if _, ok := want[k]; !ok {
			t.Errorf("key %s has no pinned default", k)
		}
	}
	if c.Auth.Proxy.TrustedProxiesExplicit {
		t.Error("trusted_proxies should not be explicit by default")
	}
	if c.OpenTofu.StateKey != "" {
		t.Error("state key should be empty by default")
	}
}

// prdReference extracts the configuration reference block from the PRD.
func prdReference(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile("../../docs/internals/PRD.md")
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	start := strings.Index(s, "#### 7.25.1 Configuration reference")
	if start < 0 {
		t.Fatal("PRD has no §7.25.1")
	}
	s = s[start:]
	open := strings.Index(s, "```yaml\n")
	end := strings.Index(s[open+8:], "```")
	if open < 0 || end < 0 {
		t.Fatal("PRD §7.25.1 has no yaml block")
	}
	return s[open+8 : open+8+end]
}

// TestPRDReference loads the PRD's reference file and checks it is the
// defaults apart from its example addresses, so the PRD and the code
// can't drift apart.
func TestPRDReference(t *testing.T) {
	t.Parallel()
	c, err := LoadWith(writeConfig(t, prdReference(t)), noEnv)
	if err != nil {
		t.Fatal(err)
	}
	want := Default()
	want.Server.PublicURL = "https://tidepool.example.com"
	want.Users.Preview.Domain = "preview.example.com"
	want.finish()
	want.Auth.Proxy.TrustedProxiesExplicit = true
	if !reflect.DeepEqual(c, want) {
		g, w := effectiveFlat(c), effectiveFlat(want)
		keys := make([]string, 0, len(g))
		for k := range g {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if g[k] != w[k] {
				t.Errorf("%s = %q in the PRD, %q in Default", k, g[k], w[k])
			}
		}
		t.Fatalf("PRD reference differs from Default")
	}
}

func TestLoadFile(t *testing.T) {
	t.Parallel()
	p := writeConfig(t, `
server:
  public_url: https://tp.example.org
defaults:
  idle_timeout: 2h
  warnings: [30m]
  home: { size: 40G }
quotas:
  vm_hours: { limit: 100, action: warn }
auth:
  proxy:
    trusted_proxies: [10.1.2.3]
`)
	c, err := LoadWith(p, noEnv)
	if err != nil {
		t.Fatal(err)
	}
	if c.Server.PublicURL != "https://tp.example.org" {
		t.Errorf("public_url = %q", c.Server.PublicURL)
	}
	if c.Defaults.IdleTimeout.Std().Hours() != 2 {
		t.Errorf("idle_timeout = %v", c.Defaults.IdleTimeout.Std())
	}
	if len(c.Defaults.Warnings) != 1 || FormatDuration(c.Defaults.Warnings[0].Std()) != "30m" {
		t.Errorf("warnings = %v", c.Defaults.Warnings)
	}
	if c.Defaults.Home.Size != 40<<30 || c.Defaults.Home.Mode != "block" {
		t.Errorf("home = %+v; size should change and mode keep its default", c.Defaults.Home)
	}
	if c.Quotas.VMHours.Limit != 100 || c.Quotas.VMHours.Action != "warn" {
		t.Errorf("vm_hours = %+v", c.Quotas.VMHours)
	}
	if !c.Auth.Proxy.TrustedProxiesExplicit || len(c.Auth.Proxy.TrustedProxies) != 1 {
		t.Errorf("trusted_proxies = %v explicit=%v", c.Auth.Proxy.TrustedProxies, c.Auth.Proxy.TrustedProxiesExplicit)
	}
}

func TestLoadFileErrors(t *testing.T) {
	t.Parallel()
	notDir := writeConfig(t, "")
	tests := []struct {
		name string
		path string
		err  string
	}{
		{name: "unknown key", path: writeConfig(t, "defaults:\n  idle_timout: 2h\n"), err: "field idle_timout not found"},
		{name: "notifications wait for M12.1", path: writeConfig(t, "notifications:\n  smtp: {}\n"), err: "field notifications not found"},
		{name: "bad value", path: writeConfig(t, "defaults:\n  idle_timeout: soon\n"), err: `invalid duration "soon"`},
		{name: "bad yaml", path: writeConfig(t, "server: [\n"), err: "parsing"},
		{name: "unreadable", path: filepath.Join(notDir, "child.yml"), err: "reading"},
		{name: "explicit path missing", path: filepath.Join(t.TempDir(), "none.yml"), err: "reading"},
		{name: "second document", path: writeConfig(t, "users:\n  uid_base: 20000\n---\nusers:\n  uid_base: 30000\n"), err: "the file must hold one YAML document"},
		{name: "port range mapping", path: writeConfig(t, "server:\n  mosh_udp_ports: {low: 0, high: 99999}\n"), err: "must be a single value"},
		{name: "invalid", path: writeConfig(t, "users:\n  uid_base: 5\n"), err: "users.uid_base: must be from 1000"},
	}
	for _, tt := range tests {
		_, err := LoadWith(tt.path, noEnv)
		if err == nil || !strings.Contains(err.Error(), tt.err) {
			t.Errorf("%s: error = %v, want %q", tt.name, err, tt.err)
		}
	}
}

func TestLoadEmptyFile(t *testing.T) {
	t.Parallel()
	c, err := LoadWith(writeConfig(t, ""), noEnv)
	if err != nil {
		t.Fatal(err)
	}
	want := Default()
	want.finish()
	if !reflect.DeepEqual(c, want) {
		t.Error("an empty file should give the defaults")
	}
}

// TestDefaultPath points the default path at a temp file. It changes a
// package variable, so it and its subtests don't run in parallel.
func TestDefaultPath(t *testing.T) {
	old := defaultPath
	t.Cleanup(func() { defaultPath = old })
	defaultPath = filepath.Join(t.TempDir(), "tidepool.yml")

	t.Run("missing is the defaults", func(t *testing.T) {
		c, err := LoadWith("", noEnv)
		if err != nil {
			t.Fatal(err)
		}
		want := Default()
		want.finish()
		if !reflect.DeepEqual(c, want) {
			t.Error("a missing default file should give the defaults")
		}
	})
	t.Run("read when present", func(t *testing.T) {
		rewrite(t, defaultPath, "defaults:\n  idle_timeout: 2h\n")
		c, err := LoadWith("", noEnv)
		if err != nil || FormatDuration(c.Defaults.IdleTimeout.Std()) != "2h" {
			t.Fatalf("LoadWith = %v, %v", c, err)
		}
	})
	t.Run("reload fails when the file goes", func(t *testing.T) {
		m, err := NewManager("", noEnv)
		if err != nil {
			t.Fatal(err)
		}
		before := m.Current()
		if err := os.Remove(defaultPath); err != nil {
			t.Fatal(err)
		}
		if _, err := m.Reload(); err == nil || !strings.Contains(err.Error(), "reading") {
			t.Fatalf("Reload error = %v", err)
		}
		if m.Current() != before {
			t.Error("a failed reload replaced the configuration")
		}
	})
	t.Run("reload picks up a file created later", func(t *testing.T) {
		m, err := NewManager("", noEnv)
		if err != nil {
			t.Fatal(err)
		}
		rewrite(t, defaultPath, "defaults:\n  idle_timeout: 3h\n")
		res, err := m.Reload()
		if err != nil || !reflect.DeepEqual(res.Applied, []string{"defaults.idle_timeout"}) {
			t.Fatalf("Reload = %+v, %v", res, err)
		}
	})
}

func TestLoadProcessEnv(t *testing.T) {
	t.Setenv("TIDEPOOL_DEFAULTS_IDLE_TIMEOUT", "3h")
	c, err := Load(emptyConfig(t))
	if err != nil {
		t.Fatal(err)
	}
	if FormatDuration(c.Defaults.IdleTimeout.Std()) != "3h" {
		t.Errorf("idle_timeout = %v", c.Defaults.IdleTimeout.Std())
	}
}

func TestValidationErrorType(t *testing.T) {
	t.Parallel()
	_, err := LoadWith(writeConfig(t, "users:\n  uid_base: 5\nconnect:\n  on_missing: maybe\n"), noEnv)
	var ve *ValidationError
	if !errors.As(err, &ve) || len(ve.Problems) != 2 {
		t.Fatalf("error = %v, want a ValidationError with 2 problems", err)
	}
	if !strings.HasPrefix(err.Error(), "invalid configuration: ") {
		t.Errorf("error = %q", err)
	}
}
