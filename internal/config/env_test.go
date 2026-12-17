package config

import (
	"reflect"
	"strings"
	"testing"
)

func TestEnvOverrides(t *testing.T) {
	t.Parallel()
	file := writeConfig(t, `
server:
  public_url: https://file.example.com
defaults:
  idle_timeout: 2h
`)
	tests := []struct {
		name  string
		env   map[string]string
		check func(c *Config) bool
	}{
		{
			name:  "env wins over file",
			env:   map[string]string{"TIDEPOOL_DEFAULTS_IDLE_TIMEOUT": "4h"},
			check: func(c *Config) bool { return FormatDuration(c.Defaults.IdleTimeout.Std()) == "4h" },
		},
		{
			name:  "file kept without env",
			env:   nil,
			check: func(c *Config) bool { return c.Server.PublicURL == "https://file.example.com" },
		},
		{
			name:  "path name",
			env:   map[string]string{"TIDEPOOL_SERVER_PUBLIC_URL": "https://path.example.com"},
			check: func(c *Config) bool { return c.Server.PublicURL == "https://path.example.com" },
		},
		{
			name: "short names are not read",
			env: map[string]string{
				"TIDEPOOL_PUBLIC_URL":      "https://short.example.com",
				"TIDEPOOL_PREVIEW_DOMAIN":  "p.example.com",
				"TIDEPOOL_SSH_LISTEN":      ":2222",
				"TIDEPOOL_BOOTSTRAP_ADMIN": "admin",
			},
			check: func(c *Config) bool {
				return c.Server.PublicURL == "https://file.example.com" && c.Users.Preview.Domain == "" &&
					c.Server.SSHListen == ":22" && !c.Auth.BootstrapAdmin.IsSet()
			},
		},
		{
			name: "documented path names",
			env: map[string]string{
				"TIDEPOOL_USERS_PREVIEW_DOMAIN": "p.example.com",
				"TIDEPOOL_SERVER_SSH_LISTEN":    ":2222",
				"TIDEPOOL_AUTH_BOOTSTRAP_ADMIN": "admin",
			},
			check: func(c *Config) bool {
				return c.Users.Preview.Domain == "p.example.com" && c.Server.SSHListen == ":2222" && c.Auth.BootstrapAdmin.Name == "admin"
			},
		},
		{
			name:  "state key is not read from a path name",
			env:   map[string]string{"TIDEPOOL_OPENTOFU_STATE_KEY": "k"},
			check: func(c *Config) bool { return c.OpenTofu.StateKey == "" },
		},
		{
			name:  "env-only state key",
			env:   map[string]string{"TIDEPOOL_TOFU_STATE_KEY": "k"},
			check: func(c *Config) bool { return c.OpenTofu.StateKey == "k" },
		},
		{
			name:  "int",
			env:   map[string]string{"TIDEPOOL_USERS_UID_BASE": " 20000 "},
			check: func(c *Config) bool { return c.Users.UIDBase == 20000 },
		},
		{
			name:  "bool",
			env:   map[string]string{"TIDEPOOL_BACKUP_REPLICATION": "false"},
			check: func(c *Config) bool { return !c.Backup.Replication },
		},
		{
			name:  "port range",
			env:   map[string]string{"TIDEPOOL_SERVER_MOSH_UDP_PORTS": "61000-61010"},
			check: func(c *Config) bool { return c.Server.MoshUDPPorts == PortRange{Low: 61000, High: 61010} },
		},
		{
			name:  "size",
			env:   map[string]string{"TIDEPOOL_DEFAULTS_HOME_SIZE": "40G"},
			check: func(c *Config) bool { return c.Defaults.Home.Size == 40<<30 },
		},
		{
			name:  "quota",
			env:   map[string]string{"TIDEPOOL_QUOTAS_CONCURRENT_VMS_LIMIT": "unlimited"},
			check: func(c *Config) bool { return c.Quotas.ConcurrentVMs.Limit.IsUnlimited() },
		},
		{
			name: "string list",
			env:  map[string]string{"TIDEPOOL_DEFAULTS_ACTIVITY_SIGNALS": "sessions, input,,"},
			check: func(c *Config) bool {
				return reflect.DeepEqual(c.Defaults.ActivitySignals, []string{"sessions", "input"})
			},
		},
		{
			name: "empty list",
			env:  map[string]string{"TIDEPOOL_DEFAULTS_HOME_EXCLUDES": ""},
			check: func(c *Config) bool {
				return c.Defaults.Home.Excludes != nil && len(c.Defaults.Home.Excludes) == 0
			},
		},
		{
			name: "duration list",
			env:  map[string]string{"TIDEPOOL_DEFAULTS_WARNINGS": "30m,5m,1m"},
			check: func(c *Config) bool {
				return len(c.Defaults.Warnings) == 3 && FormatDuration(c.Defaults.Warnings[1].Std()) == "5m"
			},
		},
		{
			name: "trusted proxies are explicit from env",
			env:  map[string]string{"TIDEPOOL_AUTH_PROXY_TRUSTED_PROXIES": "10.0.0.1"},
			check: func(c *Config) bool {
				return c.Auth.Proxy.TrustedProxiesExplicit && reflect.DeepEqual(c.Auth.Proxy.TrustedProxies, []string{"10.0.0.1"})
			},
		},
	}
	for _, tt := range tests {
		c, err := LoadWith(file, envMap(tt.env))
		if err != nil {
			t.Errorf("%s: %v", tt.name, err)
			continue
		}
		if !tt.check(c) {
			t.Errorf("%s: override not applied", tt.name)
		}
	}
}

func TestEnvErrors(t *testing.T) {
	t.Parallel()
	tests := []struct {
		env map[string]string
		err string
	}{
		{map[string]string{"TIDEPOOL_USERS_UID_BASE": "many"}, `TIDEPOOL_USERS_UID_BASE: invalid whole number "many"`},
		{map[string]string{"TIDEPOOL_BACKUP_REPLICATION": "sure"}, `TIDEPOOL_BACKUP_REPLICATION: invalid boolean "sure"`},
		{map[string]string{"TIDEPOOL_DEFAULTS_IDLE_TIMEOUT": "soon"}, `TIDEPOOL_DEFAULTS_IDLE_TIMEOUT: invalid duration "soon"`},
		{map[string]string{"TIDEPOOL_DEFAULTS_WARNINGS": "1m,later"}, `TIDEPOOL_DEFAULTS_WARNINGS: invalid duration "later"`},
		{map[string]string{"TIDEPOOL_DEFAULTS_IDLE_ACTION": "explode"}, "defaults.idle_action: must be one of stop, terminate"},
	}
	for _, tt := range tests {
		_, err := LoadWith(emptyConfig(t), envMap(tt.env))
		if err == nil || !strings.Contains(err.Error(), tt.err) {
			t.Errorf("env %v: error = %v, want %q", tt.env, err, tt.err)
		}
	}
}

func TestEnvName(t *testing.T) {
	t.Parallel()
	if got := EnvName("defaults.previews.rate_limit.rps"); got != "TIDEPOOL_DEFAULTS_PREVIEWS_RATE_LIMIT_RPS" {
		t.Errorf("EnvName = %q", got)
	}
}

func TestSetValueUnsupportedKind(t *testing.T) {
	t.Parallel()
	var f float32
	err := setValue(reflect.ValueOf(&f).Elem(), "1")
	if err == nil || !strings.Contains(err.Error(), "unsupported field kind float32") {
		t.Errorf("error = %v", err)
	}
}
