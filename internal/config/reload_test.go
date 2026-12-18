package config

import (
	"os"
	"reflect"
	"strings"
	"sync"
	"testing"
)

// mutableEnv is an environment a test can change between reloads.
type mutableEnv struct {
	mu sync.Mutex
	m  map[string]string
}

func (e *mutableEnv) lookup(k string) (string, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	v, ok := e.m[k]
	return v, ok
}

func (e *mutableEnv) set(k, v string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.m[k] = v
}

func rewrite(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestReload(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name         string
		before       string
		after        string
		env          map[string]string
		applied      []string
		needsRestart []string
		check        func(c *Config) bool
	}{
		{
			name:  "nothing changed",
			after: "",
		},
		{
			name:   "nil and empty lists are equal",
			before: "defaults:\n  agent_load:\n    processes: []\n",
			after:  "defaults:\n  agent_load:\n    processes:\n",
		},
		{
			name:    "reloadable keys apply",
			after:   "defaults:\n  idle_timeout: 2h\n  warnings: [5m]\nquotas:\n  concurrent_vms: { limit: 5 }\n",
			applied: []string{"defaults.idle_timeout", "defaults.warnings", "quotas.concurrent_vms.limit"},
			check: func(c *Config) bool {
				return FormatDuration(c.Defaults.IdleTimeout.Std()) == "2h" && c.Quotas.ConcurrentVMs.Limit == 5
			},
		},
		{
			name:         "restart keys keep their running value",
			after:        "server:\n  http_listen: \":9090\"\n  metrics_listen: \":9091\"\n  ssh_listen: \":2222\"\n  mosh_udp_ports: 62000-62100\n  time_zone: Europe/Paris\nstorage:\n  data_dir: /srv/tidepool\n",
			applied:      []string{"server.time_zone"},
			needsRestart: []string{"server.http_listen", "server.metrics_listen", "server.ssh_listen", "server.mosh_udp_ports", "storage.data_dir"},
			check: func(c *Config) bool {
				return c.Server.HTTPListen == ":8080" && c.Server.MetricsListen == "127.0.0.1:9464" && c.Server.SSHListen == ":22" &&
					c.Server.MoshUDPPorts.Low == 60000 && c.Storage.DataDir == "/data" && c.Server.TimeZone == "Europe/Paris"
			},
		},
		{
			name:    "env-only key is named by its variable",
			env:     map[string]string{"TIDEPOOL_TOFU_STATE_KEY": "new"},
			applied: []string{"TIDEPOOL_TOFU_STATE_KEY"},
			check:   func(c *Config) bool { return c.OpenTofu.StateKey == "new" },
		},
		{
			name:    "auth and host defaults reload",
			after:   "auth:\n  session:\n    idle_timeout: 1d\nhost_defaults:\n  breakglass: true\n",
			applied: []string{"auth.session.idle_timeout", "host_defaults.breakglass"},
		},
		{
			name:         "keys.kms needs a restart, discovery reloads",
			after:        "keys:\n  kms:\n    provider: vault\n    vault: { address: \"https://vault:8200\", key_name: tidepool }\ndiscovery:\n  gone_grace: 2d\ndiscovery_sources:\n  - { name: a, provider: aws, profile: p }\nretention:\n  recordings: { floor: { local: 7d } }\n",
			applied:      []string{"discovery.gone_grace", "retention.recordings.floor.local", "discovery_sources"},
			needsRestart: []string{"keys.kms.provider", "keys.kms.vault.address", "keys.kms.vault.key_name"},
			check: func(c *Config) bool {
				return c.Keys.KMS.Provider == "" && c.Keys.KMS.Vault.Address == "" && len(c.DiscoverySources) == 1 &&
					c.DiscoverySources[0].Schedule == DefaultDiscoverySchedule
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			path := writeConfig(t, tt.before)
			env := &mutableEnv{m: map[string]string{}}
			m, err := NewManager(path, env.lookup)
			if err != nil {
				t.Fatal(err)
			}
			old := m.Current()
			rewrite(t, path, tt.after)
			for k, v := range tt.env {
				env.set(k, v)
			}
			res, err := m.Reload()
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(res.Applied, tt.applied) {
				t.Errorf("Applied = %v, want %v", res.Applied, tt.applied)
			}
			if !reflect.DeepEqual(res.NeedsRestart, tt.needsRestart) {
				t.Errorf("NeedsRestart = %v, want %v", res.NeedsRestart, tt.needsRestart)
			}
			if tt.check != nil && !tt.check(m.Current()) {
				t.Errorf("Current = %+v", m.Current())
			}
			if old.Defaults.IdleTimeout != Default().Defaults.IdleTimeout {
				t.Error("reload changed the previous Config in place")
			}
		})
	}
}

func TestReloadInvalidKeepsCurrent(t *testing.T) {
	t.Parallel()
	path := writeConfig(t, "defaults:\n  idle_timeout: 2h\n")
	m, err := NewManager(path, noEnv)
	if err != nil {
		t.Fatal(err)
	}
	before := m.Current()
	rewrite(t, path, "defaults:\n  idle_timeout: 3h\n  idle_action: explode\n")
	if _, err := m.Reload(); err == nil || !strings.Contains(err.Error(), "defaults.idle_action") {
		t.Fatalf("Reload error = %v", err)
	}
	if m.Current() != before {
		t.Error("an invalid reload replaced the configuration")
	}
}

func TestNewManagerInvalid(t *testing.T) {
	t.Parallel()
	if _, err := NewManager(writeConfig(t, "users:\n  uid_base: 1\n"), noEnv); err == nil {
		t.Fatal("NewManager accepted an invalid configuration")
	}
}

func TestReloadConcurrentReads(t *testing.T) {
	t.Parallel()
	path := writeConfig(t, "")
	m, err := NewManager(path, noEnv)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for range 50 {
				if m.Current() == nil {
					t.Error("Current returned nil")
				}
			}
		})
	}
	for range 5 {
		if _, err := m.Reload(); err != nil {
			t.Error(err)
		}
	}
	wg.Wait()
}
