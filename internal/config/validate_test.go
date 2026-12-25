package config

import (
	"strings"
	"testing"
	"time"
)

func validDefault() *Config {
	c := Default()
	c.finish()
	return c
}

// admin reads a bootstrap_admin value as the file would.
func admin(s string) BootstrapAdmin {
	var b BootstrapAdmin
	_ = b.UnmarshalText([]byte(s))
	return b
}

func TestDefaultIsValid(t *testing.T) {
	t.Parallel()
	if err := validDefault().Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestValidAlternatives(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		mutate func(c *Config)
	}{
		{"public url", func(c *Config) { c.Server.PublicURL = "https://tidepool.example.com/base" }},
		{"listen host", func(c *Config) { c.Server.HTTPListen = "127.0.0.1:8080" }},
		{"time zone", func(c *Config) { c.Server.TimeZone = "Europe/Paris" }},
		{"metrics on all interfaces", func(c *Config) { c.Server.MetricsListen = ":9464" }},
		{"metrics off", func(c *Config) { c.Server.MetricsListen = MetricsOff }},
		{"metrics empty", func(c *Config) { c.Server.MetricsListen = "" }},
		{"metrics on the http port of another address", func(c *Config) {
			c.Server.HTTPListen, c.Server.MetricsListen = "10.0.0.1:8080", "127.0.0.1:8080"
		}},
		{"metrics off on the http port", func(c *Config) { c.Server.MetricsListen = MetricsOff }},
		{"every listener on port 0", func(c *Config) {
			c.Server.HTTPListen, c.Server.MetricsListen = "127.0.0.1:0", "127.0.0.1:0"
			c.Server.SSHListen, c.Server.AgentListen = ":0", "0.0.0.0:0"
			c.Server.AgentURL = "https://localhost"
		}},
		{"preview tls", func(c *Config) {
			c.Users.Preview.Domain = "preview.example.com"
			c.Users.Preview.TLSCertFile, c.Users.Preview.TLSKeyFile = "/c", "/k"
		}},
		{"object storage", func(c *Config) {
			c.Storage.ObjectStorage.Endpoint = "http://minio:9000"
			c.Storage.ObjectStorage.AccessKeyID, c.Storage.ObjectStorage.SecretAccessKey = "a", "b"
		}},
		{"script archive", func(c *Config) { c.Archive.Backend, c.Archive.Script.Path = "script", "/bin/archive" }},
		{"state key instead of file", func(c *Config) { c.OpenTofu.StateKey, c.OpenTofu.StateKeyFile = "k", "" }},
		{"no state encryption", func(c *Config) { c.OpenTofu.StateEncryption = false }},
		{"state key file", func(c *Config) { c.OpenTofu.StateKeyFile = "/k" }},
		{"bootstrap name", func(c *Config) { c.Auth.BootstrapAdmin = admin("admin") }},
		{"bootstrap name and password", func(c *Config) { c.Auth.BootstrapAdmin = admin("admin:correct-horse-battery") }},
		{"session secret", func(c *Config) { c.Auth.Session.Secret = Secret(strings.Repeat("x", 32)) }},
		{"proxy", func(c *Config) {
			c.Auth.Proxy.UserHeader, c.Auth.Proxy.GroupsHeader, c.Auth.Proxy.AdminGroup = "X-User", "X-Groups", "ops"
			c.Auth.Proxy.TrustedProxies, c.Auth.Proxy.TrustedProxiesExplicit = []string{"10.0.0.5", "fd00::/8"}, true
		}},
		{"no pause", func(c *Config) { c.Defaults.Pause.Allowed, c.Defaults.Pause.Max = false, 0 }},
		{"network home for concurrent use", func(c *Config) {
			c.Defaults.Home.Mode, c.Defaults.Home.SecondServer = "network", "require_network"
		}},
		{"quota with limit and action", func(c *Config) { c.Quotas.Cost = AmountQuota{Limit: 500, Action: "warn"} }},
		{"two approvals", func(c *Config) { c.HostDefaults.ApprovalsRequired = 2 }},
		{"idle disconnect", func(c *Config) { c.Defaults.Sessions.IdleDisconnect = Duration(time.Hour) }},
		{"a preview domain beside the UI's host", func(c *Config) {
			c.Server.PublicURL, c.Users.Preview.Domain = "https://tidepool.example.com", "preview.example.com"
		}},
		{"a preview domain under the UI's host", func(c *Config) {
			c.Server.PublicURL, c.Users.Preview.Domain = "https://example.com", "preview.example.com"
		}},
	}
	for _, tt := range tests {
		c := validDefault()
		tt.mutate(c)
		if err := c.Validate(); err != nil {
			t.Errorf("%s: %v", tt.name, err)
		}
	}
}

func TestValidationErrors(t *testing.T) {
	t.Parallel()
	tests := []struct {
		mutate func(c *Config)
		want   string
	}{
		{func(c *Config) { c.Server.PublicURL = "ftp://x" }, "server.public_url: must be an http or https URL"},
		{func(c *Config) { c.Server.PublicURL = "https://u:hunter2@x" }, "server.public_url"},
		{func(c *Config) { c.Server.PublicURL = "https://u:12/ss@host" }, "server.public_url"},
		{func(c *Config) { c.Server.PublicURL = "https://x/?a=1" }, "server.public_url"},
		{func(c *Config) { c.Server.HTTPListen = "8080" }, `server.http_listen: must be host:port or :port with a port from 0 to 65535; got "8080"`},
		{func(c *Config) { c.Server.HTTPListen = ":-1" }, "server.http_listen"},
		{func(c *Config) { c.Server.HTTPListen = ":65536" }, "server.http_listen"},
		{func(c *Config) { c.Server.AgentListen = "127.0.0.1:0" }, "server.agent_url: must be set when server.agent_listen's port is 0"},
		{func(c *Config) { c.Server.MetricsListen = ":8080" }, `server.metrics_listen: must not share a port with server.http_listen (":8080"); got ":8080"`},
		{func(c *Config) { c.Server.MetricsListen = "127.0.0.1:8080" }, "server.metrics_listen: must not share a port"},
		{func(c *Config) { c.Server.HTTPListen, c.Server.MetricsListen = "127.0.0.1:8080", "[::]:8080" }, "server.metrics_listen: must not share a port"},
		{func(c *Config) { c.Server.HTTPListen, c.Server.MetricsListen = "0.0.0.0:9", "127.0.0.1:9" }, "server.metrics_listen: must not share a port"},
		{func(c *Config) { c.Server.MetricsListen = "9464" }, `server.metrics_listen: must be host:port or :port with a port from 0 to 65535; got "9464"`},
		{func(c *Config) { c.Server.SSHListen = ":ssh" }, "server.ssh_listen"},
		{func(c *Config) { c.Server.SSHListen = ":70000" }, "server.ssh_listen"},
		{func(c *Config) { c.Server.AgentListen = "8443" }, "server.agent_listen: must be host:port"},
		{func(c *Config) { c.Server.AgentListen = ":8080" }, `server.agent_listen: must not share a port with server.http_listen (":8080"); got ":8080"`},
		{func(c *Config) { c.Server.AgentListen = "127.0.0.1:9464" }, "server.agent_listen: must not share a port with server.metrics_listen"},
		{func(c *Config) { c.Server.AgentListen = ":22" }, "server.agent_listen: must not share a port with server.ssh_listen"},
		{func(c *Config) { c.Server.AgentURL = "http://agents.example.com" }, "server.agent_url: must be an https URL"},
		{func(c *Config) { c.Server.AgentURL = "https://agents.example.com/x" }, "server.agent_url"},
		{func(c *Config) { c.Server.AgentURL = "https://u:p@agents.example.com" }, "server.agent_url"},
		{func(c *Config) { c.Server.AgentURL = "https:///" }, "server.agent_url"},
		{func(c *Config) { c.Server.MoshUDPPorts = PortRange{Low: 0, High: 99999} }, "server.mosh_udp_ports: must be low-high with ports from 1 to 65535; got 0-99999"},
		{func(c *Config) { c.Server.MoshUDPPorts = PortRange{Low: 61000, High: 60000} }, "server.mosh_udp_ports"},
		{func(c *Config) { c.Server.MoshUDPPorts = PortRange{Low: 1, High: 70000} }, "server.mosh_udp_ports"},
		{func(c *Config) { c.Defaults.Warnings = []Duration{Duration(time.Hour)} }, "defaults.warnings[0]: must be shorter than defaults.idle_timeout (1h); got 1h"},
		{func(c *Config) {
			c.Defaults.IdleTimeout = Duration(48 * time.Hour)
			c.Defaults.Warnings = []Duration{Duration(30 * time.Hour)}
		}, "defaults.warnings[0]: must be shorter than defaults.max_lifetime (1d); got 30h"},
		{func(c *Config) { c.Auth.Session.IdleTimeout = Duration(60 * Day) }, "auth.session.idle_timeout: must not be longer than auth.session.max_lifetime (30d); got 60d"},
		{func(c *Config) { c.Server.TimeZone = "Mars/Olympus" }, "server.time_zone: must be an IANA time zone"},
		{func(c *Config) { c.Server.TimeZone = "" }, "server.time_zone"},
		{func(c *Config) { c.Server.TimeZone = "Local" }, "server.time_zone"},
		{func(c *Config) { c.Users.UIDBase = 0 }, "users.uid_base: must be from 1000 to 1073741824; got 0"},
		{func(c *Config) { c.Users.UIDBase = 1 << 31 }, "users.uid_base"},
		{func(c *Config) { c.Users.LoginShells = []string{"tcsh"} }, `users.login_shells[0]: must be one of bash, zsh, fish; got "tcsh"`},
		{func(c *Config) { c.Users.LoginShells = []string{"zsh", "zsh"} }, "users.login_shells[1]: lists zsh twice"},
		{func(c *Config) { c.Users.Preview.Domain = "https://preview.example.com" }, "users.preview.domain"},
		{func(c *Config) { c.Users.Preview.TLSCertFile = "/c" }, "users.preview.tls_cert_file: must be set together"},
		{func(c *Config) {
			c.Server.PublicURL, c.Users.Preview.Domain = "https://tidepool.example.com", "Tidepool.example.com"
		}, "users.preview.domain: must not be server.public_url's host or a domain above it"},
		{func(c *Config) {
			c.Server.PublicURL, c.Users.Preview.Domain = "https://tidepool.example.com:8443", "example.com"
		}, "users.preview.domain: must not be server.public_url's host or a domain above it"},
		{func(c *Config) { c.Storage.DataDir = "data" }, `storage.data_dir: must be an absolute path; got "data"`},
		{func(c *Config) { c.Storage.ObjectStorage.Endpoint = "minio:9000" }, "storage.object_storage.endpoint"},
		{func(c *Config) { c.Storage.ObjectStorage.Endpoint = "https://k:s@minio:9000" }, "storage.object_storage.endpoint"},
		{func(c *Config) { c.Storage.ObjectStorage.AccessKeyID = "a" }, "storage.object_storage.access_key_id: must be set together"},
		{func(c *Config) { c.Archive.Backend = "tape" }, `archive.backend: must be one of s3, script, none; got "tape"`},
		{func(c *Config) { c.Archive.Backend = "script" }, "archive.script.path: must be set"},
		{func(c *Config) { c.Backup.SnapshotInterval = 0 }, "backup.snapshot_interval: must be a duration above 0"},
		{func(c *Config) { c.OpenTofu.Binary = " " }, "opentofu.binary: must be set"},
		{func(c *Config) { c.OpenTofu.CancelGrace = 0 }, "opentofu.cancel_grace:"},
		{func(c *Config) { c.OpenTofu.StateKeyFile = "keys/k" }, `opentofu.state_key_file: must be an absolute path; got "keys/k"`},
		{func(c *Config) { c.Connect.OnMissing = "ask" }, "connect.on_missing"},
		{func(c *Config) { c.Connect.OnStopped = "ask" }, "connect.on_stopped"},
		{func(c *Config) { c.Auth.BootstrapAdmin = admin("bad name:password-long-enough") }, "auth.bootstrap_admin: must be name or name:password"},
		{func(c *Config) { c.Auth.BootstrapAdmin = admin("admin:short") }, "auth.bootstrap_admin: password must be at least 12 characters"},
		{func(c *Config) { c.Auth.BootstrapAdmin = admin("admin:" + strings.Repeat("x", 1025)) }, "auth.bootstrap_admin: password must be at most 1024 bytes"},
		{func(c *Config) { c.Auth.Session.IdleTimeout = Duration(time.Minute) }, "auth.session.idle_timeout: must be at least 5m; got 1m"},
		{func(c *Config) { c.Auth.Session.MaxLifetime = 0 }, "auth.session.max_lifetime"},
		{func(c *Config) { c.Auth.Session.SecureCookie = "sometimes" }, "auth.session.secure_cookie"},
		{func(c *Config) { c.Auth.Session.Secret = "short" }, "auth.session.secret: must be at least 32 bytes"},
		{func(c *Config) { c.Auth.Proxy.TrustedProxies = []string{"10.0.0.0/33"} }, `auth.proxy.trusted_proxies[0]: "10.0.0.0/33" is not an IP address or CIDR`},
		{func(c *Config) { c.Auth.Proxy.TrustedProxies = []string{"fe80::1%eth0"} }, "auth.proxy.trusted_proxies[0]"},
		{func(c *Config) { c.Auth.Proxy.UserHeader = "X-User" }, "auth.proxy.user_header: requires auth.proxy.trusted_proxies"},
		{func(c *Config) { c.Auth.Proxy.AdminGroup = "ops" }, "auth.proxy.admin_group: requires auth.proxy.groups_header"},
		{func(c *Config) { c.Defaults.IdleTimeout = 0 }, "defaults.idle_timeout: must be a duration above 0"},
		{func(c *Config) { c.Defaults.MaxLifetime = 0 }, "defaults.max_lifetime"},
		{func(c *Config) { c.Defaults.IdleAction = "pause" }, "defaults.idle_action"},
		{func(c *Config) { c.Defaults.LifetimeAction = "pause" }, "defaults.lifetime_action"},
		{func(c *Config) { c.Defaults.Warnings = []Duration{0} }, "defaults.warnings[0]"},
		{func(c *Config) { c.Defaults.ActivitySignals = []string{"cpu"} }, `defaults.activity_signals[0]: must be one of sessions, input, agent_load, previews; got "cpu"`},
		{func(c *Config) { c.Defaults.ActivitySignals = []string{"input", "input"} }, `defaults.activity_signals[1]: "input" is listed twice`},
		{func(c *Config) { c.Defaults.AgentLoad.CPUPercent = 0 }, "defaults.agent_load.cpu_percent: must be from 1 to 100; got 0"},
		{func(c *Config) { c.Defaults.AgentLoad.Window = 0 }, "defaults.agent_load.window"},
		{func(c *Config) { c.Defaults.Pause.Max = 0 }, "defaults.pause.max"},
		{func(c *Config) { c.Defaults.Pause.MaxTotal = 0 }, "defaults.pause.max_total"},
		{func(c *Config) { c.Defaults.Pause.Max = Duration(2 * Year) }, "defaults.pause.max: must be at most 1y; got 2y"},
		{func(c *Config) { c.Defaults.Pause.Allowed, c.Defaults.Pause.MaxTotal = false, Duration(2*Year) }, "defaults.pause.max_total: must be at most"},
		{func(c *Config) { c.Defaults.Extend.MaxTotal = 0 }, "defaults.extend.max_total"},
		{func(c *Config) { c.Defaults.Extend.MaxTotal = Duration(2 * Year) }, "defaults.extend.max_total: must be at most"},
		{func(c *Config) { c.Defaults.Recording = "video" }, "defaults.recording"},
		{func(c *Config) { c.Defaults.Sessions.MaxPerUser = 0 }, "defaults.sessions.max_per_user: must be at least 1; got 0"},
		{func(c *Config) { c.Defaults.Sessions.MaxDuration = 0 }, "defaults.sessions.max_duration"},
		{func(c *Config) { c.Defaults.Home.Mode = "nfs" }, "defaults.home.mode"},
		{func(c *Config) { c.Defaults.Home.Size = 0 }, "defaults.home.size: must be a size above 0"},
		{func(c *Config) { c.Defaults.Home.SecondServer = "share" }, "defaults.home.second_server: must be one of"},
		{func(c *Config) { c.Defaults.Home.SecondServer = "require_network" }, "defaults.home.second_server: require_network needs"},
		{func(c *Config) { c.Defaults.Home.SecondServer, c.Defaults.Home.Mode = "snapshot_copy", "network" },
			`defaults.home.second_server: snapshot_copy needs defaults.home.mode block or sync; got "network"`},
		{func(c *Config) { c.Defaults.Snapshots.Keep = 0 }, "defaults.snapshots.keep: must be from 1 to 1000; got 0"},
		{func(c *Config) { c.Defaults.Snapshots.Keep = 1001 }, "defaults.snapshots.keep: must be from 1 to 1000; got 1001"},
		{func(c *Config) { c.Defaults.Data.Size = 0 }, "defaults.data.size"},
		{func(c *Config) { c.Defaults.Data.MountPath = "workspace" }, "defaults.data.mount_path"},
		{func(c *Config) { c.Defaults.Data.Expiry = 0 }, "defaults.data.expiry"},
		{func(c *Config) { c.Defaults.Snapshots.Schedule = "" }, "defaults.snapshots.schedule: must be off, a macro"},
		{func(c *Config) { c.Defaults.Snapshots.Schedule = "0 25 * * *" }, `defaults.snapshots.schedule: hour field "25": values must be from 0 to 23`},
		{func(c *Config) { c.Defaults.Snapshots.Schedule = "*/0 * * * *" }, "minute field"},
		{func(c *Config) { c.Defaults.Snapshots.Schedule = "* * * fri-mon *" }, "month field"},
		{func(c *Config) { c.Defaults.Snapshots.Schedule = "* * * * fri-mon" }, "a range must not run backwards"},
		{func(c *Config) { c.Defaults.Snapshots.Schedule = "* * * * 1-x" }, "day of week field"},
		{func(c *Config) { c.Defaults.Data.MountPath = "/data/../etc" }, "defaults.data.mount_path: must be a clean absolute path"},
		{func(c *Config) { c.Defaults.Data.MountPath = "/data\n/x" }, "defaults.data.mount_path: must be a clean absolute path"},
		{func(c *Config) { c.Defaults.Home.Excludes = []string{""} }, "defaults.home.excludes[0]: is empty"},
		{func(c *Config) { c.Defaults.Home.Excludes = []string{"/etc"} }, "defaults.home.excludes[0]: is an absolute path"},
		{func(c *Config) { c.Defaults.Home.Excludes = make([]string, 101) }, "defaults.home.excludes: must have at most 100 patterns"},
		{func(c *Config) { c.Defaults.AgentLoad.Processes = make([]string, 101) }, "defaults.agent_load.processes: must have at most 100 entries"},
		{func(c *Config) { c.Defaults.Sync.PushInterval = 0 }, "defaults.sync.push_interval"},
		{func(c *Config) { c.Defaults.Network.Mode = "open" }, "defaults.network.mode"},
		{func(c *Config) { c.Defaults.Network.Reachability = "vpn" }, "defaults.network.reachability"},
		{func(c *Config) { c.Defaults.Previews.Access = "anyone" }, "defaults.previews.access"},
		{func(c *Config) { c.Defaults.Previews.RateLimit.RPS = 0 }, "defaults.previews.rate_limit.rps"},
		{func(c *Config) { c.Defaults.Previews.RateLimit.Burst = 0 }, "defaults.previews.rate_limit.burst"},
		{func(c *Config) { c.Defaults.Agent.OfflineGrace = 0 }, "defaults.agent.offline_grace"},
		{func(c *Config) { c.Defaults.Agent.OfflineAction = "terminate" }, "defaults.agent.offline_action"},
		{func(c *Config) { c.Defaults.Pool.Mode = "warm" }, "defaults.pool.mode"},
		{func(c *Config) { c.Defaults.Pool.MaxAge = 0 }, "defaults.pool.max_age"},
		{func(c *Config) { c.Defaults.Retries.Attempts = 0 }, "defaults.retries.attempts"},
		{func(c *Config) { c.Defaults.Retries.Attempts = 21 }, "defaults.retries.attempts"},
		{func(c *Config) { c.Defaults.Retries.InitialBackoff = 0 }, "defaults.retries.initial_backoff"},
		{func(c *Config) { c.Defaults.Jobs.MaxRuntime = 0 }, "defaults.jobs.max_runtime"},
		{func(c *Config) { c.Quotas.ConcurrentVMs.Action = "" }, `quotas.concurrent_vms.action: must be one of warn, block, stop; got ""`},
		{func(c *Config) { c.Quotas.Storage.Action = "deny" }, "quotas.storage.action"},
		{func(c *Config) { c.Quotas.VMHours.Limit = 100 }, "quotas.vm_hours.action"},
		{func(c *Config) { c.Quotas.Cost.Limit = 100 }, "quotas.cost.action"},
		{func(c *Config) { c.Quotas.ConcurrentJobs.Action = "x" }, "quotas.concurrent_jobs.action"},
		{func(c *Config) { c.Quotas.JobHours.Limit = 1 }, "quotas.job_hours.action"},
		{func(c *Config) { c.HostDefaults.Enforcement = "none" }, "host_defaults.enforcement"},
		{func(c *Config) { c.HostDefaults.LoginMode = "any" }, "host_defaults.login_mode"},
		{func(c *Config) { c.HostDefaults.Recording = "all" }, "host_defaults.recording"},
		{func(c *Config) { c.HostDefaults.JITMaxDuration = 0 }, "host_defaults.jit_max_duration"},
		{func(c *Config) { c.HostDefaults.Approvers = nil }, "host_defaults.approvers: must list admins, label_approvers or both"},
		{func(c *Config) { c.HostDefaults.Approvers = []string{"owners"} }, "host_defaults.approvers[0]"},
		{func(c *Config) { c.HostDefaults.ApprovalsRequired = 3 }, "host_defaults.approvals_required: must be 1 or 2; got 3"},
		{func(c *Config) { c.HostDefaults.GrantExpiry = "never" }, "host_defaults.grant_expiry"},
		{func(c *Config) { c.Retention.Recordings.ArchiveAfter = 0 }, "retention.recordings.archive_after"},
		{func(c *Config) { c.Retention.Recordings.Local = 0 }, "retention.recordings.local"},
		{func(c *Config) { c.Retention.Recordings.Archive = 0 }, "retention.recordings.archive:"},
		{func(c *Config) { c.Retention.Recordings.Local = Duration(500 * time.Millisecond) },
			"retention.recordings.local: must be a duration of at least 1s"},
		{func(c *Config) { c.Retention.Recordings.Floor.Archive = Duration(time.Millisecond) },
			"retention.recordings.floor.archive: must be off or a duration of at least 1s"},
		{func(c *Config) { c.Retention.Recordings.DiskReserve = 0 }, "retention.recordings.disk_reserve: must be a size above 0"},
		{func(c *Config) { c.Retention.Audit = 0 }, "retention.audit"},
		{func(c *Config) { c.Retention.Activity = 0 }, "retention.activity"},
		{func(c *Config) { c.Retention.OffboardedVolumes = 0 }, "retention.offboarded_volumes"},
		{func(c *Config) { c.JobStorage.ArtifactsMaxSize = 0 }, "jobs.artifacts_max_size: must be a size above 0 and at most 5GB"},
		{func(c *Config) { c.JobStorage.ArtifactsMaxSize = MaxJobArtifacts + 1 }, "jobs.artifacts_max_size"},
		{func(c *Config) { c.JobStorage.ArtifactsMaxTotal = 0 }, "jobs.artifacts_max_total: must be a size above 0"},
		{func(c *Config) { c.JobStorage.Retention = 0 }, "jobs.retention"},
	}
	for _, tt := range tests {
		c := validDefault()
		tt.mutate(c)
		err := c.Validate()
		if err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("error = %v, want %q", err, tt.want)
		}
	}
}

// TestValidationHidesSecrets checks errors about secret values never
// repeat them.
func TestValidationHidesSecrets(t *testing.T) {
	t.Parallel()
	c := validDefault()
	c.Auth.BootstrapAdmin = admin("bad name:hunter2-hunter2")
	c.Storage.ObjectStorage.Endpoint = "AKIAX:sekrit2@s3.example.com"
	c.Server.PublicURL = "https://u:12/sekrit3@host"
	err := c.Validate()
	for _, s := range []string{"hunter2", "sekrit", "AKIAX"} {
		if err == nil || strings.Contains(err.Error(), s) {
			t.Errorf("error %v repeats %q", err, s)
		}
	}
}

func TestAgentEndpoint(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		s    Server
		want string
	}{
		{Server{AgentListen: ":8443"}, "https://localhost:8443"},
		{Server{AgentListen: ":8443", PublicURL: "https://tidepool.example.com/x"}, "https://tidepool.example.com:8443"},
		{Server{AgentListen: "0.0.0.0:9443", PublicURL: "http://[::1]:8080"}, "https://[::1]:9443"},
		{Server{AgentListen: ":8443", PublicURL: "https://tidepool.example.com", AgentURL: "https://agents.example.com"}, "https://agents.example.com"},
	} {
		if got := c.s.AgentEndpoint().String(); got != c.want {
			t.Errorf("AgentEndpoint(%+v) = %q, want %q", c.s, got, c.want)
		}
	}
}
