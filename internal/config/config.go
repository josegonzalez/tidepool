// Package config loads Tidepool's configuration: a YAML file (by default
// /data/tidepool.yml) plus TIDEPOOL_* environment variables, with the
// environment winning (PRD §7.25). The reference, with every default, is
// PRD §7.25.1.
//
// Every field carries these struct tags besides its yaml name:
//
//	env      on a field with yaml:"-", the environment variable (without
//	         the prefix) it is read from, such as TOFU_STATE_KEY
//	restart  "true" marks a field, or a block and everything under it, that
//	         a reload cannot change (PRD §7.25.2)
//	secret   what the redacted view shows (see secret.go)
package config

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/josegonzalez/tidepool/internal/loginshell"
)

// DefaultPath is where the configuration file is read from when no path
// is given.
const DefaultPath = "/data/tidepool.yml"

// Config is Tidepool's configuration.
type Config struct {
	Server   Server   `yaml:"server" secret:"false"`
	Users    Users    `yaml:"users" secret:"false"`
	Storage  Storage  `yaml:"storage"`
	Archive  Archive  `yaml:"archive" secret:"false"`
	Backup   Backup   `yaml:"backup" secret:"false"`
	OpenTofu OpenTofu `yaml:"opentofu"`
	// Keys holds how the keys in <data_dir>/keys are kept (§8.7.3).
	Keys         Keys             `yaml:"keys" secret:"false"`
	Connect      Connect          `yaml:"connect" secret:"false"`
	Auth         Auth             `yaml:"auth"`
	Defaults     TemplateDefaults `yaml:"defaults" secret:"false"`
	Quotas       Quotas           `yaml:"quotas" secret:"false"`
	HostDefaults HostDefaults     `yaml:"host_defaults" secret:"false"`
	// Hosts holds the settings of registered hosts (§7.35).
	Hosts Hosts `yaml:"hosts" secret:"false"`
	// Discovery holds the settings every discovery source shares
	// (§7.35.13).
	Discovery Discovery `yaml:"discovery" secret:"false"`
	// Reconcile holds how often provider resources are compared with
	// the servers (§7.1.4).
	Reconcile Reconcile `yaml:"reconcile" secret:"false"`
	// Gateway holds how the SSH gateway is advertised (§7.11.2).
	Gateway   Gateway   `yaml:"gateway" secret:"false"`
	Retention Retention `yaml:"retention" secret:"false"`
	// JobStorage holds what the control server keeps of non-interactive
	// jobs (§7.31).
	JobStorage JobStorage `yaml:"jobs" secret:"false"`
	// PermissionSets are permission sets declared in the file (§7.26.4),
	// which win over a database set of the same name.
	PermissionSets PermissionSets `yaml:"permission_sets" secret:"false"`
	// Templates are templates declared in the file (§7.2, §7.25.1),
	// which win over a database template of the same name.
	Templates Templates `yaml:"templates" secret:"false"`
	// Providers are the providers templates create servers with (§7.3),
	// declared in the file; their env values are secret.
	Providers Providers `yaml:"providers" secret:"false"`
	// ProvidersAllowedEnv names the environment variables a provider
	// managed in the database may set (§7.25.1). Only the operator sets
	// it; none by default. It is meant for credential and endpoint names
	// only. Names that make a script or a tool it runs run other code are
	// refused even here (DangerousEnv), as best effort, and an endpoint or
	// proxy variable it allows can still redirect a script's credentials.
	ProvidersAllowedEnv []string `yaml:"providers_allowed_env" secret:"false"`
	// DiscoverySources are discovery sources declared in the file
	// (§7.35.13), which win over a database source of the same name.
	DiscoverySources DiscoverySources `yaml:"discovery_sources" secret:"false"`
	// SecretStores are secret stores declared in the file (§7.19.2),
	// which win over a database store of the same name. They hold no
	// credential.
	SecretStores SecretStores `yaml:"secret_stores" secret:"false"`
	// The notifications block (email and webhooks, §7.32) comes with
	// M12.1; until then the key is refused like any unknown key.
}

// Server holds the installation's addresses and time zone.
type Server struct {
	// PublicURL is the URL users, agents and identity tokens reach the
	// control server at.
	PublicURL  string `yaml:"public_url" secret:"url"`
	HTTPListen string `yaml:"http_listen" restart:"true"`
	// MetricsListen is where GET /metrics is served, apart from the UI and
	// API; "off" or empty serves no metrics (§13.14).
	MetricsListen string    `yaml:"metrics_listen" restart:"true"`
	SSHListen     string    `yaml:"ssh_listen" restart:"true"`
	MoshUDPPorts  PortRange `yaml:"mosh_udp_ports" restart:"true"`
	// AgentListen is where the agents' endpoints are served over TLS
	// that Tidepool ends itself, with a certificate from its TLS CA, so
	// agents can present their client certificates (§7.4.4, §13.12).
	AgentListen string `yaml:"agent_listen" restart:"true"`
	// AgentURL is the https URL agents reach AgentListen at; empty is
	// public_url's host on AgentListen's port. Its host is the name the
	// agent listener's certificate carries.
	AgentURL string `yaml:"agent_url" secret:"url" restart:"true"`
	// TimeZone is the IANA name warm pool schedules use when they name
	// none (§7.5).
	TimeZone string `yaml:"time_zone"`
}

// MetricsOff is the server.metrics_listen value that serves no metrics.
const MetricsOff = "off"

// MetricsEnabled reports whether metrics_listen names an address, rather
// than being "off" or empty.
func (s Server) MetricsEnabled() bool {
	return s.MetricsListen != "" && s.MetricsListen != MetricsOff
}

// AgentEndpoint returns the URL agents reach the agent listener at:
// agent_url, or else https://<public_url's host>:<agent_listen's port>,
// with localhost for a missing host. A valid configuration always has
// one.
func (s Server) AgentEndpoint() *url.URL {
	if s.AgentURL != "" {
		u, _ := url.Parse(s.AgentURL)
		return u
	}
	host := "localhost"
	if u, err := url.Parse(s.PublicURL); err == nil && s.PublicURL != "" && u.Hostname() != "" {
		host = u.Hostname()
	}
	_, port, _ := net.SplitHostPort(s.AgentListen)
	return &url.URL{Scheme: "https", Host: net.JoinHostPort(host, port)}
}

// Users holds account settings.
type Users struct {
	// UIDBase is the first UID and GID handed out (§7.9.2).
	UIDBase int `yaml:"uid_base"`
	// LoginShells are the login shells users may choose from the
	// catalog (§7.9.2); every one by default.
	LoginShells []string `yaml:"login_shells"`
	Preview     Preview  `yaml:"preview"`
}

// Preview holds the HTTP preview domain and its optional certificate
// (§7.18.1).
type Preview struct {
	Domain      string `yaml:"domain"`
	TLSCertFile string `yaml:"tls_cert_file"`
	TLSKeyFile  string `yaml:"tls_key_file"`
}

// Storage holds the data directory and the object storage used by sync
// home mode and the S3 archive backend.
type Storage struct {
	DataDir       string        `yaml:"data_dir" restart:"true" secret:"false"`
	ObjectStorage ObjectStorage `yaml:"object_storage"`
}

// ObjectStorage is an S3-compatible bucket.
type ObjectStorage struct {
	Endpoint        string `yaml:"endpoint" secret:"url"`
	Bucket          string `yaml:"bucket" secret:"false"`
	Prefix          string `yaml:"prefix" secret:"false"`
	Region          string `yaml:"region" secret:"false"`
	AccessKeyID     Secret `yaml:"access_key_id" secret:"true"`
	SecretAccessKey Secret `yaml:"secret_access_key" secret:"true"`
}

// Archive selects where recordings, job artifacts and database snapshots
// are archived (§7.16, §7.33.2).
type Archive struct {
	Backend string        `yaml:"backend"`
	Script  ArchiveScript `yaml:"script"`
}

// ArchiveScript is the script archive backend.
type ArchiveScript struct {
	Path string `yaml:"path"`
}

// Backup holds the database backup settings (§7.33.2).
type Backup struct {
	SnapshotInterval Duration `yaml:"snapshot_interval"`
	Replication      bool     `yaml:"replication"`
}

// OpenTofu holds the module runner's settings (§7.3.2, §7.33.1).
type OpenTofu struct {
	Binary          string `yaml:"binary" secret:"false"`
	StateEncryption bool   `yaml:"state_encryption"`
	// StateKeyFile is the state encryption key's file; when unset,
	// <data_dir>/keys/tofu-state.key (StateKeyPath).
	StateKeyFile string `yaml:"state_key_file" secret:"false"`
	// StateKey is the state encryption key itself. It is read only from
	// TIDEPOOL_TOFU_STATE_KEY and is never written to the file or the
	// database; when empty, StateKeyFile is used.
	StateKey Secret `yaml:"-" env:"TOFU_STATE_KEY" secret:"true"`
	// CancelGrace is how long OpenTofu gets to finish writing its state
	// after a call is cancelled or times out, before it is killed. A
	// server shutdown gives it only the short kill delay instead.
	CancelGrace Duration `yaml:"cancel_grace"`
}

// StateKeyPath returns the state encryption key's file under the data
// directory dataDir.
func (o OpenTofu) StateKeyPath(dataDir string) string {
	if o.StateKeyFile != "" {
		return o.StateKeyFile
	}
	return filepath.Join(dataDir, "keys", "tofu-state.key")
}

// Connect decides what connecting to a missing or stopped server does
// (§7.1.3).
type Connect struct {
	OnMissing string `yaml:"on_missing"`
	OnStopped string `yaml:"on_stopped"`
}

// Auth holds web sign-in settings, with Logpond's keys and defaults
// (Logpond §7.14, PRD §7.26.1).
type Auth struct {
	// BootstrapAdmin names the admin created when no enabled admin
	// exists: "name" or "name:password".
	BootstrapAdmin BootstrapAdmin `yaml:"bootstrap_admin"`
	Session        AuthSession    `yaml:"session"`
	Proxy          AuthProxy      `yaml:"proxy" secret:"false"`
}

// AuthSession holds the sign-in session settings.
type AuthSession struct {
	IdleTimeout  Duration `yaml:"idle_timeout"`
	MaxLifetime  Duration `yaml:"max_lifetime"`
	SecureCookie string   `yaml:"secure_cookie" secret:"false"`
	// Secret signs session cookies; empty means one is generated.
	Secret Secret `yaml:"secret" secret:"true"`
}

// AuthProxy holds proxy-header sign-in settings.
type AuthProxy struct {
	UserHeader   string `yaml:"user_header"`
	GroupsHeader string `yaml:"groups_header"`
	AdminGroup   string `yaml:"admin_group"`
	// TokenSignInWindow is how long a proxy user's API tokens keep
	// working after the user's last sign-in through the proxy (§7.26.3);
	// 0 (off) never stops them.
	TokenSignInWindow Duration `yaml:"token_sign_in_window"`
	TrustedProxies    []string `yaml:"trusted_proxies"`
	// TrustedProxiesExplicit records whether trusted_proxies was set in
	// the file or the environment rather than defaulted.
	TrustedProxiesExplicit bool `yaml:"-"`
}

// TrustsForwardedHeaders reports whether X-Forwarded-For,
// X-Forwarded-Proto and user_header are believed from a peer in
// TrustedProxies. They are only when trusted_proxies was set explicitly
// and isn't empty: the default list is too wide to vouch for a client.
func (p AuthProxy) TrustsForwardedHeaders() bool {
	return p.TrustedProxiesExplicit && len(p.TrustedProxies) > 0
}

// DefaultTrustedProxies is auth.proxy.trusted_proxies when none is set:
// loopback and private networks, as in Logpond.
var DefaultTrustedProxies = []string{
	"127.0.0.0/8", "::1/128", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7",
}

// TemplateDefaults is the global defaults block every template inherits
// and overrides field by field (§7.28).
type TemplateDefaults struct {
	IdleTimeout     Duration      `yaml:"idle_timeout"`
	MaxLifetime     Duration      `yaml:"max_lifetime"`
	IdleAction      string        `yaml:"idle_action"`
	LifetimeAction  string        `yaml:"lifetime_action"`
	Warnings        []Duration    `yaml:"warnings"`
	ActivitySignals []string      `yaml:"activity_signals"`
	AgentLoad       AgentLoad     `yaml:"agent_load"`
	Pause           Pause         `yaml:"pause"`
	Extend          Extend        `yaml:"extend"`
	Recording       string        `yaml:"recording"`
	Sessions        Sessions      `yaml:"sessions"`
	Home            Home          `yaml:"home"`
	Data            Data          `yaml:"data"`
	Snapshots       Snapshots     `yaml:"snapshots"`
	Sync            Sync          `yaml:"sync"`
	Network         Network       `yaml:"network"`
	Previews        Previews      `yaml:"previews"`
	Agent           AgentDefaults `yaml:"agent"`
	Pool            Pool          `yaml:"pool"`
	Retries         Retries       `yaml:"retries"`
	Jobs            Jobs          `yaml:"jobs"`
}

// AgentLoad is the agent load activity signal (§7.7.1).
type AgentLoad struct {
	CPUPercent int      `yaml:"cpu_percent"`
	Window     Duration `yaml:"window"`
	Processes  []string `yaml:"processes"`
}

// Pause holds the pause rules (§7.8): whether users may pause, whether
// a pause holds the lifetime timer, the longest pause, and the most time
// a server may spend paused in one lifetime and in one calendar month.
type Pause struct {
	Allowed       bool     `yaml:"allowed"`
	HoldsLifetime bool     `yaml:"holds_lifetime"`
	Max           Duration `yaml:"max"`
	MaxTotal      Duration `yaml:"max_total"`
}

// Extend holds the rules for extending a server's lifetime (§7.7.2):
// whether users may, and the most they may add to one lifetime in all.
type Extend struct {
	Allowed  bool     `yaml:"allowed"`
	MaxTotal Duration `yaml:"max_total"`
}

// Sessions holds the session limits (§7.11.6).
type Sessions struct {
	MaxPerUser  int      `yaml:"max_per_user"`
	MaxDuration Duration `yaml:"max_duration"`
	// IdleDisconnect is 0 ("off") when idle sessions are kept.
	IdleDisconnect Duration `yaml:"idle_disconnect"`
}

// Home holds the home storage settings (§7.9.2, §7.9.3, §7.9.5).
type Home struct {
	Mode         string   `yaml:"mode"`
	Size         Size     `yaml:"size"`
	SecondServer string   `yaml:"second_server"`
	Excludes     []string `yaml:"excludes"`
}

// Data holds the data volume settings (§7.9.4, §7.29).
type Data struct {
	Size      Size     `yaml:"size"`
	MountPath string   `yaml:"mount_path"`
	Expiry    Duration `yaml:"expiry"`
}

// Snapshots holds the volume snapshot schedule (§7.29): when scheduled
// snapshots are taken, and how many of each volume's are kept.
type Snapshots struct {
	Schedule string `yaml:"schedule"`
	Keep     int    `yaml:"keep"`
}

// MaxSnapshotsKeep is the most scheduled snapshots of a volume a
// template may keep.
const MaxSnapshotsKeep = 1000

// Sync holds sync home mode settings (§7.9.5).
type Sync struct {
	PushInterval Duration `yaml:"push_interval"`
}

// Network holds the networking settings (§7.10).
type Network struct {
	Mode         string `yaml:"mode"`
	DirectAccess bool   `yaml:"direct_access"`
	Reachability string `yaml:"reachability"`
}

// Previews holds the HTTP preview settings (§7.18).
type Previews struct {
	Access    string    `yaml:"access"`
	RateLimit RateLimit `yaml:"rate_limit"`
}

// RateLimit is a token bucket: a steady rate and a burst.
type RateLimit struct {
	RPS   int `yaml:"rps"`
	Burst int `yaml:"burst"`
}

// AgentDefaults holds the agent's offline behavior (§7.6.6).
type AgentDefaults struct {
	OfflineGrace  Duration `yaml:"offline_grace"`
	OfflineAction string   `yaml:"offline_action"`
}

// Pool holds the warm pool settings (§7.5): the mode (off, fixed or
// schedule), the size a fixed pool keeps ready, a schedule pool's
// windows, the time zone its windows are in (server.time_zone when
// empty), the region the pool runs in (the template's first when empty)
// and how old a pool server may get before it is replaced.
type Pool struct {
	Mode     string       `yaml:"mode"`
	Size     int          `yaml:"size"`
	Schedule []PoolWindow `yaml:"schedule"`
	TimeZone string       `yaml:"time_zone"`
	Region   string       `yaml:"region"`
	MaxAge   Duration     `yaml:"max_age"`
}

// MaxRetryAttempts is the most attempts a retry policy may give a call
// or a step.
const MaxRetryAttempts = 20

// Retries holds the retry policy for provider calls and bootstrap steps
// (§7.34.1).
type Retries struct {
	Attempts       int      `yaml:"attempts"`
	InitialBackoff Duration `yaml:"initial_backoff"`
}

// Jobs holds the non-interactive job settings (§7.31).
type Jobs struct {
	MaxRuntime    Duration `yaml:"max_runtime"`
	UsePool       bool     `yaml:"use_pool"`
	AttachVolumes bool     `yaml:"attach_volumes"`
}

// Quotas holds the default quotas (§7.21.1).
type Quotas struct {
	ConcurrentVMs  CountQuota  `yaml:"concurrent_vms"`
	Storage        SizeQuota   `yaml:"storage"`
	VMHours        AmountQuota `yaml:"vm_hours"`
	Cost           AmountQuota `yaml:"cost"`
	ConcurrentJobs CountQuota  `yaml:"concurrent_jobs"`
	JobHours       AmountQuota `yaml:"job_hours"`
	// WarnAt is the share of an hours or cost cap that warns.
	WarnAt Percent `yaml:"warn_at"`
	// PoolBudgetCents is what unclaimed warm pool servers may cost in a
	// UTC calendar month, in cents (§7.5, §7.21.2), or Unlimited ("off").
	PoolBudgetCents Budget `yaml:"pool_budget_cents"`
}

// CountQuota is a quota on a number of things.
type CountQuota struct {
	Limit  Count  `yaml:"limit"`
	Action string `yaml:"action"`
}

// SizeQuota is a quota on bytes.
type SizeQuota struct {
	Limit  SizeLimit `yaml:"limit"`
	Action string    `yaml:"action"`
}

// AmountQuota is a quota on hours or estimated cost per month.
type AmountQuota struct {
	Limit  Amount `yaml:"limit"`
	Action string `yaml:"action"`
}

// HostDefaults is the block every host profile inherits (§7.35.2).
type HostDefaults struct {
	Enforcement string `yaml:"enforcement"`
	// GatewaySSHD has the agent give the gateway an sshd of its own (§7.35.4).
	GatewaySSHD       bool     `yaml:"gateway_sshd"`
	LoginMode         string   `yaml:"login_mode"`
	Sudo              bool     `yaml:"sudo"`
	Recording         string   `yaml:"recording"`
	StandingAccess    bool     `yaml:"standing_access"`
	JITMaxDuration    Duration `yaml:"jit_max_duration"`
	Approvers         []string `yaml:"approvers"`
	ApprovalsRequired int      `yaml:"approvals_required"`
	Breakglass        bool     `yaml:"breakglass"`
	GrantExpiry       string   `yaml:"grant_expiry"`
}

// Hosts holds the settings of registered hosts (§7.35).
type Hosts struct {
	// CheckInterval is the time between checks of an agentless host, at
	// least MinHostCheckInterval; "off" (0) checks none.
	CheckInterval Duration `yaml:"check_interval"`
}

// MinHostCheckInterval is the shortest hosts.check_interval, more than which
// fail2ban's stricter modes could take for an attack.
const MinHostCheckInterval = 3 * time.Minute

func (h Hosts) validate(ch *checker) {
	if h.CheckInterval != 0 && h.CheckInterval.Std() < MinHostCheckInterval {
		ch.add("hosts.check_interval", "must be at least 3m, or off")
	}
}

// Reconcile holds how often reconciliation runs (§7.1.4).
type Reconcile struct {
	// Interval is the time between checks, at least a minute; "off" (0)
	// checks only at startup and when an admin asks.
	Interval Duration `yaml:"interval"`
}

// MinReconcileInterval is the shortest reconcile.interval.
const MinReconcileInterval = time.Minute

func (r Reconcile) validate(ch *checker) {
	if r.Interval != 0 && r.Interval.Std() < MinReconcileInterval {
		ch.add("reconcile.interval", "must be at least 1m, or off")
	}
}

// Gateway holds how users are told to reach the SSH gateway (§7.11.2).
type Gateway struct {
	// AdvertiseAddr is the host:port GET /api/gateway and `tidepool
	// ssh-config` give for the gateway; empty is public_url's host and
	// ssh_listen's port.
	AdvertiseAddr string `yaml:"advertise_addr"`
}

func (g Gateway) validate(ch *checker) {
	if g.AdvertiseAddr == "" {
		return
	}
	host, port, err := net.SplitHostPort(g.AdvertiseAddr)
	n, perr := strconv.Atoi(port)
	// An IPv6 address must be in brackets, and only an IPv6 address.
	ip, ipErr := netip.ParseAddr(host)
	bracketed := strings.HasPrefix(g.AdvertiseAddr, "[")
	if err != nil || !ValidHost(host) || bracketed != (ipErr == nil && ip.Is6()) || perr != nil || n < 1 || n > 65535 {
		ch.add("gateway.advertise_addr", "must be host:port, with a hostname or an IP address (IPv6 in brackets) and a port from 1 to 65535")
	}
}

// Retention holds how long things are kept (§7.16, §7.24, §7.26.2,
// §7.27).
type Retention struct {
	Recordings        RecordingRetention `yaml:"recordings"`
	Audit             Duration           `yaml:"audit"`
	Activity          Duration           `yaml:"activity"`
	OffboardedVolumes Duration           `yaml:"offboarded_volumes"`
}

// RecordingRetention holds the recording archive model and the disk
// reserve (§7.16).
type RecordingRetention struct {
	ArchiveAfter Duration `yaml:"archive_after"`
	Local        Duration `yaml:"local"`
	Archive      Duration `yaml:"archive"`
	DiskReserve  Size     `yaml:"disk_reserve"`
	// Floor is the least a template or host profile may set the local
	// and archive deletions to (§7.16).
	Floor RecordingFloor `yaml:"floor"`
}

// JobStorage holds what is kept of non-interactive jobs (§7.31): the
// largest artifacts a job may leave (the tar of its files, before it is
// compressed), the most the bundles kept for one user may take together,
// and how long a job's output and artifacts are kept after it ended.
type JobStorage struct {
	ArtifactsMaxSize  Size     `yaml:"artifacts_max_size"`
	ArtifactsMaxTotal Size     `yaml:"artifacts_max_total"`
	Retention         Duration `yaml:"retention"`
}

// MaxJobArtifacts is the largest jobs.artifacts_max_size: what the
// archive backend stores in one object.
const MaxJobArtifacts = 5 << 30

func (j JobStorage) validate(ch *checker) {
	if j.ArtifactsMaxSize <= 0 || j.ArtifactsMaxSize > MaxJobArtifacts {
		ch.add("jobs.artifacts_max_size", "must be a size above 0 and at most 5GB")
	}
	if j.ArtifactsMaxTotal <= 0 {
		ch.add("jobs.artifacts_max_total", "must be a size above 0")
	}
	ch.positive("jobs.retention", j.Retention)
}

// RecordingFloor holds the minimum recording retention times; 0 (off)
// sets no minimum.
type RecordingFloor struct {
	Local   Duration `yaml:"local"`
	Archive Duration `yaml:"archive"`
}

// Default returns the configuration with every default from PRD §7.25.1.
func Default() *Config {
	return &Config{
		Server: Server{
			HTTPListen:    ":8080",
			MetricsListen: "127.0.0.1:9464",
			SSHListen:     ":22",
			AgentListen:   ":8443",
			MoshUDPPorts:  PortRange{Low: 60000, High: 61000},
			TimeZone:      "UTC",
		},
		Users:   Users{UIDBase: 10000, LoginShells: loginshell.Names()},
		Storage: Storage{DataDir: "/data", ObjectStorage: ObjectStorage{Prefix: "tidepool"}},
		Archive: Archive{Backend: "s3"},
		Backup:  Backup{SnapshotInterval: Duration(Day), Replication: true},
		OpenTofu: OpenTofu{
			Binary:          "tofu",
			StateEncryption: true,
			CancelGrace:     Duration(2 * time.Minute),
			// StateKeyFile is <data_dir>/keys/tofu-state.key when unset.
		},
		Keys:    Keys{KMS: KMS{Vault: KMSVaultKey{Mount: DefaultVaultMount}}, Rotation: defaultRotation()},
		Connect: Connect{OnMissing: "prompt", OnStopped: "create"},
		Auth: Auth{
			Session: AuthSession{
				IdleTimeout:  Duration(7 * Day),
				MaxLifetime:  Duration(30 * Day),
				SecureCookie: "auto",
			},
			Proxy: AuthProxy{TokenSignInWindow: Duration(7 * Day)},
		},
		Defaults: TemplateDefaults{
			IdleTimeout:     Duration(time.Hour),
			MaxLifetime:     Duration(Day),
			IdleAction:      "stop",
			LifetimeAction:  "terminate",
			Warnings:        []Duration{Duration(15 * time.Minute), Duration(time.Minute)},
			ActivitySignals: []string{"sessions", "input", "agent_load", "previews"},
			AgentLoad:       AgentLoad{CPUPercent: 10, Window: Duration(5 * time.Minute), Processes: []string{}},
			Pause:           Pause{Allowed: true, HoldsLifetime: true, Max: Duration(Day), MaxTotal: Duration(7 * Day)},
			Extend:          Extend{Allowed: true, MaxTotal: Duration(Day)},
			Recording:       "output",
			Sessions:        Sessions{MaxPerUser: 20, MaxDuration: Duration(Day)},
			Home: Home{
				Mode:         "block",
				Size:         20 << 30,
				SecondServer: "fresh",
				Excludes:     []string{"~/.cache", "node_modules"},
			},
			Data:      Data{Size: 50 << 30, MountPath: "/workspace", Expiry: Duration(30 * Day)},
			Snapshots: Snapshots{Schedule: "off", Keep: 7},
			Sync:      Sync{PushInterval: Duration(15 * time.Minute)},
			Network:   Network{Mode: "private", Reachability: "tunnel"},
			Previews:  Previews{Access: "owner_choice", RateLimit: RateLimit{RPS: 100, Burst: 200}},
			Agent:     AgentDefaults{OfflineGrace: Duration(6 * time.Hour), OfflineAction: "stop"},
			Pool:      Pool{Mode: "off", Schedule: []PoolWindow{}, MaxAge: Duration(Day)},
			Retries:   Retries{Attempts: 5, InitialBackoff: Duration(15 * time.Second)},
			Jobs:      Jobs{MaxRuntime: Duration(2 * time.Hour)},
		},
		Quotas: Quotas{
			ConcurrentVMs:   CountQuota{Limit: 3, Action: "block"},
			Storage:         SizeQuota{Limit: 500 << 30, Action: "block"},
			VMHours:         AmountQuota{Limit: Unlimited},
			Cost:            AmountQuota{Limit: Unlimited},
			ConcurrentJobs:  CountQuota{Limit: 5, Action: "block"},
			JobHours:        AmountQuota{Limit: Unlimited},
			WarnAt:          80,
			PoolBudgetCents: Unlimited,
		},
		HostDefaults: HostDefaults{
			Enforcement:       "gateway_only",
			LoginMode:         "mapped",
			Recording:         "output_input",
			StandingAccess:    true,
			JITMaxDuration:    Duration(8 * time.Hour),
			Approvers:         []string{"admins", "label_approvers"},
			ApprovalsRequired: 1,
			GrantExpiry:       "end",
		},
		Hosts:     Hosts{CheckInterval: Duration(5 * time.Minute)},
		Discovery: Discovery{GoneGrace: Duration(Day)},
		Reconcile: Reconcile{Interval: Duration(10 * time.Minute)},
		Retention: Retention{
			Recordings: RecordingRetention{
				ArchiveAfter: Duration(7 * Day),
				Local:        Duration(30 * Day),
				Archive:      Duration(Year),
				DiskReserve:  5 << 30,
			},
			Audit:             Duration(Year),
			Activity:          Duration(90 * Day),
			OffboardedVolumes: Duration(30 * Day),
		},
		JobStorage: JobStorage{ArtifactsMaxSize: 1 << 30, ArtifactsMaxTotal: 10 << 30, Retention: Duration(30 * Day)},
	}
}

// LookupEnv reads an environment variable; os.LookupEnv is one.
type LookupEnv func(key string) (string, bool)

// Load reads the configuration from the file at path and the process
// environment. See LoadWith.
func Load(path string) (*Config, error) { return LoadWith(path, os.LookupEnv) }

// defaultPath is the file an empty path reads; tests point it elsewhere.
var defaultPath = DefaultPath

// LoadWith reads the configuration: the defaults, then the YAML file at
// path, then environment variables read through lookup, then validation.
// An empty path reads DefaultPath, which may be missing (the defaults and
// the environment are then the whole configuration); a path given
// explicitly must exist. The file holds one YAML document, and unknown
// keys in it are an error, so a misspelt key does not silently keep its
// default.
func LoadWith(path string, lookup LookupEnv) (*Config, error) {
	c, _, err := load(path, lookup, false)
	return c, err
}

// load is LoadWith, also reporting whether the file was found. With
// mustExist, a missing DefaultPath is an error too.
func load(path string, lookup LookupEnv, mustExist bool) (*Config, bool, error) {
	allowMissing := false
	if path == "" {
		path, allowMissing = defaultPath, !mustExist
	}
	c := Default()
	found, err := c.readFile(path, allowMissing)
	if err != nil {
		return nil, false, err
	}
	if err := applyEnv(c, lookup); err != nil {
		return nil, false, err
	}
	c.finish()
	if err := c.Validate(); err != nil {
		return nil, false, err
	}
	return c, found, nil
}

// readFile decodes the file at path into c and reports whether it exists.
func (c *Config) readFile(path string, allowMissing bool) (bool, error) {
	f, err := os.Open(path) // #nosec G304 -- the operator names the config file.
	if errors.Is(err, os.ErrNotExist) && allowMissing {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("reading %s: %w", path, err)
	}
	defer func() { _ = f.Close() }()
	dec := yaml.NewDecoder(f)
	dec.KnownFields(true)
	if err := dec.Decode(c); err != nil {
		if errors.Is(err, io.EOF) {
			return true, nil
		}
		return true, fmt.Errorf("parsing %s: %w", path, err)
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return true, fmt.Errorf("parsing %s: the file must hold one YAML document", path)
	}
	return true, nil
}

// finish fills in values that default from others once the file and the
// environment are read.
func (c *Config) finish() {
	// No sets and an empty list are the same.
	if c.PermissionSets == nil {
		c.PermissionSets = PermissionSets{}
	}
	if c.Templates == nil {
		c.Templates = Templates{}
	}
	if c.Providers == nil {
		c.Providers = Providers{}
	}
	c.Providers.finish(c.Storage.DataDir)
	if c.ProvidersAllowedEnv == nil {
		c.ProvidersAllowedEnv = []string{}
	}
	if c.DiscoverySources == nil {
		c.DiscoverySources = DiscoverySources{}
	}
	c.DiscoverySources.finish()
	if c.SecretStores == nil {
		c.SecretStores = SecretStores{}
	}
	if c.Auth.Proxy.TrustedProxies == nil {
		c.Auth.Proxy.TrustedProxies = append([]string(nil), DefaultTrustedProxies...)
		return
	}
	c.Auth.Proxy.TrustedProxiesExplicit = true
}
