package config

import (
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/josegonzalez/tidepool/internal/loginshell"

	// Embedded so server.time_zone works on hosts and images without a
	// zoneinfo database.
	_ "time/tzdata"
)

// ValidationError lists every problem in a configuration, each starting
// with the key it is about, so an operator can fix them all at once.
type ValidationError struct {
	Problems []string
}

func (e *ValidationError) Error() string {
	return "invalid configuration: " + strings.Join(e.Problems, "; ")
}

// Limits the validation enforces.
const (
	// MinUIDBase keeps assigned UIDs clear of system accounts.
	MinUIDBase = 1000
	// MaxUIDBase leaves room below the 32-bit signed UID limit.
	MaxUIDBase = 1 << 30
	// MinSessionTimeout is the shortest sign-in idle timeout and
	// lifetime, as in Logpond.
	MinSessionTimeout = 5 * time.Minute
	// MinSessionSecret is the shortest auth.session.secret in bytes.
	MinSessionSecret = 32
	// MinPasswordLength and MaxPasswordBytes are Logpond's password
	// rules, which the bootstrap admin's password follows.
	MinPasswordLength = 12
	MaxPasswordBytes  = 1024
)

type checker struct {
	problems []string
	// noun names what a spec's keys are fields of, in "is not a ..."
	// problems: "template field" when empty.
	noun string
}

func (c *checker) add(key, format string, args ...any) {
	c.problems = append(c.problems, key+": "+fmt.Sprintf(format, args...))
}

func (c *checker) oneOf(key, value string, allowed ...string) {
	if !slices.Contains(allowed, value) {
		c.add(key, "must be one of %s; got %q", strings.Join(allowed, ", "), value)
	}
}

// retention checks a recording retention time: recordings store whole
// seconds (§10.1), so it is at least 1s.
func (c *checker) retention(key string, d Duration) {
	if d < Duration(time.Second) {
		c.add(key, "must be a duration of at least 1s")
	}
}

func (c *checker) positive(key string, d Duration) {
	if d <= 0 {
		c.add(key, "must be a duration above 0")
	}
}

// MaxTimerRule is the longest a pause or extension rule may be: a
// pause.max, pause.max_total or extend.max_total above it is refused,
// which also keeps the timers' sums far from overflowing.
const MaxTimerRule = Year

// timerRule checks a pause or extend limit: above 0 when its feature is
// allowed, and at most MaxTimerRule.
func (c *checker) timerRule(key string, allowed bool, d Duration) {
	if allowed {
		c.positive(key, d)
	}
	if d.Std() > MaxTimerRule {
		c.add(key, "must be at most %s; got %s", FormatDuration(MaxTimerRule), FormatDuration(d.Std()))
	}
}

func (c *checker) atLeast(key string, n, lowest int) {
	if n < lowest {
		c.add(key, "must be at least %d; got %d", lowest, n)
	}
}

func (c *checker) atMost(key string, n, highest int) {
	if n > highest {
		c.add(key, "must be at most %d; got %d", highest, n)
	}
}

func (c *checker) required(key, value string) {
	if strings.TrimSpace(value) == "" {
		c.add(key, "must be set")
	}
}

// subset checks a list holds only allowed values, each once.
func (c *checker) subset(key string, list []string, allowed ...string) {
	for i, v := range list {
		k := fmt.Sprintf("%s[%d]", key, i)
		c.oneOf(k, v, allowed...)
		if slices.Index(list, v) < i {
			c.add(k, "%q is listed twice", v)
		}
	}
}

// Validate checks every key and returns a *ValidationError listing all
// the problems, or nil.
func (c *Config) Validate() error {
	ch := &checker{}
	c.Server.validate(ch)
	c.Users.validate(ch)
	c.validatePreviewDomain(ch)
	c.Storage.validate(ch)
	c.Archive.validate(ch)
	ch.positive("backup.snapshot_interval", c.Backup.SnapshotInterval)
	c.OpenTofu.validate(ch)
	c.Keys.validate(ch)
	ch.oneOf("connect.on_missing", c.Connect.OnMissing, "create", "prompt", "refuse")
	ch.oneOf("connect.on_stopped", c.Connect.OnStopped, "create", "prompt", "refuse")
	c.Auth.validate(ch)
	c.Defaults.validate(ch, "defaults.")
	c.validateTemplates(ch)
	c.Quotas.validate(ch)
	c.HostDefaults.validate(ch)
	c.Hosts.validate(ch)
	c.Discovery.validate(ch)
	c.Reconcile.validate(ch)
	c.Gateway.validate(ch)
	c.Retention.validate(ch)
	c.JobStorage.validate(ch)
	c.PermissionSets.validate(ch)
	c.Providers.validate(ch)
	validateAllowedEnv(ch, c.ProvidersAllowedEnv)
	c.DiscoverySources.validate(ch)
	c.SecretStores.validate(ch)
	if len(ch.problems) > 0 {
		return &ValidationError{Problems: ch.problems}
	}
	return nil
}

func (s Server) validate(ch *checker) {
	// The value is left out of URL errors: a mistyped one may hold
	// credentials.
	if s.PublicURL != "" && !validHTTPURL(s.PublicURL) {
		ch.add("server.public_url", `must be an http or https URL with a host and no user, query, fragment or "@" in its path`)
	}
	validListen(ch, "server.http_listen", s.HTTPListen)
	if s.MetricsEnabled() {
		validListen(ch, "server.metrics_listen", s.MetricsListen)
		if listensOverlap(s.MetricsListen, s.HTTPListen) {
			ch.add("server.metrics_listen", "must not share a port with server.http_listen (%q); got %q", s.HTTPListen, s.MetricsListen)
		}
	}
	validListen(ch, "server.ssh_listen", s.SSHListen)
	validListen(ch, "server.agent_listen", s.AgentListen)
	for _, o := range []struct{ key, addr string }{
		{"server.http_listen", s.HTTPListen}, {"server.metrics_listen", s.MetricsListen}, {"server.ssh_listen", s.SSHListen},
	} {
		if (o.key != "server.metrics_listen" || s.MetricsEnabled()) && listensOverlap(s.AgentListen, o.addr) {
			ch.add("server.agent_listen", "must not share a port with %s (%q); got %q", o.key, o.addr, s.AgentListen)
		}
	}
	if s.AgentURL != "" && !validAgentURL(s.AgentURL) {
		ch.add("server.agent_url", `must be an https URL with a host and nothing after it but "/"`)
	}
	// Port 0 is any free port, unknown until the listener opens, so
	// agent_url can't be made from it.
	if _, port, err := net.SplitHostPort(s.AgentListen); err == nil && port == "0" && s.AgentURL == "" {
		ch.add("server.agent_url", "must be set when server.agent_listen's port is 0")
	}
	if r := s.MoshUDPPorts; r.Low < 1 || r.High > 65535 || r.Low > r.High {
		ch.add("server.mosh_udp_ports", "must be low-high with ports from 1 to 65535; got %d-%d", r.Low, r.High)
	}
	if _, err := time.LoadLocation(s.TimeZone); err != nil || s.TimeZone == "" || s.TimeZone == "Local" {
		ch.add("server.time_zone", "must be an IANA time zone name such as UTC or Europe/Paris; got %q", s.TimeZone)
	}
}

// listensOverlap reports whether two listen addresses would take the same
// port on a shared address: the same port, with the same host or either
// one on every interface. Port 0 never overlaps, since each listener on
// it gets a free port of its own.
func listensOverlap(a, b string) bool {
	hostA, portA, errA := net.SplitHostPort(a)
	hostB, portB, errB := net.SplitHostPort(b)
	if errA != nil || errB != nil || portA != portB || portA == "0" {
		return false
	}
	return hostA == hostB || wildcardHost(hostA) || wildcardHost(hostB)
}

// wildcardHost reports whether a listen host means every interface.
func wildcardHost(h string) bool {
	return h == "" || h == "0.0.0.0" || h == "::"
}

func validListen(ch *checker, key, addr string) {
	_, port, err := net.SplitHostPort(addr)
	if err == nil {
		var n int
		n, err = strconv.Atoi(port)
		if err == nil && (n < 0 || n > 65535) {
			err = strconv.ErrRange
		}
	}
	if err != nil {
		ch.add(key, "must be host:port or :port with a port from 0 to 65535; got %q", addr)
	}
}

// validHTTPURL reports whether s is an http or https URL with a host and
// no user name, password, query, fragment or "@" in its path. Credentials
// have keys of their own, so a URL never needs to carry them.
func validHTTPURL(s string) bool {
	u, err := url.Parse(s)
	return err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Hostname() != "" &&
		u.RawQuery == "" && !u.ForceQuery && u.Fragment == "" && u.User == nil &&
		!strings.Contains(u.EscapedPath(), "@")
}

// validAgentURL reports whether s is an https URL with a host and no
// user, path, query or fragment.
func validAgentURL(s string) bool {
	u, err := url.Parse(s)
	return err == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil &&
		(u.Path == "" || u.Path == "/") && u.RawQuery == "" && !u.ForceQuery && u.Fragment == "" && u.Opaque == ""
}

// validatePreviewDomain checks that the preview domain doesn't take in
// the UI's own host: every host under it is a preview's (§7.18.1).
func (c *Config) validatePreviewDomain(ch *checker) {
	domain := strings.ToLower(strings.TrimSuffix(c.Users.Preview.Domain, "."))
	u, err := url.Parse(c.Server.PublicURL)
	if domain == "" || err != nil || u.Hostname() == "" {
		return
	}
	if host := strings.ToLower(u.Hostname()); host == domain || strings.HasSuffix(host, "."+domain) {
		ch.add("users.preview.domain", "must not be server.public_url's host or a domain above it, since every host under it is a preview; got %q", domain)
	}
}

func (u Users) validate(ch *checker) {
	if u.UIDBase < MinUIDBase || u.UIDBase > MaxUIDBase {
		ch.add("users.uid_base", "must be from %d to %d; got %d", MinUIDBase, MaxUIDBase, u.UIDBase)
	}
	for i, name := range u.LoginShells {
		if _, ok := loginshell.Lookup(name); !ok {
			ch.add(fmt.Sprintf("users.login_shells[%d]", i), "must be one of %s; got %q", strings.Join(loginshell.Names(), ", "), name)
		} else if slices.Contains(u.LoginShells[:i], name) {
			ch.add(fmt.Sprintf("users.login_shells[%d]", i), "lists %s twice", name)
		}
	}
	if d := u.Preview.Domain; d != "" && !hostnameRE.MatchString(d) {
		ch.add("users.preview.domain", "must be a domain name such as preview.example.com; got %q", d)
	}
	if (u.Preview.TLSCertFile == "") != (u.Preview.TLSKeyFile == "") {
		ch.add("users.preview.tls_cert_file", "must be set together with users.preview.tls_key_file")
	}
}

// hostLabelRE is one label of a hostname (RFC 1123).
var hostLabelRE = regexp.MustCompile(`^(?i)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// ValidHost reports whether h is a hostname of RFC 1123 labels, such as
// tidepool.example.com or localhost, or an IP address without a zone
// (IPv6 without brackets). Nothing else can be written into a client's
// ssh_config safely.
func ValidHost(h string) bool {
	if a, err := netip.ParseAddr(h); err == nil {
		return a.Zone() == ""
	}
	if h == "" || len(h) > 253 {
		return false
	}
	for l := range strings.SplitSeq(h, ".") {
		if !hostLabelRE.MatchString(l) {
			return false
		}
	}
	return true
}

var hostnameRE = regexp.MustCompile(`^(?i)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$`)

func (s Storage) validate(ch *checker) {
	if !path.IsAbs(s.DataDir) {
		ch.add("storage.data_dir", "must be an absolute path; got %q", s.DataDir)
	}
	if e := s.ObjectStorage.Endpoint; e != "" && !validHTTPURL(e) {
		ch.add("storage.object_storage.endpoint", `must be an http or https URL with a host and no user, query, fragment or "@" in its path (credentials go in access_key_id and secret_access_key)`)
	}
	if (s.ObjectStorage.AccessKeyID == "") != (s.ObjectStorage.SecretAccessKey == "") {
		ch.add("storage.object_storage.access_key_id", "must be set together with storage.object_storage.secret_access_key")
	}
}

func (a Archive) validate(ch *checker) {
	ch.oneOf("archive.backend", a.Backend, "s3", "script", "none")
	if a.Backend == "script" {
		ch.required("archive.script.path", a.Script.Path)
	}
}

func (o OpenTofu) validate(ch *checker) {
	ch.required("opentofu.binary", o.Binary)
	ch.positive("opentofu.cancel_grace", o.CancelGrace)
	if o.StateKeyFile != "" && !path.IsAbs(o.StateKeyFile) {
		ch.add("opentofu.state_key_file", "must be an absolute path; got %q", o.StateKeyFile)
	}
}

var usernameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._@+-]{0,127}$`)

// ValidUsername reports whether s is a valid user name: 1 to 128
// letters, digits and . _ @ + -, starting with a letter or digit, as in
// Logpond.
func ValidUsername(s string) bool { return usernameRE.MatchString(s) }

func (a Auth) validate(ch *checker) {
	if b := a.BootstrapAdmin; b.IsSet() {
		pw := b.Password.Reveal()
		switch {
		case !ValidUsername(b.Name):
			// The name only: the value may hold a password.
			ch.add("auth.bootstrap_admin", "must be name or name:password with a valid user name")
		case pw != "" && utf8.RuneCountInString(pw) < MinPasswordLength:
			ch.add("auth.bootstrap_admin", "password must be at least %d characters", MinPasswordLength)
		case len(pw) > MaxPasswordBytes:
			ch.add("auth.bootstrap_admin", "password must be at most %d bytes", MaxPasswordBytes)
		}
	}
	if s := a.Session; s.IdleTimeout > s.MaxLifetime {
		ch.add("auth.session.idle_timeout", "must not be longer than auth.session.max_lifetime (%s); got %s",
			FormatDuration(s.MaxLifetime.Std()), FormatDuration(s.IdleTimeout.Std()))
	}
	for _, f := range []struct {
		key string
		d   Duration
	}{{"auth.session.idle_timeout", a.Session.IdleTimeout}, {"auth.session.max_lifetime", a.Session.MaxLifetime}} {
		if f.d.Std() < MinSessionTimeout {
			ch.add(f.key, "must be at least 5m; got %s", FormatDuration(f.d.Std()))
		}
	}
	ch.oneOf("auth.session.secure_cookie", a.Session.SecureCookie, "auto", "always", "never")
	if a.Session.Secret != "" && len(a.Session.Secret) < MinSessionSecret {
		ch.add("auth.session.secret", "must be at least %d bytes", MinSessionSecret)
	}
	for i, s := range a.Proxy.TrustedProxies {
		if !validTrusted(s) {
			ch.add(fmt.Sprintf("auth.proxy.trusted_proxies[%d]", i), "%q is not an IP address or CIDR", s)
		}
	}
	if a.Proxy.UserHeader != "" && !a.Proxy.TrustsForwardedHeaders() {
		ch.add("auth.proxy.user_header", "requires auth.proxy.trusted_proxies to be set to the proxy's address")
	}
	if a.Proxy.AdminGroup != "" && a.Proxy.GroupsHeader == "" {
		ch.add("auth.proxy.admin_group", "requires auth.proxy.groups_header")
	}
}

func validTrusted(s string) bool {
	if strings.Contains(s, "/") {
		_, err := netip.ParsePrefix(s)
		return err == nil
	}
	a, err := netip.ParseAddr(s)
	return err == nil && a.Zone() == ""
}

// ActivitySignals are the signals a template can enable (§7.7.1).
var ActivitySignals = []string{"sessions", "input", "agent_load", "previews"}

func (d TemplateDefaults) validate(ch *checker, p string) {
	ch.positive(p+"idle_timeout", d.IdleTimeout)
	ch.positive(p+"max_lifetime", d.MaxLifetime)
	ch.oneOf(p+"idle_action", d.IdleAction, "stop", "terminate")
	ch.oneOf(p+"lifetime_action", d.LifetimeAction, "stop", "terminate")
	// Warnings come before either action (§7.7.2), so each must be shorter
	// than both timers.
	for i, w := range d.Warnings {
		key := fmt.Sprintf(p+"warnings[%d]", i)
		ch.positive(key, w)
		for _, timer := range []struct {
			key string
			d   Duration
		}{{p + "idle_timeout", d.IdleTimeout}, {p + "max_lifetime", d.MaxLifetime}} {
			if timer.d > 0 && w >= timer.d {
				ch.add(key, "must be shorter than %s (%s); got %s", timer.key, FormatDuration(timer.d.Std()), FormatDuration(w.Std()))
			}
		}
	}
	ch.subset(p+"activity_signals", d.ActivitySignals, ActivitySignals...)
	if pct := d.AgentLoad.CPUPercent; pct < 1 || pct > 100 {
		ch.add(p+"agent_load.cpu_percent", "must be from 1 to 100; got %d", pct)
	}
	ch.positive(p+"agent_load.window", d.AgentLoad.Window)
	ch.textList(p+"agent_load.processes", d.AgentLoad.Processes)
	ch.timerRule(p+"pause.max", d.Pause.Allowed, d.Pause.Max)
	ch.timerRule(p+"pause.max_total", d.Pause.Allowed, d.Pause.MaxTotal)
	ch.timerRule(p+"extend.max_total", d.Extend.Allowed, d.Extend.MaxTotal)
	validRecording(ch, p+"recording", d.Recording)
	ch.atLeast(p+"sessions.max_per_user", d.Sessions.MaxPerUser, 1)
	ch.positive(p+"sessions.max_duration", d.Sessions.MaxDuration)
	ch.oneOf(p+"home.mode", d.Home.Mode, "block", "sync", "network")
	if d.Home.Size <= 0 {
		ch.add(p+"home.size", "must be a size above 0")
	}
	ch.oneOf(p+"home.second_server", d.Home.SecondServer, "refuse", "fresh", "snapshot_copy", "require_network")
	ch.excludes(p+"home.excludes", d.Home.Excludes)
	if d.Home.SecondServer == "require_network" && d.Home.Mode == "block" {
		ch.add(p+"home.second_server", "require_network needs %shome.mode network, not block", p)
	}
	if d.Home.SecondServer == "snapshot_copy" && d.Home.Mode == "network" {
		// The copy comes from the home volume's or sync home's snapshots
		// (§7.29); a network home has none.
		ch.add(p+"home.second_server", "snapshot_copy needs %shome.mode block or sync; got %q", p, d.Home.Mode)
	}
	if d.Data.Size <= 0 {
		ch.add(p+"data.size", "must be a size above 0")
	}
	ch.mountPath(p+"data.mount_path", d.Data.MountPath)
	ch.positive(p+"data.expiry", d.Data.Expiry)
	if err := ParseSchedule(d.Snapshots.Schedule); err != nil {
		ch.add(p+"snapshots.schedule", "%s", err.Error())
	}
	if d.Snapshots.Keep < 1 || d.Snapshots.Keep > MaxSnapshotsKeep {
		ch.add(p+"snapshots.keep", "must be from 1 to %d; got %d", MaxSnapshotsKeep, d.Snapshots.Keep)
	}
	ch.positive(p+"sync.push_interval", d.Sync.PushInterval)
	ch.oneOf(p+"network.mode", d.Network.Mode, "private", "public")
	ch.oneOf(p+"network.reachability", d.Network.Reachability, "tunnel", "private_network")
	ch.oneOf(p+"previews.access", d.Previews.Access, "owner_choice", "private", "public")
	ch.atLeast(p+"previews.rate_limit.rps", d.Previews.RateLimit.RPS, 1)
	ch.atLeast(p+"previews.rate_limit.burst", d.Previews.RateLimit.Burst, 1)
	ch.positive(p+"agent.offline_grace", d.Agent.OfflineGrace)
	ch.oneOf(p+"agent.offline_action", d.Agent.OfflineAction, "stop", "none")
	d.Pool.validate(ch, p)
	ch.atLeast(p+"retries.attempts", d.Retries.Attempts, 1)
	ch.atMost(p+"retries.attempts", d.Retries.Attempts, MaxRetryAttempts)
	ch.positive(p+"retries.initial_backoff", d.Retries.InitialBackoff)
	ch.positive(p+"jobs.max_runtime", d.Jobs.MaxRuntime)
}

func validRecording(ch *checker, key, v string) {
	ch.oneOf(key, v, "off", "output", "output_input")
}

// quotaAction checks a quota's action: one of warn, block or stop, which
// may be left empty only while the limit is unlimited.
func quotaAction(ch *checker, key, action string, unlimited bool) {
	if action == "" && unlimited {
		return
	}
	ch.oneOf(key+".action", action, "warn", "block", "stop")
}

func (q Quotas) validate(ch *checker) {
	quotaAction(ch, "quotas.concurrent_vms", q.ConcurrentVMs.Action, q.ConcurrentVMs.Limit.IsUnlimited())
	quotaAction(ch, "quotas.storage", q.Storage.Action, q.Storage.Limit.IsUnlimited())
	quotaAction(ch, "quotas.vm_hours", q.VMHours.Action, q.VMHours.Limit.IsUnlimited())
	quotaAction(ch, "quotas.cost", q.Cost.Action, q.Cost.Limit.IsUnlimited())
	quotaAction(ch, "quotas.concurrent_jobs", q.ConcurrentJobs.Action, q.ConcurrentJobs.Limit.IsUnlimited())
	quotaAction(ch, "quotas.job_hours", q.JobHours.Action, q.JobHours.Limit.IsUnlimited())
}

func (h HostDefaults) validate(ch *checker) { h.validateAt(ch, "host_defaults.") }

// validateAt checks the host defaults' fields, each key starting with p,
// as host_defaults or a host profile (§7.35.2) holds them.
func (h HostDefaults) validateAt(ch *checker, p string) {
	ch.oneOf(p+"enforcement", h.Enforcement, "gateway_only", "direct_allowed")
	ch.oneOf(p+"login_mode", h.LoginMode, "mapped", "created", "both")
	validRecording(ch, p+"recording", h.Recording)
	ch.positive(p+"jit_max_duration", h.JITMaxDuration)
	if len(h.Approvers) == 0 {
		ch.add(p+"approvers", "must list admins, label_approvers or both")
	}
	ch.subset(p+"approvers", h.Approvers, "admins", "label_approvers")
	if h.ApprovalsRequired != 1 && h.ApprovalsRequired != 2 {
		ch.add(p+"approvals_required", "must be 1 or 2; got %d", h.ApprovalsRequired)
	}
	ch.oneOf(p+"grant_expiry", h.GrantExpiry, "end", "continue")
}

func (r Retention) validate(ch *checker) {
	ch.retention("retention.recordings.archive_after", r.Recordings.ArchiveAfter)
	ch.retention("retention.recordings.local", r.Recordings.Local)
	ch.retention("retention.recordings.archive", r.Recordings.Archive)
	if r.Recordings.DiskReserve <= 0 {
		ch.add("retention.recordings.disk_reserve", "must be a size above 0")
	}
	// The floor is off (0) or a minimum above 0.
	if f := r.Recordings.Floor.Local; f != 0 && f < Duration(time.Second) {
		ch.add("retention.recordings.floor.local", "must be off or a duration of at least 1s")
	}
	if f := r.Recordings.Floor.Archive; f != 0 && f < Duration(time.Second) {
		ch.add("retention.recordings.floor.archive", "must be off or a duration of at least 1s")
	}
	ch.positive("retention.audit", r.Audit)
	ch.positive("retention.activity", r.Activity)
	ch.positive("retention.offboarded_volumes", r.OffboardedVolumes)
}
