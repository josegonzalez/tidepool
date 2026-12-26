package config

import (
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"
)

// problems validates c and returns its problems.
func problems(t *testing.T, c *Config) []string {
	t.Helper()
	err := c.Validate()
	if err == nil {
		return nil
	}
	var ve *ValidationError
	if !errors.As(err, &ve) {
		t.Fatalf("Validate = %v", err)
	}
	return ve.Problems
}

func TestKMSValidation(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		kms  KMS
		want []string
	}{
		{"plain", KMS{}, nil},
		{"aws", KMS{Provider: KMSAWS, AWS: KMSAWSKey{KeyID: "alias/tidepool", Region: "us-east-1"}}, nil},
		{"gcp", KMS{Provider: KMSGCP, GCP: KMSGCPKey{KeyName: "projects/p/locations/global/keyRings/r/cryptoKeys/k"}}, nil},
		{"azure", KMS{Provider: KMSAzure, Azure: KMSAzureKey{VaultURL: "https://v.vault.azure.net", KeyName: "k"}}, nil},
		{"vault", KMS{Provider: KMSVault, Vault: KMSVaultKey{Address: "http://vault:8200", Mount: "transit", KeyName: "k"}}, nil},
		{"unknown provider", KMS{Provider: "hsm"}, []string{"keys.kms.provider: must be one of"}},
		{"aws without key", KMS{Provider: KMSAWS}, []string{"keys.kms.aws.key_id: must be set"}},
		{"gcp short name", KMS{Provider: KMSGCP, GCP: KMSGCPKey{KeyName: "k"}}, []string{"keys.kms.gcp.key_name: must be projects/"}},
		{"azure empty", KMS{Provider: KMSAzure}, []string{"keys.kms.azure.vault_url: must be an http", "keys.kms.azure.key_name: must be set"}},
		{"vault empty", KMS{Provider: KMSVault}, []string{
			"keys.kms.vault.address: must be an http", "keys.kms.vault.mount: must be set", "keys.kms.vault.key_name: must be set",
		}},
		{"vault address with a token", KMS{Provider: KMSVault, Vault: KMSVaultKey{Address: "https://vault/?token=s", Mount: "transit", KeyName: "k"}},
			[]string{"keys.kms.vault.address: must be an http"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			c := validDefault()
			c.Keys.KMS = tt.kms
			checkProblems(t, problems(t, c), tt.want)
		})
	}
}

// checkProblems checks got holds one problem starting with each of want,
// and nothing else.
func checkProblems(t *testing.T, got, want []string) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("problems = %q, want %q", got, want)
	}
	for i, w := range want {
		if !strings.HasPrefix(got[i], w) {
			t.Errorf("problem %d = %q, want it to start with %q", i, got[i], w)
		}
	}
}

func TestKMSIsNeverSecret(t *testing.T) {
	t.Parallel()
	c := validDefault()
	c.Keys.KMS = KMS{Provider: KMSVault, Vault: KMSVaultKey{Address: "https://user:pw@vault:8200", Mount: "transit", KeyName: "tidepool"}}
	r := c.Redacted().Keys.KMS
	if r.Provider != KMSVault || r.Vault.KeyName != "tidepool" || r.Vault.Address != "https://***@vault:8200" {
		t.Errorf("redacted kms = %+v", r)
	}
}

func TestDiscoveryAndFloorValidation(t *testing.T) {
	t.Parallel()
	c := validDefault()
	c.Discovery.GoneGrace = 0
	c.Retention.Recordings.Floor = RecordingFloor{Local: -1, Archive: -1}
	checkProblems(t, problems(t, c), []string{
		"discovery.gone_grace: must be a duration above 0",
		"retention.recordings.floor.local: must be off",
		"retention.recordings.floor.archive: must be off",
	})
	c = validDefault()
	c.Retention.Recordings.Floor = RecordingFloor{Local: Duration(7 * Day), Archive: Duration(Year)}
	checkProblems(t, problems(t, c), nil)
}

func TestReconcileValidation(t *testing.T) {
	t.Parallel()
	c := validDefault()
	c.Reconcile.Interval = Duration(30 * time.Second)
	checkProblems(t, problems(t, c), []string{"reconcile.interval: must be at least 1m, or off"})
	c.Reconcile.Interval = 0
	checkProblems(t, problems(t, c), nil)
	c.Reconcile.Interval = Duration(time.Minute)
	checkProblems(t, problems(t, c), nil)
}

func TestHostCheckValidation(t *testing.T) {
	t.Parallel()
	c := validDefault()
	c.Hosts.CheckInterval = Duration(3*time.Minute - time.Second)
	checkProblems(t, problems(t, c), []string{"hosts.check_interval: must be at least 3m, or off"})
	c.Hosts.CheckInterval = 0
	checkProblems(t, problems(t, c), nil)
	c.Hosts.CheckInterval = Duration(3 * time.Minute)
	checkProblems(t, problems(t, c), nil)
}

func TestValidHost(t *testing.T) {
	t.Parallel()
	for _, h := range []string{"tidepool.example.com", "localhost", "a-1.b2", "192.0.2.1", "2001:db8::1"} {
		if !ValidHost(h) {
			t.Errorf("%q is invalid", h)
		}
	}
	for _, h := range []string{"", "a b", "a\nb", "a_b", "-a", "a-", "a..b", "a.", "[2001:db8::1]", "fe80::1%eth0", strings.Repeat("a.", 127) + "a"} {
		if ValidHost(h) {
			t.Errorf("%q is valid", h)
		}
	}
}

func TestGatewayValidation(t *testing.T) {
	t.Parallel()
	for _, addr := range []string{"ssh.example.com", ":2222", "ssh.example.com:0", "ssh.example.com:65536", "ssh.example.com:ssh",
		// Nothing that could break out of an ssh_config line.
		"ssh.example.com\n  ProxyCommand evil:22", "[ssh.example.com\nProxyCommand x]:22", "ssh example.com:22", "ssh_host:22",
		"-ssh.example.com:22", "ssh..example.com:22", "[ssh.example.com]:22", "[192.0.2.1]:22", "[fe80::1%eth0]:22"} {
		c := validDefault()
		c.Gateway.AdvertiseAddr = addr
		checkProblems(t, problems(t, c), []string{"gateway.advertise_addr: must be host:port, with a hostname or an IP address (IPv6 in brackets) and a port from 1 to 65535"})
	}
	for _, addr := range []string{"", "ssh.example.com:2222", "localhost:22", "192.0.2.1:22", "[2001:db8::1]:22"} {
		c := validDefault()
		c.Gateway.AdvertiseAddr = addr
		checkProblems(t, problems(t, c), nil)
	}
}

func goodSource() DiscoverySource {
	return DiscoverySource{
		Name: "aws-legacy", Provider: "aws", Region: "us-east-1", Filter: map[string]string{"Role": "legacy", "Owner": "*"},
		Profile: "legacy", Labels: map[string]string{"env": "Environment", "team": "Team"},
		Relay: map[string]string{"site": "dc1"}, Schedule: "1h",
	}
}

func TestDiscoverySourceValidation(t *testing.T) {
	t.Parallel()
	many := map[string]string{}
	for i := range MaxDiscoveryEntries + 1 {
		many[fmt.Sprintf("k%d", i)] = "v"
	}
	tests := []struct {
		name   string
		mutate func(s *DiscoverySource)
		want   []string
	}{
		{"valid", func(*DiscoverySource) {}, nil},
		{"minimal", func(s *DiscoverySource) { *s = DiscoverySource{Name: "a", Provider: "p", Profile: "q", Schedule: "1h"} }, nil},
		{"cron schedule", func(s *DiscoverySource) { s.Schedule = "*/15 * * * mon-fri" }, nil},
		{"bad name", func(s *DiscoverySource) { s.Name = "-x" }, []string{"discovery_sources[0].name: must be 1-64"}},
		{"no provider", func(s *DiscoverySource) { s.Provider = "" }, []string{"discovery_sources[0].provider: must name a provider"}},
		{"bad region", func(s *DiscoverySource) { s.Region = "us east" }, []string{"discovery_sources[0].region: must be"}},
		{"no profile", func(s *DiscoverySource) { s.Profile = "" }, []string{"discovery_sources[0].profile: must name a host profile"}},
		{"empty filter tag", func(s *DiscoverySource) { s.Filter = map[string]string{"": "x"} }, []string{"discovery_sources[0].filter: tag \"\""}},
		{"control character value", func(s *DiscoverySource) { s.Filter = map[string]string{"Role": "a\nb"} }, []string{"discovery_sources[0].filter.Role: must be *"}},
		{"long filter value", func(s *DiscoverySource) { s.Filter = map[string]string{"Role": strings.Repeat("v", MaxTagValue+1)} },
			[]string{"discovery_sources[0].filter.Role: must be *"}},
		{"too many filters", func(s *DiscoverySource) { s.Filter = many }, []string{"discovery_sources[0].filter: must have at most"}},
		{"upper-case label", func(s *DiscoverySource) { s.Labels = map[string]string{"Env": "Environment"} }, []string{"discovery_sources[0].labels: key \"Env\""}},
		{"empty label tag", func(s *DiscoverySource) { s.Labels = map[string]string{"env": ""} }, []string{"discovery_sources[0].labels.env: must name an instance tag"}},
		{"too many labels", func(s *DiscoverySource) { s.Labels = many }, []string{"discovery_sources[0].labels: must have at most"}},
		{"bad relay", func(s *DiscoverySource) { s.Relay = map[string]string{"site": "dc 1"} }, []string{"discovery_sources[0].relay.site: must be *"}},
		{"off schedule", func(s *DiscoverySource) { s.Schedule = "off" }, []string{"discovery_sources[0].schedule: must be an interval"}},
		{"macro schedule", func(s *DiscoverySource) { s.Schedule = "@daily" }, []string{"discovery_sources[0].schedule: must be an interval"}},
		{"bad cron", func(s *DiscoverySource) { s.Schedule = "61 * * * *" }, []string{"discovery_sources[0].schedule: minute field"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			c := validDefault()
			s := goodSource()
			tt.mutate(&s)
			c.DiscoverySources = DiscoverySources{s}
			checkProblems(t, problems(t, c), tt.want)
		})
	}
}

func TestDiscoverySourceNamesAreUnique(t *testing.T) {
	t.Parallel()
	c := validDefault()
	a, b := goodSource(), goodSource()
	b.Name = strings.ToUpper(a.Name)
	c.DiscoverySources = DiscoverySources{a, b}
	checkProblems(t, problems(t, c), []string{`discovery_sources[1].name: repeats the name "AWS-LEGACY"`})
}

func TestLoadDiscoverySources(t *testing.T) {
	t.Parallel()
	p := writeConfig(t, `
discovery:
  gone_grace: 12h
discovery_sources:
  - name: aws-legacy
    provider: aws
    region: us-east-1
    filter: { Role: legacy }
    profile: legacy
    labels: { env: Environment }
    relay: { site: dc1 }
  - name: nightly
    provider: aws
    profile: legacy
    schedule: "0 3 * * *"
retention:
  recordings: { floor: { local: 14d, archive: off } }
`)
	c, err := LoadWith(p, noEnv)
	if err != nil {
		t.Fatal(err)
	}
	if c.Discovery.GoneGrace.Std() != 12*time.Hour || c.Retention.Recordings.Floor.Local != Duration(14*Day) ||
		c.Retention.Recordings.Floor.Archive != 0 {
		t.Errorf("discovery = %+v, floor = %+v", c.Discovery, c.Retention.Recordings.Floor)
	}
	s := c.DiscoverySources
	if len(s) != 2 || s[0].Schedule != DefaultDiscoverySchedule || s[0].Filter["Role"] != "legacy" ||
		s[0].Labels["env"] != "Environment" || s[0].Relay["site"] != "dc1" || s[1].Schedule != "0 3 * * *" {
		t.Errorf("sources = %+v", s)
	}
	flat := effectiveFlat(c)
	if !strings.Contains(flat["discovery_sources"], "Environment") {
		t.Errorf("effective discovery_sources = %q", flat["discovery_sources"])
	}
}

func TestDiscoverySourcesFromEnv(t *testing.T) {
	t.Parallel()
	c, err := LoadWith(emptyConfig(t), envMap(map[string]string{
		"TIDEPOOL_DISCOVERY_SOURCES":                `[{"name":"a","provider":"aws","profile":"p","filter":{"Role":"*"}}]`,
		"TIDEPOOL_DISCOVERY_GONE_GRACE":             "2d",
		"TIDEPOOL_KEYS_KMS_PROVIDER":                "aws",
		"TIDEPOOL_KEYS_KMS_AWS_KEY_ID":              "alias/tidepool",
		"TIDEPOOL_RETENTION_RECORDINGS_FLOOR_LOCAL": "1d",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if len(c.DiscoverySources) != 1 || c.DiscoverySources[0].Filter["Role"] != "*" || c.DiscoverySources[0].Schedule != "1h" ||
		c.Discovery.GoneGrace != Duration(2*Day) || c.Keys.KMS.AWS.KeyID != "alias/tidepool" ||
		c.Retention.Recordings.Floor.Local != Duration(Day) {
		t.Errorf("config = %+v %+v %+v", c.DiscoverySources, c.Discovery, c.Keys)
	}
	for _, bad := range []string{`{}`, `[{"name":"a","extra":1}]`} {
		_, err := LoadWith(emptyConfig(t), envMap(map[string]string{"TIDEPOOL_DISCOVERY_SOURCES": bad}))
		if err == nil || !strings.Contains(err.Error(), "TIDEPOOL_DISCOVERY_SOURCES") {
			t.Errorf("%s: err = %v", bad, err)
		}
	}
}

// TestRedactedMaps redacts maps, such as a discovery source's and a
// permission set's labels, keeping their keys.
func TestRedactedMaps(t *testing.T) {
	t.Parallel()
	c, err := LoadWith(writeConfig(t, `
permission_sets:
  - name: a
    permissions: { host_logins: [ { labels: { env: prod }, logins: [root] } ] }
discovery_sources:
  - { name: a, provider: aws, profile: p, labels: { env: Environment } }
`), noEnv)
	if err != nil {
		t.Fatal(err)
	}
	r := c.Redacted()
	if r.DiscoverySources[0].Labels["env"] != "Environment" || r.DiscoverySources[0].Filter != nil ||
		r.PermissionSets[0].Permissions.HostLogins[0].Labels["env"] != "prod" {
		t.Errorf("redacted = %+v %+v", r.DiscoverySources, r.PermissionSets)
	}
	secret := redactCopy(reflect.ValueOf(map[string]Secret{"K": "v"}), modePublic).Interface().(map[string]Secret)
	if secret["K"] != RedactedValue {
		t.Errorf("secret map = %v", secret)
	}
}
