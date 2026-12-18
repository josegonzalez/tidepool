package vms_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/josegonzalez/tidepool/internal/vms"
	"github.com/josegonzalez/tidepool/internal/vms/vmstest"
)

func TestParseUserData(t *testing.T) {
	t.Parallel()
	ca := vmstest.New(t, nil).Enroll.CAPEM()
	in := vms.UserDataInput{AgentURL: "https://tidepool.example.com:8443", CAPEM: ca, JoinToken: "tpj_secret",
		Install: vms.InstallCloudInit, PublicURL: "https://tidepool.example.com", Arch: "arm64"}
	for _, install := range []string{vms.InstallCloudInit, vms.InstallPrebaked} {
		in.Install = install
		cfg, err := vms.ParseUserData(strings.NewReader(vms.UserData(in)))
		if err != nil || cfg.AgentURL != in.AgentURL || string(cfg.CAPEM) != string(ca) || cfg.JoinToken != "tpj_secret" {
			t.Fatalf("%s: %+v, %v", install, cfg, err)
		}
	}

	in.Install = vms.InstallCloudInit
	good := vms.UserData(in)
	replace := func(old, new string) string {
		t.Helper()
		if !strings.Contains(good, old) {
			t.Fatalf("user-data has no %q", old)
		}
		return strings.Replace(good, old, new, 1)
	}
	for name, doc := range map[string]string{
		"not cloud-config":   strings.TrimPrefix(good, "#cloud-config\n"),
		"too large":          good + "#" + strings.Repeat("x", vms.MaxUserData),
		"not YAML":           "#cloud-config\n: [\n",
		"another key":        good + "bootcmd: [[\"id\"]]\n",
		"another file field": replace(`    owner: "root:root"`, `    owner: "root:root"`+"\n    defer: true"),
		"two documents":      good + "---\nruncmd: []\n",
		"another file":       replace(`"/etc/tidepool/agent.env"`, `"/etc/passwd"`),
		"a readable token":   replace(`"0600"`, `"0644"`),
		"another owner":      replace(`owner: "root:root"`, `owner: "nobody:nobody"`),
		"a missing file":     strings.Replace(good, `"/etc/tidepool/agent.env"`, `"/etc/tidepool/ca.pem"`, 1),
		"another unit":       replace(`Restart=always`, `Restart=no`),
		"http agent URL":     replace(`TIDEPOOL_AGENT_URL=https://`, `TIDEPOOL_AGENT_URL=http://`),
		"extra env":          replace(`TIDEPOOL_JOIN_TOKEN_FILE=/etc/tidepool/join-token\n`, `TIDEPOOL_JOIN_TOKEN_FILE=/etc/tidepool/join-token\nLD_PRELOAD=/x\n`),
		"no env":             replace(`TIDEPOOL_AGENT_URL=`, `OTHER=`),
		"empty token":        replace(`"tpj_secret\n"`, `"\n"`),
		"two-line token":     replace(`"tpj_secret\n"`, `"tpj\nsecret\n"`),
		"not a CA":           replace(`content: "-----BEGIN CERTIFICATE`, `content: "junk-----BEGIN CERTIFICATE`),
		"a key, not a cert":  replace(`BEGIN CERTIFICATE`, `BEGIN PRIVATE KEY`),
		"a broken cert":      replace(`-----BEGIN CERTIFICATE-----\nMI`, `-----BEGIN CERTIFICATE-----\nAA`),
		"another script":     replace(`--proto-redir =https`, `--proto-redir =http`),
		"a writable script":  replace(`"0700"`, `"0777"`),
		"another command":    replace(`["sh", "/etc/tidepool/install-agent.sh"`, `["bash", "/etc/tidepool/install-agent.sh"`),
		"another binary":     replace(`"/etc/tidepool/ca.pem", "/usr/local/bin/tidepool"]`, `"/etc/tidepool/ca.pem", "/tmp/tidepool"]`),
		"short install":      replace(`, "/etc/tidepool/ca.pem", "/usr/local/bin/tidepool"]`, `]`),
		"no install":         replace(`  - ["sh", "/etc/tidepool/install-agent.sh"`, `  - ["systemctl", "daemon-reload"]\n  - ["sh", "/etc/tidepool/install-agent.sh"`),
		"an http URL":        replace(`https://tidepool.example.com/agent/download`, `http://tidepool.example.com/agent/download`),
		"a foreign URL":      replace(`https://tidepool.example.com/agent/download`, `https://evil.example.com/x`),
		"another arch":       replace(`?arch=arm64", "arm64"`, `?arch=arm64", "amd64"`),
		"another path":       replace(`https://tidepool.example.com/agent/download`, `https://tidepool.example.com/agent/downloads`),
		"another query":      replace(`/agent/download?arch=arm64"`, `/agent/download?arch=arm64&x=1"`),
		"a fragment":         replace(`/agent/download?arch=arm64"`, `/agent/download?arch=arm64#x"`),
		"a user":             replace(`https://tidepool.example.com/agent/download`, `https://u@tidepool.example.com/agent/download`),
		"a broken URL":       replace(`https://tidepool.example.com/agent/download`, `https://tidepool.example.com:x/agent/download`),
		"extra command":      good + "  - [\"id\"]\n",
	} {
		if _, err := vms.ParseUserData(strings.NewReader(doc)); err == nil {
			t.Errorf("%s: parsed", name)
		}
	}
	// A prebaked agent's user-data with the install script, which
	// prebaked runs no command for.
	in.Install = vms.InstallPrebaked
	prebaked := vms.UserData(in)
	script := good[strings.Index(good, `  - path: "/etc/tidepool/install-agent.sh"`):strings.Index(good, "runcmd:")]
	mixed := strings.Replace(prebaked, "runcmd:", script+"runcmd:", 1)
	if _, err := vms.ParseUserData(strings.NewReader(mixed)); err == nil {
		t.Error("the install script without its command parsed")
	}
	// public_url may hold a path.
	in.Install, in.PublicURL = vms.InstallCloudInit, "https://example.com/tidepool/"
	if _, err := vms.ParseUserData(strings.NewReader(vms.UserData(in))); err != nil {
		t.Errorf("a public_url with a path: %v", err)
	}
	if _, err := vms.ParseUserData(failingReader{}); err == nil {
		t.Error("a read error was ignored")
	}
}

type failingReader struct{}

func (failingReader) Read([]byte) (int, error) { return 0, errors.New("broken") }
