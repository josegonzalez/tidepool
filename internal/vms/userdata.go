package vms

import (
	"bytes"
	"crypto/x509"
	_ "embed"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/url"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"
)

// The paths user-data writes on the server (§7.4.2), which the agent
// reads (§7.6.2): its flags' TIDEPOOL_* variables name them.
const (
	UserDataDir   = "/etc/tidepool"
	CAFile        = UserDataDir + "/ca.pem"
	JoinTokenFile = UserDataDir + "/join-token"
	AgentEnvFile  = UserDataDir + "/agent.env"
	AgentBinary   = "/usr/local/bin/tidepool"
	agentUnitFile = "/etc/systemd/system/tidepool-agent.service"
	// InstallScriptFile is the script that downloads, checks, installs
	// and starts the agent, with cloud_init.
	InstallScriptFile = UserDataDir + "/install-agent.sh"
)

// InstallScript downloads the agent over https only, checks its SHA-256
// and the TLS CA's signature of it (§7.6.4) with openssl, and only then
// installs and starts it. It takes the download URL, the architecture,
// the CA file and the binary's path.
//
//go:embed install-agent.sh
var InstallScript string

// Agent install modes (§7.4.3).
const (
	InstallPrebaked  = "prebaked"
	InstallCloudInit = "cloud_init"
)

// UserDataInput is what a server's user-data carries.
type UserDataInput struct {
	// AgentURL is server.agent_url, where the agent joins.
	AgentURL string
	// CAPEM is the TLS CA's certificate, which the agent trusts.
	CAPEM []byte
	// JoinToken is the server's one-time join token.
	JoinToken string
	// Install is the template's agent_install: with cloud_init the
	// agent is downloaded from DownloadURL first.
	Install string
	// PublicURL is server.public_url, where cloud_init downloads the
	// agent (GET /agent/download, §13.12).
	PublicURL string
	// Arch is the server's architecture, amd64 or arm64.
	Arch string
}

// AgentEnv is the agent's environment file: the TIDEPOOL_* variables of
// its flags (§7.6.2).
func AgentEnv(agentURL string) string {
	return "TIDEPOOL_AGENT_URL=" + agentURL + "\nTIDEPOOL_CA_FILE=" + CAFile + "\nTIDEPOOL_JOIN_TOKEN_FILE=" + JoinTokenFile + "\n"
}

// DownloadURL is where the cloud_init install mode fetches the agent.
func DownloadURL(publicURL, arch string) string {
	return strings.TrimSuffix(publicURL, "/") + "/agent/download?arch=" + url.QueryEscape(arch)
}

// UserData returns the server's cloud-init user-data (§7.4.2): files
// with the TLS CA, the join token (mode 0600) and the agent's
// environment, and a systemd unit that runs the agent, started by
// runcmd. With cloud_init, runcmd instead runs InstallScript, which
// starts the unit only once the downloaded agent checks out. Providers
// without cloud-init, such as the Docker example, copy it in as
// /etc/tidepool/user-data for the agent to read (§7.3.5). Every value is
// written as a JSON string, which YAML reads as a quoted scalar, so
// nothing in it can add keys.
func UserData(in UserDataInput) string {
	q := func(s string) string {
		b, _ := json.Marshal(s)
		return string(b)
	}
	var b strings.Builder
	b.WriteString("#cloud-config\n")
	b.WriteString("write_files:\n")
	file := func(path, mode, content string) {
		b.WriteString("  - path: " + q(path) + "\n")
		b.WriteString("    permissions: " + q(mode) + "\n")
		b.WriteString("    owner: \"root:root\"\n")
		b.WriteString("    content: " + q(content) + "\n")
	}
	file(CAFile, "0644", string(in.CAPEM))
	file(JoinTokenFile, "0600", in.JoinToken+"\n")
	file(AgentEnvFile, "0644", AgentEnv(in.AgentURL))
	file(agentUnitFile, "0644", agentUnit)
	if in.Install == InstallCloudInit {
		file(InstallScriptFile, "0700", InstallScript)
	}
	b.WriteString("runcmd:\n")
	cmd := func(args []string) {
		parts := make([]string, len(args))
		for i, a := range args {
			parts[i] = q(a)
		}
		b.WriteString("  - [" + strings.Join(parts, ", ") + "]\n")
	}
	if in.Install == InstallCloudInit {
		cmd(installArgs(DownloadURL(in.PublicURL, in.Arch), in.Arch))
	} else {
		cmd(reloadArgs)
		cmd(enableArgs)
	}
	return b.String()
}

// agentUnit is the systemd unit that runs the agent.
const agentUnit = "[Unit]\nDescription=Tidepool agent\nAfter=network-online.target\nWants=network-online.target\n\n" +
	"[Service]\nEnvironmentFile=" + AgentEnvFile + "\nExecStart=" + AgentBinary + " agent\nRestart=always\nRestartSec=5\n\n" +
	"[Install]\nWantedBy=multi-user.target\n"

// installArgs runs InstallScript for the download URL and architecture.
func installArgs(downloadURL, arch string) []string {
	return []string{"sh", InstallScriptFile, downloadURL, arch, CAFile, AgentBinary}
}

// The commands user-data runs for a prebaked agent.
var (
	reloadArgs = []string{"systemctl", "daemon-reload"}
	enableArgs = []string{"systemctl", "enable", "--now", "tidepool-agent.service"}
)

// AgentConfig is what the agent takes from user-data: where to join, the
// CA to trust and the join token.
type AgentConfig struct {
	AgentURL  string
	CAPEM     []byte
	JoinToken string
}

// MaxUserData caps the user-data ParseUserData reads.
const MaxUserData = 64 << 10

// ParseUserData reads the agent's settings from user-data as UserData
// writes it (§7.6.2). It refuses anything else: other keys, files or
// commands, a token file another user could read, an agent URL that
// isn't https, or a CA that isn't PEM certificates. Setting the server
// up from user-data comes with bootstrap (§7.4.2).
func ParseUserData(r io.Reader) (AgentConfig, error) {
	data, err := io.ReadAll(io.LimitReader(r, MaxUserData+1))
	if err != nil {
		return AgentConfig{}, err
	}
	if len(data) > MaxUserData {
		return AgentConfig{}, fmt.Errorf("user-data is larger than %d bytes", MaxUserData)
	}
	if !bytes.HasPrefix(data, []byte("#cloud-config\n")) {
		return AgentConfig{}, errors.New("user-data isn't a #cloud-config")
	}
	var doc struct {
		WriteFiles []struct {
			Path        string `yaml:"path"`
			Permissions string `yaml:"permissions"`
			Owner       string `yaml:"owner"`
			Content     string `yaml:"content"`
		} `yaml:"write_files"`
		Runcmd [][]string `yaml:"runcmd"`
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&doc); err != nil {
		return AgentConfig{}, fmt.Errorf("user-data isn't valid: %w", err)
	}
	if !errors.Is(dec.Decode(new(any)), io.EOF) {
		return AgentConfig{}, errors.New("user-data holds more than one document")
	}
	files := map[string]string{}
	modes := map[string]string{CAFile: "0644", JoinTokenFile: "0600", AgentEnvFile: "0644", agentUnitFile: "0644",
		InstallScriptFile: "0700"}
	for _, f := range doc.WriteFiles {
		want, ok := modes[f.Path]
		if !ok {
			return AgentConfig{}, fmt.Errorf("user-data writes %q, which the agent doesn't expect", f.Path)
		}
		if _, dup := files[f.Path]; dup {
			return AgentConfig{}, fmt.Errorf("user-data writes %q twice", f.Path)
		}
		if f.Permissions != want || f.Owner != "root:root" {
			return AgentConfig{}, fmt.Errorf("user-data writes %q as %s %s, not root:root %s", f.Path, f.Owner, f.Permissions, want)
		}
		files[f.Path] = f.Content
	}
	// The install script is there with cloud_init only.
	_, script := files[InstallScriptFile]
	want := len(modes)
	if !script {
		want--
	}
	if len(files) != want {
		return AgentConfig{}, errors.New("user-data is missing some of the agent's files")
	}
	if script && files[InstallScriptFile] != InstallScript {
		return AgentConfig{}, errors.New("user-data's install script isn't the one Tidepool writes")
	}
	if files[agentUnitFile] != agentUnit {
		return AgentConfig{}, errors.New("user-data's agent unit isn't the one Tidepool writes")
	}
	var cfg AgentConfig
	if cfg.AgentURL, err = parseAgentEnv(files[AgentEnvFile]); err != nil {
		return AgentConfig{}, err
	}
	token := strings.TrimSuffix(files[JoinTokenFile], "\n")
	if token == "" || strings.ContainsFunc(token, func(r rune) bool { return r <= ' ' || r > '~' }) {
		return AgentConfig{}, errors.New("user-data's join token isn't one line of printable text")
	}
	cfg.JoinToken = token
	cfg.CAPEM = []byte(files[CAFile])
	if !certificates(cfg.CAPEM) {
		return AgentConfig{}, errors.New("user-data's CA isn't PEM certificates")
	}
	if err := checkRuncmd(doc.Runcmd, script); err != nil {
		return AgentConfig{}, err
	}
	return cfg, nil
}

// parseAgentEnv returns the agent URL from AgentEnv's file, which must
// be exactly what AgentEnv writes for an https URL.
func parseAgentEnv(env string) (string, error) {
	line, _, _ := strings.Cut(env, "\n")
	agentURL, ok := strings.CutPrefix(line, "TIDEPOOL_AGENT_URL=")
	u, err := url.Parse(agentURL)
	if !ok || err != nil || u.Scheme != "https" || u.Host == "" || env != AgentEnv(agentURL) {
		return "", errors.New("user-data's agent.env isn't the one Tidepool writes, with an https agent URL")
	}
	return agentURL, nil
}

// certificates reports whether data is one or more PEM certificates and
// nothing else.
func certificates(data []byte) bool {
	n := 0
	for {
		var block *pem.Block
		block, data = pem.Decode(data)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			return false
		}
		if _, err := x509.ParseCertificate(block.Bytes); err != nil {
			return false
		}
		n++
	}
	return n > 0 && len(bytes.TrimSpace(data)) == 0
}

// checkRuncmd refuses commands other than the ones UserData runs: with
// the install script, running it for an https download URL of Tidepool's,
// public_url (which may hold a path) and /agent/download with only the
// arch in its query.
func checkRuncmd(cmds [][]string, script bool) error {
	want := [][]string{reloadArgs, enableArgs}
	if script {
		if len(cmds) != 1 || len(cmds[0]) != len(installArgs("", "")) {
			return errors.New("user-data's install command isn't the one Tidepool runs")
		}
		downloadURL, arch := cmds[0][2], cmds[0][3]
		u, err := url.Parse(downloadURL)
		if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Fragment != "" ||
			!strings.HasSuffix(u.Path, "/agent/download") || u.RawQuery != "arch="+url.QueryEscape(arch) {
			return errors.New("user-data's download URL isn't Tidepool's")
		}
		want = [][]string{installArgs(downloadURL, arch)}
	}
	if !slices.EqualFunc(cmds, want, slices.Equal) {
		return errors.New("user-data runs commands the agent doesn't expect")
	}
	return nil
}
