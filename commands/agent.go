package commands

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/josegonzalez/cli-skeleton/command"
	"github.com/posener/complete"
	flag "github.com/spf13/pflag"

	"github.com/josegonzalez/tidepool/internal/agent"
	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/vms"
)

// DefaultAgentStateDir keeps the agent's key and certificate.
const DefaultAgentStateDir = "/var/lib/tidepool-agent"

// AgentCommand runs the agent on a server (PRD §7.6).
type AgentCommand struct {
	command.Meta

	url       string
	caFile    string
	tokenFile string
	stateDir  string
	userData  string
	// token reads the join token instead of tokenFile, and enroll is
	// what a registered host enrolls with: agent enroll sets them.
	token  func() (string, error)
	enroll *agent.EnrollOptions

	// Seams for tests; zero values mean the real thing.
	stdout  io.Writer
	clock   clock.Clock
	dial    func(ctx context.Context, network, addr string) (net.Conn, error)
	backoff agent.Backoff
	// executable returns the binary an upgrade replaces, "" for none;
	// the running one when nil.
	executable func() (string, error)
	// exec and runVersion stand in for the upgrade's exec and its check
	// of the new binary.
	exec       func(path string, args, env []string) error
	runVersion func(ctx context.Context, path string) (string, error)
	// system stands in for the machine the agent bootstraps; the host
	// when nil.
	system agent.System
	// options, when set, is called with the agent's options before it
	// starts.
	options func(agent.Options)
}

// Name returns the command's name.
func (c *AgentCommand) Name() string { return "agent" }

// Synopsis returns a one-line description of the command.
func (c *AgentCommand) Synopsis() string { return "Run the agent on a server" }

// Help returns the command's help text.
func (c *AgentCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *AgentCommand) Examples() []command.Example {
	app := c.AppName()
	return []command.Example{
		{Description: "Join the control server and keep the tunnel open, as user-data starts it",
			Command: fmt.Sprintf("%s %s --agent-url https://tidepool.example.com:8443 --ca-file /etc/tidepool/ca.pem --join-token-file /etc/tidepool/join-token", app, c.Name())},
		{Description: "Take the agent URL, the CA and the join token from user-data, on a server without cloud-init",
			Command: fmt.Sprintf("%s %s --user-data /etc/tidepool/user-data", app, c.Name())},
	}
}

// Arguments returns the command's positional arguments: none.
func (c *AgentCommand) Arguments() []command.Argument { return []command.Argument{} }

// AutocompleteArgs completes no arguments.
func (c *AgentCommand) AutocompleteArgs() complete.Predictor { return complete.PredictNothing }

// FlagSet returns the command's flags.
func (c *AgentCommand) FlagSet() *flag.FlagSet {
	f := c.Meta.FlagSet(c.Name(), command.FlagSetClient)
	f.StringVar(&c.url, "agent-url", "", "the control server's agent listener, server.agent_url")
	f.StringVar(&c.caFile, "ca-file", "", "the TLS CA's certificate, PEM, which user-data carries")
	f.StringVar(&c.tokenFile, "join-token-file", "", "a file holding the join token, read each time the agent joins")
	f.StringVar(&c.stateDir, "state-dir", DefaultAgentStateDir, "where the agent keeps its key and certificate")
	f.StringVar(&c.userData, "user-data", "", "a server's user-data, instead of --agent-url, --ca-file and --join-token-file; others must not be able to read it")
	for _, name := range []string{"agent-url", "ca-file", "join-token-file", "state-dir", "user-data"} {
		c.EnvFlag(f, name)
	}
	return f
}

// AutocompleteFlags completes the command's flags.
func (c *AgentCommand) AutocompleteFlags() complete.Flags {
	return command.MergeAutocompleteFlags(
		c.Meta.AutocompleteFlags(command.FlagSetClient),
		complete.Flags{
			"--agent-url":       complete.PredictAnything,
			"--ca-file":         complete.PredictFiles("*.pem"),
			"--join-token-file": complete.PredictFiles("*"),
			"--state-dir":       complete.PredictDirs("*"),
			"--user-data":       complete.PredictFiles("*"),
		},
	)
}

// Run runs the command.
func (c *AgentCommand) Run(args []string) int {
	return command.Execute(c, args, func(map[string]command.Argument) error {
		return c.run(c.Context)
	})
}

// run runs the agent until ctx ends (SIGINT or SIGTERM, through
// cli-skeleton).
func (c *AgentCommand) run(ctx context.Context) error {
	if c.stdout == nil {
		c.stdout = os.Stdout
	}
	level := slog.LevelInfo
	if c.IsDebug() {
		level = slog.LevelDebug
	}
	logger := slog.New(slog.NewJSONHandler(c.stdout, &slog.HandlerOptions{Level: level}))
	joinToken := c.joinToken
	var ca []byte
	var caFile func() ([]byte, error)
	if c.userData != "" {
		if c.url != "" || c.caFile != "" || c.tokenFile != "" {
			return command.NewUserError("--user-data can't be combined with --agent-url, --ca-file or --join-token-file", "Pass either the user-data or the three flags.")
		}
		cfg, err := readUserData(c.userData)
		if err != nil {
			return err
		}
		c.url, ca = cfg.AgentURL, cfg.CAPEM
		joinToken = userDataToken(c.userData)
		caFile = userDataCA(c.userData)
	} else {
		if c.url == "" || c.caFile == "" {
			return command.NewUserError("the agent needs --agent-url and --ca-file, or --user-data", "Pass the control server's agent URL and the TLS CA's certificate, as user-data does.")
		}
		var err error
		if ca, err = os.ReadFile(c.caFile); err != nil {
			return fmt.Errorf("reading the CA certificate: %w", err)
		}
		path := c.caFile
		caFile = func() ([]byte, error) { return os.ReadFile(path) } // #nosec G304 -- the operator names the CA file.
	}
	if c.executable == nil {
		c.executable = executable
	}
	// The agent upgrades the binary it runs from (§7.6.4).
	exe, err := c.executable()
	if err != nil {
		logger.Warn("can't find the agent's binary; it won't upgrade itself", slog.String("error", err.Error()))
	}
	opts := agent.Options{URL: c.url, CAPEM: ca, CAFile: caFile, StateDir: c.stateDir, JoinToken: joinToken, Enroll: c.enroll,
		Version: c.Version(), Backoff: c.backoff, Clock: c.clock, Logger: logger, Dial: c.dial,
		Executable: exe, Exec: c.exec, RunVersion: c.runVersion, System: c.system}
	if c.options != nil {
		c.options(opts)
	}
	a, err := agent.New(opts)
	if err != nil {
		return command.NewUserError(err.Error(), "Check --agent-url and --ca-file.")
	}
	logger.Info("starting the tidepool agent", slog.String("version", c.Version()), slog.String("agent_url", c.url))
	return a.Run(ctx)
}

// readUserData reads the agent's settings from a user-data file, which
// holds the join token, so it refuses one other users can read.
func readUserData(path string) (vms.AgentConfig, error) {
	f, err := os.Open(path) // #nosec G304 -- the operator names the user-data file.
	if err != nil {
		return vms.AgentConfig{}, fmt.Errorf("reading user-data: %w", err)
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return vms.AgentConfig{}, fmt.Errorf("reading user-data: %w", err)
	}
	if err := checkUserDataFile(path, info, os.Geteuid()); err != nil {
		return vms.AgentConfig{}, err
	}
	cfg, err := vms.ParseUserData(f)
	if err != nil {
		return vms.AgentConfig{}, command.NewUserError(err.Error(), "Pass the user-data Tidepool gave the server.")
	}
	return cfg, nil
}

// userDataToken returns the join token of the user-data file at path,
// read again each time the agent joins, as the token file is: a start
// delivers a fresh token into it (§7.4.5), maybe after the agent started.
func userDataToken(path string) func() (string, error) {
	return func() (string, error) {
		cfg, err := readUserData(path)
		if err != nil {
			return "", err
		}
		return cfg.JoinToken, nil
	}
}

// userDataCA returns the CA certificates of the user-data file at path,
// read again before each connection, as the token is: a start's fresh
// user-data may bring a rotated TLS CA's root (§8.7.4).
func userDataCA(path string) func() ([]byte, error) {
	return func() ([]byte, error) {
		cfg, err := readUserData(path)
		if err != nil {
			return nil, err
		}
		return cfg.CAPEM, nil
	}
}

// checkUserDataFile refuses a user-data file that others could read, for
// its join token, or change, for the agent URL and CA it names: one that
// anyone can read, that its group or anyone can write, or that is owned
// by neither root nor euid, the agent's user.
func checkUserDataFile(path string, info os.FileInfo, euid int) error {
	mode := info.Mode().Perm()
	if mode&0o004 != 0 {
		return command.NewUserError(fmt.Sprintf("%s holds a join token but anyone can read it (mode %04o)", path, mode),
			"Make it readable by its owner only, with chmod 0600.")
	}
	if mode&0o022 != 0 {
		return command.NewUserError(fmt.Sprintf("%s names the agent's control server but others can change it (mode %04o)", path, mode),
			"Make it writable by its owner only, with chmod 0600.")
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok && st.Uid != 0 && int64(st.Uid) != int64(euid) {
		return command.NewUserError(fmt.Sprintf("%s is owned by user %d, neither root nor the agent's user", path, st.Uid),
			"Make root or the agent's user own it, with chown.")
	}
	return nil
}

// joinToken returns what token reads, or reads the join token file; a
// missing file or an empty one means there is no token.
func (c *AgentCommand) joinToken() (string, error) {
	if c.token != nil {
		return c.token()
	}
	if c.tokenFile == "" {
		return "", nil
	}
	b, err := os.ReadFile(c.tokenFile)
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(b)), nil
}

// executable is the running binary, symbolic links resolved, so an
// upgrade replaces the file itself.
func executable() (string, error) {
	p, err := os.Executable()
	if err != nil {
		return "", err
	}
	return filepath.EvalSymlinks(p)
}
