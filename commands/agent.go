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

	"github.com/josegonzalez/cli-skeleton/command"
	"github.com/posener/complete"
	flag "github.com/spf13/pflag"

	"github.com/josegonzalez/tidepool/internal/agent"
	"github.com/josegonzalez/tidepool/internal/clock"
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
	for _, name := range []string{"agent-url", "ca-file", "join-token-file", "state-dir"} {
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
	if c.url == "" || c.caFile == "" {
		return command.NewUserError("the agent needs --agent-url and --ca-file", "Pass the control server's agent URL and the TLS CA's certificate, as user-data does.")
	}
	ca, err := os.ReadFile(c.caFile)
	if err != nil {
		return fmt.Errorf("reading the CA certificate: %w", err)
	}
	if c.executable == nil {
		c.executable = executable
	}
	// The agent upgrades the binary it runs from (§7.6.4).
	exe, err := c.executable()
	if err != nil {
		logger.Warn("can't find the agent's binary; it won't upgrade itself", slog.String("error", err.Error()))
	}
	a, err := agent.New(agent.Options{URL: c.url, CAPEM: ca, StateDir: c.stateDir, JoinToken: c.joinToken,
		Version: c.Version(), Backoff: c.backoff, Clock: c.clock, Logger: logger, Dial: c.dial,
		Executable: exe, Exec: c.exec, RunVersion: c.runVersion})
	if err != nil {
		return command.NewUserError(err.Error(), "Check --agent-url and --ca-file.")
	}
	logger.Info("starting the tidepool agent", slog.String("version", c.Version()), slog.String("agent_url", c.url))
	return a.Run(ctx)
}

// joinToken reads the join token file; a missing file or an empty one
// means there is no token.
func (c *AgentCommand) joinToken() (string, error) {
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
