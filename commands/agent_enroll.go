package commands

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"runtime"
	"strings"
	"sync"

	"github.com/josegonzalez/cli-skeleton/command"
	"github.com/posener/complete"
	flag "github.com/spf13/pflag"

	"github.com/josegonzalez/tidepool/internal/agent"
)

// AgentEnrollCommand enrolls a registered host and runs its agent (PRD
// §7.35.1).
type AgentEnrollCommand struct {
	AgentCommand
	name string
	// hostname, stdin, ask and root stand in for os.Hostname, os.Stdin,
	// the terminal's prompt and the check for root in tests.
	hostname func() (string, error)
	stdin    io.Reader
	ask      func(query string) (string, error)
	root     func() bool
}

// Name returns the command's name.
func (c *AgentEnrollCommand) Name() string { return "agent enroll" }

// Synopsis returns a one-line description of the command.
func (c *AgentEnrollCommand) Synopsis() string { return "Enroll this host and run its agent" }

// Help returns the command's help text.
func (c *AgentEnrollCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *AgentEnrollCommand) Examples() []command.Example {
	app := c.AppName()
	return []command.Example{
		{Description: "Enroll this host, asking for a token of `tidepool hosts enroll-token`, and keep its tunnel open",
			Command: fmt.Sprintf("%s %s --agent-url https://tidepool.example.com:8443 --ca-file /etc/tidepool/ca.pem", app, c.Name())},
		{Description: "Enroll it as db1, with the token from a file",
			Command: fmt.Sprintf("%s %s --agent-url https://tidepool.example.com:8443 --ca-file /etc/tidepool/ca.pem --token-file /etc/tidepool/join-token --name db1", app, c.Name())},
	}
}

// FlagSet returns the command's flags. --token-file has no
// environment variable: the CLI's TIDEPOOL_TOKEN_FILE holds an API token.
func (c *AgentEnrollCommand) FlagSet() *flag.FlagSet {
	f := c.Meta.FlagSet(c.Name(), command.FlagSetClient)
	f.StringVar(&c.url, "agent-url", "", "the control server's agent listener, server.agent_url")
	f.StringVar(&c.caFile, "ca-file", "", "the TLS CA's certificate, PEM, which hosts enroll-token prints")
	f.StringVar(&c.stateDir, "state-dir", DefaultAgentStateDir, "where the agent keeps its key and certificate")
	for _, name := range []string{"agent-url", "ca-file", "state-dir"} {
		c.EnvFlag(f, name)
	}
	f.StringVar(&c.tokenFile, "token-file", "", "a file holding the host join token, which only its owner may read, or - for standard input (default: ask for it)")
	f.StringVar(&c.name, "name", "", "the host's name in Tidepool (default: its hostname)")
	return f
}

// AutocompleteFlags completes the command's flags.
func (c *AgentEnrollCommand) AutocompleteFlags() complete.Flags {
	return command.MergeAutocompleteFlags(
		c.Meta.AutocompleteFlags(command.FlagSetClient),
		complete.Flags{
			"--agent-url":  complete.PredictAnything,
			"--ca-file":    complete.PredictFiles("*.pem"),
			"--state-dir":  complete.PredictDirs("*"),
			"--token-file": complete.PredictFiles("*"),
			"--name":       complete.PredictAnything,
		},
	)
}

// Run runs the command.
func (c *AgentEnrollCommand) Run(args []string) int {
	return command.Execute(c, args, func(map[string]command.Argument) error {
		return c.enrollAndRun(c.Context)
	})
}

// enrollAndRun runs the agent as a registered host's until ctx ends. It
// enrolls when the state directory holds no identity, or an expired one.
func (c *AgentEnrollCommand) enrollAndRun(ctx context.Context) error {
	if c.tokenFile == "-" || c.tokenFile == "" {
		c.token = sync.OnceValues(c.askToken)
	} else {
		c.token = c.fileToken
	}
	if c.hostname == nil {
		c.hostname = os.Hostname
	}
	hostname, err := c.hostname()
	if err != nil && c.name == "" {
		return command.NewUserError("the host's name can't be read: "+err.Error(), "Pass --name.")
	}
	c.enroll = &agent.EnrollOptions{Name: c.name, Hostname: hostname, OS: runtime.GOOS, Arch: runtime.GOARCH,
		FixedToken: c.tokenFile == "-" || c.tokenFile == "", Root: c.root}
	if c.name == "" {
		c.enroll.Name = hostname
	}
	return enrollError(c.run(ctx))
}

// askToken reads the join token from standard input with --token-file -,
// and otherwise asks for it, without showing it, when standard input is
// a terminal. The agent calls it only to enroll, so a host that is
// enrolled runs without a token.
func (c *AgentEnrollCommand) askToken() (string, error) {
	var token string
	if c.tokenFile == "-" {
		if c.stdin == nil {
			c.stdin = os.Stdin
		}
		b, err := io.ReadAll(io.LimitReader(c.stdin, 1<<10))
		if err != nil {
			return "", err
		}
		token = string(b)
	} else {
		if c.ask == nil {
			if !c.CanPrompt() {
				return "", command.NewUserError("this host isn't enrolled, and standard input is no terminal to ask for the join token at",
					"Pass --token-file with a file holding the token of `tidepool hosts enroll-token`, or - for standard input.")
			}
			c.ask = c.Ui.AskSecret
		}
		var err error
		if token, err = c.ask("Join token of `tidepool hosts enroll-token`:"); err != nil {
			return "", err
		}
	}
	if token = strings.TrimSpace(token); token == "" {
		return "", command.NewUserError("no join token was given", "Give the token `tidepool hosts enroll-token` prints.")
	}
	return token, nil
}

// fileToken reads --token-file, which only its owner may read. Like
// joinToken, it reports none for a file that isn't there.
func (c *AgentEnrollCommand) fileToken() (string, error) {
	fi, err := os.Stat(c.tokenFile)
	if err == nil && fi.Mode().Perm()&0o077 != 0 && fi.Mode().IsRegular() {
		return "", command.NewUserError(fmt.Sprintf("other users can read the join token in %s", c.tokenFile),
			"Run: chmod 600 "+c.tokenFile)
	}
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	b, err := os.ReadFile(c.tokenFile)
	return strings.TrimSpace(string(b)), err
}

// enrollError says what to do about an error that ends the agent.
func enrollError(err error) error {
	if ue, ok := errors.AsType[*command.UserError](err); ok {
		return ue
	}
	if ae, ok := errors.AsType[*agent.APIError](err); ok {
		return command.NewUserError(ae.Message, enrollHint(ae.Code))
	}
	if other, ok := errors.AsType[*agent.OtherHostError](err); ok {
		if other.Cloned {
			return command.NewUserError(other.Error(), "To enroll this machine as a host of its own, remove the state directory and use a new token of `tidepool hosts enroll-token`.")
		}
		return command.NewUserError(other.Error(), fmt.Sprintf("The token can still be used. To enroll this host again, make a token with `tidepool hosts enroll-token --host %s`; to make it another host, deregister it and start the agent again with the new token, which removes what the agent set up for this host first. Keep the state directory for that.", other.ID))
	}
	switch {
	case errors.Is(err, agent.ErrNotRoot):
		return command.NewUserError(err.Error(), "Run the command as root, for example with sudo.")
	case errors.Is(err, agent.ErrStateDir):
		return command.NewUserError(err.Error(), "Pass a --state-dir root can write to.")
	}
	return err
}

// enrollHint says what to do about a refused enrollment.
func enrollHint(code string) string {
	const again = "`tidepool hosts enroll-token --host <id>`"
	switch code {
	case "name_taken":
		return "The token can still be used: run the command again with another --name. If this machine is that host, make a token to enroll it again with " + again + "."
	case "token_name_taken":
		return "Make a new token with another --name for `tidepool hosts enroll-token`, or with " + again + " if this machine is that host."
	case "invalid_name":
		return "The token can still be used: run the command again with another --name."
	}
	return "Make a new token with `tidepool hosts enroll-token`, or with " + again + " if this machine was enrolled before."
}
