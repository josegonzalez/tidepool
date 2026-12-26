package commands

import (
	"context"
	"fmt"
	"os"

	"github.com/josegonzalez/cli-skeleton/command"
	"github.com/posener/complete"
	flag "github.com/spf13/pflag"

	"github.com/josegonzalez/tidepool/internal/directsession"
)

// SessionRecordCommand is the program sshd runs for every direct login
// to a server (PRD §7.12, §7.13.4) or a registered host (§7.35.4): it runs the user's shell or command
// and passes the session to the agent, which records it. It is hidden;
// the keys the agent writes for direct access name it.
type SessionRecordCommand struct {
	command.Meta

	mosh  bool
	lease string
	// wrap runs the session; directsession.Wrap but in tests.
	wrap func(o directsession.WrapOptions) int
}

// Name returns the command's name.
func (c *SessionRecordCommand) Name() string { return "session-record" }

// Synopsis returns a one-line description of the command.
func (c *SessionRecordCommand) Synopsis() string {
	return "Run a direct SSH or mosh session, recorded by the agent (run by sshd)"
}

// Help returns the command's help text.
func (c *SessionRecordCommand) Help() string { return command.CommandHelp(c) }

// Hidden hides the command from the command list: only sshd runs it.
func (c *SessionRecordCommand) Hidden() bool { return true }

// Examples returns example invocations.
func (c *SessionRecordCommand) Examples() []command.Example {
	return []command.Example{
		{Description: "Run the session sshd was asked for, as a key's command= option starts it",
			Command: fmt.Sprintf("%s %s", c.AppName(), c.Name())},
		{Description: "Run a direct mosh session's command in mosh-server's terminal",
			Command: fmt.Sprintf("%s %s --mosh -- 'htop'", c.AppName(), c.Name())},
	}
}

// Arguments returns the command's positional arguments: a mosh session's
// command.
func (c *SessionRecordCommand) Arguments() []command.Argument {
	return []command.Argument{{Name: "command", Description: "a mosh session's command, quoted for a shell",
		Optional: true, Type: command.ArgumentList}}
}

// AutocompleteArgs completes no arguments.
func (c *SessionRecordCommand) AutocompleteArgs() complete.Predictor { return complete.PredictNothing }

// FlagSet returns the command's flags.
func (c *SessionRecordCommand) FlagSet() *flag.FlagSet {
	f := c.Meta.FlagSet(c.Name(), command.FlagSetClient)
	f.BoolVar(&c.mosh, "mosh", false, "run in mosh-server's terminal, for a direct mosh session")
	f.StringVar(&c.lease, "direct", "", "the lease of a direct login to a registered host")
	return f
}

// AutocompleteFlags completes the command's flags.
func (c *SessionRecordCommand) AutocompleteFlags() complete.Flags {
	return command.MergeAutocompleteFlags(c.Meta.AutocompleteFlags(command.FlagSetClient),
		complete.Flags{"--mosh": complete.PredictNothing, "--direct": complete.PredictAnything})
}

// IsLoginShell reports whether the binary was run as Tidepool's login
// shell (§7.9.2), by the name it was run with.
func IsLoginShell(argv0 string) bool { return directsession.IsShell(argv0) }

// LoginShell runs the binary as an account's login shell: the recorder
// for a direct login's forced command, the account's own shell for
// every other login (§7.12). args are the process's, its name first.
func LoginShell(ctx context.Context, args []string) int {
	return directsession.Shell(ctx, directsession.ShellOptions{Args: args,
		Wrap: directsession.WrapOptions{Stdin: os.Stdin, Stdout: os.Stdout, Stderr: os.Stderr}})
}

// Run runs the command, exiting with the session's exit status.
func (c *SessionRecordCommand) Run(args []string) int {
	status := 1
	code := command.Execute(c, args, func(arguments map[string]command.Argument) error {
		o := directsession.WrapOptions{Mosh: c.mosh, Lease: c.lease, Command: arguments["command"].ListValue(),
			Stdin: os.Stdin, Stdout: os.Stdout, Stderr: os.Stderr}
		if c.wrap != nil {
			status = c.wrap(o)
			return nil
		}
		status = directsession.Wrap(c.Context, o)
		return nil
	})
	if code != 0 {
		return code
	}
	return status
}
