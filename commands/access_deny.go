package commands

import (
	"fmt"

	"github.com/josegonzalez/cli-skeleton/command"
	flag "github.com/spf13/pflag"
)

// AccessDenyCommand denies an access request.
type AccessDenyCommand struct {
	apiCommand
	reason string
}

// Name returns the command's name.
func (c *AccessDenyCommand) Name() string { return "access deny" }

// Synopsis returns a one-line description of the command.
func (c *AccessDenyCommand) Synopsis() string { return "Deny an access request" }

// Help returns the command's help text.
func (c *AccessDenyCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *AccessDenyCommand) Examples() []command.Example {
	return []command.Example{
		{Description: "Deny a request", Command: fmt.Sprintf("%s %s <request> --reason \"use the runbook\"", c.AppName(), c.Name())},
	}
}

// Arguments returns the command's positional arguments.
func (c *AccessDenyCommand) Arguments() []command.Argument {
	return []command.Argument{accessRequestArgument}
}

// FlagSet returns the command's flags.
func (c *AccessDenyCommand) FlagSet() *flag.FlagSet {
	f := c.flagSet(c.Name(), false)
	f.StringVar(&c.reason, "reason", "", "why, for the requester and the audit log (required)")
	return f
}

// Run runs the command.
func (c *AccessDenyCommand) Run(args []string) int {
	return command.Execute(c, args, func(arguments map[string]command.Argument) error {
		if c.reason == "" {
			return command.NewUsageError("--reason is required")
		}
		return c.decideAccess(arguments["request"].StringValue(), "deny", c.reason, nil)
	})
}
