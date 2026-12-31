package commands

import (
	"fmt"
	"net/http"

	"github.com/josegonzalez/cli-skeleton/command"
	"github.com/posener/complete"
	flag "github.com/spf13/pflag"
)

// TerminateCommand terminates a server, destroying it and its disk.
type TerminateCommand struct {
	apiCommand
	force bool
}

// Name returns the command's name.
func (c *TerminateCommand) Name() string { return "terminate" }

// Synopsis returns a one-line description of the command.
func (c *TerminateCommand) Synopsis() string { return "Terminate a server, destroying it and its disk" }

// Help returns the command's help text.
func (c *TerminateCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *TerminateCommand) Examples() []command.Example {
	return []command.Example{
		{Description: "Terminate brave-otter", Command: fmt.Sprintf("%s %s brave-otter", c.AppName(), c.Name())},
		{Description: "Terminate brave-otter without pushing its sync home (admins only)",
			Command: fmt.Sprintf("%s %s --force brave-otter", c.AppName(), c.Name())},
	}
}

// Arguments returns the command's positional arguments.
func (c *TerminateCommand) Arguments() []command.Argument { return []command.Argument{serverArgument} }

// FlagSet returns the command's flags.
func (c *TerminateCommand) FlagSet() *flag.FlagSet {
	f := c.flagSet(c.Name(), false)
	f.BoolVar(&c.force, "force", false, "terminate without pushing the server's sync home first, losing changes it hasn't pushed, or destroy a removed server's instance that is there after all (admins only)")
	return f
}

// AutocompleteFlags completes the command's flags.
func (c *TerminateCommand) AutocompleteFlags() complete.Flags {
	return command.MergeAutocompleteFlags(c.apiCommand.AutocompleteFlags(), complete.Flags{"--force": complete.PredictNothing})
}

// Run runs the command.
func (c *TerminateCommand) Run(args []string) int {
	return command.Execute(c, args, func(arguments map[string]command.Argument) error {
		suffix := ""
		if c.force {
			suffix = "?force=true"
		}
		return c.vmAction(arguments["server"].StringValue(), http.MethodDelete, suffix, "Terminating")
	})
}
