package commands

import (
	"fmt"
	"net/http"

	"github.com/josegonzalez/cli-skeleton/command"
	flag "github.com/spf13/pflag"
)

// TerminateCommand terminates a server, destroying it and its disk.
type TerminateCommand struct {
	apiCommand
}

// Name returns the command's name.
func (c *TerminateCommand) Name() string { return "terminate" }

// Synopsis returns a one-line description of the command.
func (c *TerminateCommand) Synopsis() string { return "Terminate a server, destroying it and its disk" }

// Help returns the command's help text.
func (c *TerminateCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *TerminateCommand) Examples() []command.Example {
	return []command.Example{{Description: "Terminate brave-otter", Command: fmt.Sprintf("%s %s brave-otter", c.AppName(), c.Name())}}
}

// Arguments returns the command's positional arguments.
func (c *TerminateCommand) Arguments() []command.Argument { return []command.Argument{serverArgument} }

// FlagSet returns the command's flags.
func (c *TerminateCommand) FlagSet() *flag.FlagSet { return c.flagSet(c.Name(), false) }

// Run runs the command.
func (c *TerminateCommand) Run(args []string) int {
	return command.Execute(c, args, func(arguments map[string]command.Argument) error {
		return c.vmAction(arguments["server"].StringValue(), http.MethodDelete, "", "Terminating")
	})
}
