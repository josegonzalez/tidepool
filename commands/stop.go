package commands

import (
	"fmt"
	"net/http"

	"github.com/josegonzalez/cli-skeleton/command"
	flag "github.com/spf13/pflag"
)

// StopCommand stops a server, keeping its disk.
type StopCommand struct {
	apiCommand
}

// Name returns the command's name.
func (c *StopCommand) Name() string { return "stop" }

// Synopsis returns a one-line description of the command.
func (c *StopCommand) Synopsis() string { return "Stop a server, keeping its disk" }

// Help returns the command's help text.
func (c *StopCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *StopCommand) Examples() []command.Example {
	return []command.Example{{Description: "Stop brave-otter", Command: fmt.Sprintf("%s %s brave-otter", c.AppName(), c.Name())}}
}

// Arguments returns the command's positional arguments.
func (c *StopCommand) Arguments() []command.Argument { return []command.Argument{serverArgument} }

// FlagSet returns the command's flags.
func (c *StopCommand) FlagSet() *flag.FlagSet { return c.flagSet(c.Name(), false) }

// Run runs the command.
func (c *StopCommand) Run(args []string) int {
	return command.Execute(c, args, func(arguments map[string]command.Argument) error {
		return c.vmAction(arguments["server"].StringValue(), http.MethodPost, "/stop", "Stopping")
	})
}
