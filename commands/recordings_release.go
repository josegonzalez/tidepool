package commands

import (
	"fmt"

	"github.com/josegonzalez/cli-skeleton/command"
	flag "github.com/spf13/pflag"
)

// RecordingsReleaseCommand lifts recordings' legal hold (PRD §7.30.4).
type RecordingsReleaseCommand struct {
	apiCommand
	flags holdFlags
}

// Name returns the command's name.
func (c *RecordingsReleaseCommand) Name() string { return "recordings release" }

// Synopsis returns a one-line description of the command.
func (c *RecordingsReleaseCommand) Synopsis() string {
	return "Lift recordings' legal hold, so their retention applies again (admins)"
}

// Help returns the command's help text.
func (c *RecordingsReleaseCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *RecordingsReleaseCommand) Examples() []command.Example {
	return []command.Example{
		{Description: "Lift one recording's hold",
			Command: fmt.Sprintf("%s %s r5kq2m3n4p --reason \"case 4411 settled\"", c.AppName(), c.Name())},
		{Description: "Lift the hold of every held recording on a server, without asking",
			Command: fmt.Sprintf("%s %s --query \"server:brave-otter held:true\" --reason \"case 4411 settled\" --force", c.AppName(), c.Name())},
	}
}

// Arguments returns the command's positional arguments.
func (c *RecordingsReleaseCommand) Arguments() []command.Argument {
	return []command.Argument{holdArgument}
}

// FlagSet returns the command's flags.
func (c *RecordingsReleaseCommand) FlagSet() *flag.FlagSet {
	f := c.flagSet(c.Name(), false, command.FlagSetForce)
	c.flags.add(f, "why the hold is lifted (required, at most 500 characters)")
	return f
}

// Run runs the command.
func (c *RecordingsReleaseCommand) Run(args []string) int {
	return command.Execute(c, args, func(arguments map[string]command.Argument) error {
		return c.changeHold(arguments, c.flags, false)
	})
}
