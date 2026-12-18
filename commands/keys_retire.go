package commands

import (
	"fmt"

	"github.com/josegonzalez/cli-skeleton/command"
	"github.com/posener/complete"
	flag "github.com/spf13/pflag"
)

// KeysRetireCommand stops trusting a rotated key's old key (§8.7.4).
type KeysRetireCommand struct {
	apiCommand
}

// Name returns the command's name.
func (c *KeysRetireCommand) Name() string { return "keys retire-old" }

// Synopsis returns a one-line description of the command.
func (c *KeysRetireCommand) Synopsis() string {
	return "Stop trusting a rotated key's old key, once its retire delay has passed (admins)"
}

// Help returns the command's help text.
func (c *KeysRetireCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *KeysRetireCommand) Examples() []command.Example {
	return []command.Example{{Description: "Retire the SSH CA's old key", Command: fmt.Sprintf("%s %s ssh-ca", c.AppName(), c.Name())}}
}

// Arguments returns the command's positional arguments.
func (c *KeysRetireCommand) Arguments() []command.Argument { return keyArguments() }

// AutocompleteArgs completes the key's name.
func (c *KeysRetireCommand) AutocompleteArgs() complete.Predictor { return keyPredictor() }

// FlagSet returns the command's flags.
func (c *KeysRetireCommand) FlagSet() *flag.FlagSet { return c.flagSet(c.Name(), false) }

// Run runs the command.
func (c *KeysRetireCommand) Run(args []string) int {
	return command.Execute(c, args, func(arguments map[string]command.Argument) error {
		k, err := keyStep(&c.apiCommand, arguments, "retire")
		if err != nil || c.IsJSON() {
			return jsonOr(&c.apiCommand, k, err)
		}
		c.Success(fmt.Sprintf("%s generation %d (SHA-256 %s) is retired, and its file deleted", k.Name, k.Generation, k.Fingerprint))
		return nil
	})
}
