package commands

import (
	"fmt"
	"net/http"
	"net/url"

	"github.com/josegonzalez/cli-skeleton/command"
	"github.com/mitchellh/cli"
	"github.com/posener/complete"
	flag "github.com/spf13/pflag"

	"github.com/josegonzalez/tidepool/internal/api/gen"
)

// KeysActivateCommand moves signing to a rotated key's next key
// (§8.7.4).
type KeysActivateCommand struct {
	apiCommand
}

// Name returns the command's name.
func (c *KeysActivateCommand) Name() string { return "keys activate" }

// Synopsis returns a one-line description of the command.
func (c *KeysActivateCommand) Synopsis() string {
	return "Make a rotated key's next key sign, once its publish period has passed (admins)"
}

// Help returns the command's help text.
func (c *KeysActivateCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *KeysActivateCommand) Examples() []command.Example {
	return []command.Example{{Description: "Activate the SSH CA's next key", Command: fmt.Sprintf("%s %s ssh-ca", c.AppName(), c.Name())}}
}

// Arguments returns the command's positional arguments.
func (c *KeysActivateCommand) Arguments() []command.Argument { return keyArguments() }

// AutocompleteArgs completes the key's name.
func (c *KeysActivateCommand) AutocompleteArgs() complete.Predictor { return keyPredictor() }

// FlagSet returns the command's flags.
func (c *KeysActivateCommand) FlagSet() *flag.FlagSet { return c.flagSet(c.Name(), false) }

// Run runs the command.
func (c *KeysActivateCommand) Run(args []string) int {
	return command.Execute(c, args, func(arguments map[string]command.Argument) error {
		k, err := keyStep(&c.apiCommand, arguments, "activate")
		if err != nil || c.IsJSON() {
			return jsonOr(&c.apiCommand, k, err)
		}
		c.Success(fmt.Sprintf("%s generation %d (SHA-256 %s) signs now; keys list says when the old key may retire", k.Name, k.Generation, k.Fingerprint))
		warn(c.Ui, k)
		return nil
	})
}

// keyArguments are the key commands' argument.
func keyArguments() []command.Argument {
	return []command.Argument{{Name: "key", Description: "the key: ssh-ca, tls-ca or oidc", Type: command.ArgumentString}}
}

// keyPredictor completes a key's name.
func keyPredictor() complete.Predictor {
	return complete.PredictSet(string(gen.PKIKeySSHCA), string(gen.PKIKeyTLSCA), string(gen.PKIKeyOIDC))
}

// keyName reads the key argument.
func keyName(arguments map[string]command.Argument) (gen.PKIKeyName, error) {
	name := gen.PKIKeyName(arguments["key"].StringValue())
	if !name.Valid() {
		return name, command.NewUserError(fmt.Sprintf("%q is not a key that can be rotated", name), "Name ssh-ca, tls-ca or oidc.")
	}
	return name, nil
}

// keyStep takes a rotation step (activate or retire) of the named key.
func keyStep(c *apiCommand, arguments map[string]command.Argument, step string) (gen.PKIKey, error) {
	var k gen.PKIKey
	name, err := keyName(arguments)
	if err != nil {
		return k, err
	}
	err = c.call(http.MethodPost, "/api/admin/keys/"+url.PathEscape(string(name))+"/"+step, nil, &k)
	return k, err
}

// warn prints the answer's warning, as an SSH CA step's about agentless
// hosts (§8.7.4).
func warn(ui cli.Ui, k gen.PKIKey) {
	if k.Warning != nil {
		ui.Warn(*k.Warning)
	}
}

// jsonOr writes k as JSON, or returns err.
func jsonOr(c *apiCommand, k gen.PKIKey, err error) error {
	if err != nil {
		return err
	}
	return c.OutputJSON(k)
}
