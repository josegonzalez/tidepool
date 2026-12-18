package commands

import (
	"fmt"
	"net/http"
	"net/url"

	"github.com/josegonzalez/cli-skeleton/command"
	"github.com/posener/complete"
	flag "github.com/spf13/pflag"

	"github.com/josegonzalez/tidepool/internal/api/gen"
)

// KeysRotateCommand starts or cancels a key rotation (§8.7.4).
type KeysRotateCommand struct {
	apiCommand
	immediate bool
	cancel    bool
}

// Name returns the command's name.
func (c *KeysRotateCommand) Name() string { return "keys rotate" }

// Synopsis returns a one-line description of the command.
func (c *KeysRotateCommand) Synopsis() string {
	return "Rotate the SSH CA, the TLS CA or the OIDC signing key (admins)"
}

// Help returns the command's help text.
func (c *KeysRotateCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *KeysRotateCommand) Examples() []command.Example {
	app := c.AppName()
	return []command.Example{
		{Description: "Rotate the SSH CA", Command: fmt.Sprintf("%s %s ssh-ca", app, c.Name())},
		{Description: "Replace a compromised OIDC key at once", Command: fmt.Sprintf("%s %s oidc --immediate", app, c.Name())},
		{Description: "Cancel a TLS CA rotation before its key signs", Command: fmt.Sprintf("%s %s tls-ca --cancel", app, c.Name())},
	}
}

// Arguments returns the command's positional arguments.
func (c *KeysRotateCommand) Arguments() []command.Argument {
	return []command.Argument{{Name: "key", Description: "the key: ssh-ca, tls-ca or oidc", Type: command.ArgumentString}}
}

// AutocompleteArgs completes the key's name.
func (c *KeysRotateCommand) AutocompleteArgs() complete.Predictor {
	return complete.PredictSet(string(gen.PKIKeySSHCA), string(gen.PKIKeyTLSCA), string(gen.PKIKeyOIDC))
}

// FlagSet returns the command's flags.
func (c *KeysRotateCommand) FlagSet() *flag.FlagSet {
	f := c.flagSet(c.Name(), false)
	f.BoolVar(&c.immediate, "immediate", false, "make the new key sign at once and retire the old one at once, for a compromised key (ssh-ca and oidc only)")
	f.BoolVar(&c.cancel, "cancel", false, "delete the key's next key, before it signs")
	return f
}

// Run runs the command.
func (c *KeysRotateCommand) Run(args []string) int {
	return command.Execute(c, args, func(arguments map[string]command.Argument) error {
		name := gen.PKIKeyName(arguments["key"].StringValue())
		if !name.Valid() {
			return command.NewUserError(fmt.Sprintf("%q is not a key that can be rotated", name), "Name ssh-ca, tls-ca or oidc.")
		}
		if c.immediate && c.cancel {
			return command.NewUserError("--immediate and --cancel can't be combined", "Pass one of them.")
		}
		var k gen.PKIKey
		if c.cancel {
			if err := c.call(http.MethodDelete, "/api/admin/keys/"+url.PathEscape(string(name))+"/next", nil, &k); err != nil {
				return err
			}
			if c.IsJSON() {
				return c.OutputJSON(k)
			}
			c.Success(fmt.Sprintf("Cancelled the rotation of %s; generation %d (SHA-256 %s) is deleted", name, k.Generation, k.Fingerprint))
			return nil
		}
		var body gen.PKIKeyRotate
		if c.immediate {
			body.Immediate = &c.immediate
		}
		if err := c.call(http.MethodPost, "/api/admin/keys/"+url.PathEscape(string(name))+"/rotate", body, &k); err != nil {
			return err
		}
		if c.IsJSON() {
			return c.OutputJSON(k)
		}
		c.Success(fmt.Sprintf("Rotating %s: generation %d (SHA-256 %s) is %s; %s", name, k.Generation, k.Fingerprint, k.State, keyNext(k)))
		if c.immediate && name == gen.PKIKeyOIDC {
			c.Ui.Warn("Secret stores cache the JWKS for up to an hour: until they fetch it again they may refuse tokens signed by the new key and keep trusting the old one. Make each store fetch it again where you can.")
		}
		return nil
	})
}
