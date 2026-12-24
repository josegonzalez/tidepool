package commands

import (
	"fmt"
	"io"
	"net/http"

	"github.com/josegonzalez/cli-skeleton/command"
	"github.com/posener/complete"
	flag "github.com/spf13/pflag"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/homecreds"
)

// HomeCredentialsSetCommand sets one of a user's home credentials
// (§7.9.6.1), read from a file so it stays out of the shell's history
// and the process list.
type HomeCredentialsSetCommand struct {
	apiCommand
	file string
}

// Name returns the command's name.
func (c *HomeCredentialsSetCommand) Name() string { return "home-credentials set" }

// Synopsis returns a one-line description of the command.
func (c *HomeCredentialsSetCommand) Synopsis() string {
	return "Set one of a user's network home credentials from a file (admins)"
}

// Help returns the command's help text.
func (c *HomeCredentialsSetCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *HomeCredentialsSetCommand) Examples() []command.Example {
	return []command.Example{
		{Description: "Set vera's keytab", Command: fmt.Sprintf("%s %s vera keytab --file vera.keytab", c.AppName(), c.Name())},
		{Description: "Set vera's JuiceFS password from stdin",
			Command: fmt.Sprintf("%s %s vera meta_password --file - < password.txt", c.AppName(), c.Name())},
	}
}

// Arguments returns the command's positional arguments.
func (c *HomeCredentialsSetCommand) Arguments() []command.Argument {
	return []command.Argument{userArgument, credentialArgument}
}

// FlagSet returns the command's flags.
func (c *HomeCredentialsSetCommand) FlagSet() *flag.FlagSet {
	f := c.flagSet(c.Name(), false)
	f.StringVar(&c.file, "file", "", "the file holding the value, taken byte for byte, or - to read it from stdin")
	return f
}

// AutocompleteFlags completes the command's flags.
func (c *HomeCredentialsSetCommand) AutocompleteFlags() complete.Flags {
	return command.MergeAutocompleteFlags(c.apiCommand.AutocompleteFlags(), complete.Flags{"--file": complete.PredictFiles("*")})
}

// Run runs the command.
func (c *HomeCredentialsSetCommand) Run(args []string) int {
	return command.Execute(c, args, func(arguments map[string]command.Argument) error {
		if c.file == "" {
			return command.NewUserError("no value given", "Pass --file with a file holding the value, or - for stdin.")
		}
		value, err := readCredential(c.file)
		if err != nil {
			return err
		}
		user, name := arguments["user"].StringValue(), arguments["name"].StringValue()
		userID, err := c.resolveUser(user)
		if err != nil {
			return err
		}
		if err := c.call(http.MethodPut, homeCredentialsPath(userID, name), gen.HomeCredentialSet{Value: value}, nil); err != nil {
			return err
		}
		c.Success(fmt.Sprintf("Set %s's home credential %s", user, name))
		return nil
	})
}

// readCredential reads a credential's value from a file, or stdin for -.
func readCredential(path string) ([]byte, error) {
	r, err := command.OpenInput(path)
	if err != nil {
		return nil, command.NewUserError("can't read the value: "+err.Error(), "")
	}
	defer func() { _ = r.Close() }()
	b, err := io.ReadAll(io.LimitReader(r, homecreds.MaxValue+1))
	if err != nil {
		return nil, command.NewUserError("can't read the value: "+err.Error(), "")
	}
	switch {
	case len(b) == 0:
		return nil, command.NewUserError("the value is empty", "")
	case len(b) > homecreds.MaxValue:
		return nil, command.NewUserError(fmt.Sprintf("the value is over %d bytes", homecreds.MaxValue), "")
	}
	return b, nil
}
