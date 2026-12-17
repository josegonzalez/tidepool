package commands

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/josegonzalez/cli-skeleton/command"
	flag "github.com/spf13/pflag"

	"github.com/josegonzalez/tidepool/internal/api/gen"
)

// providerArgument is a provider named by its name or id.
var providerArgument = command.Argument{Name: "provider", Description: "the provider's name or id", Type: command.ArgumentString}

// resolveProvider returns the provider named by arg, an id or a name; a
// name finds the provider in use, so a declared one before a database
// one it hides.
func (c *apiCommand) resolveProvider(arg string) (gen.Provider, error) {
	p, _, err := c.findProvider(arg)
	return p, err
}

func (c *apiCommand) findProvider(arg string) (gen.Provider, []gen.Provider, error) {
	var list gen.ProviderList
	if err := c.call(http.MethodGet, "/api/admin/providers", nil, &list); err != nil {
		return gen.Provider{}, nil, err
	}
	for _, p := range list.Items {
		if p.Id == arg {
			return p, list.Items, nil
		}
	}
	for _, p := range list.Items {
		if strings.EqualFold(p.Name, arg) && !p.HiddenByConfig {
			return p, list.Items, nil
		}
	}
	return gen.Provider{}, nil, command.NewUserError(fmt.Sprintf("no provider %q", arg), "List providers with `tidepool providers list`.")
}

// resolveWritable is resolveProvider for a change. A declared provider
// can't be changed here; when a database provider of its name is hidden
// behind it, the error names that one's id, the only way to reach it.
func (c *apiCommand) resolveWritable(arg string) (gen.Provider, error) {
	p, all, err := c.findProvider(arg)
	if err != nil || p.Source != gen.Config {
		return p, err
	}
	for _, h := range all {
		if h.HiddenByConfig && strings.EqualFold(h.Name, p.Name) {
			return gen.Provider{}, command.NewUserError(
				fmt.Sprintf("%s is declared in the configuration file, so it can't be changed here", p.Name),
				fmt.Sprintf("The database provider it hides has the id %s; name that id to change or delete it.", h.Id))
		}
	}
	return gen.Provider{}, command.NewUserError(
		fmt.Sprintf("%s is declared in the configuration file, so it can't be changed here", p.Name),
		"Change it in the configuration file and reload the server.")
}

// providerFlags are the flags create and edit share.
type providerFlags struct {
	script  string
	timeout string
	envFile string
	flags   *flag.FlagSet
}

func (p *providerFlags) add(f *flag.FlagSet) {
	f.StringVar(&p.script, "script", "", "the script's file name in the scripts folder (see `providers scripts`)")
	f.StringVar(&p.timeout, "timeout", "", "how long one call may run, such as 10m (default 10m)")
	f.StringVar(&p.envFile, "env-file", "", "a file of NAME=value lines for the script's environment, or - for stdin; "+
		"the values are secret, and quoted ones can span lines (see `providers scripts` for the names allowed)")
	p.flags = f
}

func (p *providerFlags) scriptInput() *gen.ProviderScriptInput {
	s := &gen.ProviderScriptInput{Path: optional(p.flags, "script", p.script), Timeout: optional(p.flags, "timeout", p.timeout)}
	if s.Path == nil && s.Timeout == nil {
		return nil
	}
	return s
}

// ProvidersCreateCommand creates a database provider.
type ProvidersCreateCommand struct {
	apiCommand
	providerFlags
}

// Name returns the command's name.
func (c *ProvidersCreateCommand) Name() string { return "providers create" }

// Synopsis returns a one-line description of the command.
func (c *ProvidersCreateCommand) Synopsis() string { return "Create a provider (admins)" }

// Help returns the command's help text.
func (c *ProvidersCreateCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *ProvidersCreateCommand) Examples() []command.Example {
	return []command.Example{{Description: "Create a provider from a script in the scripts folder, with its credentials",
		Command: fmt.Sprintf("%s %s aws --script aws.sh --env-file aws.env", c.AppName(), c.Name())}}
}

// Arguments returns the command's positional arguments.
func (c *ProvidersCreateCommand) Arguments() []command.Argument {
	return []command.Argument{{Name: "name", Description: "the provider's name", Type: command.ArgumentString}}
}

// FlagSet returns the command's flags.
func (c *ProvidersCreateCommand) FlagSet() *flag.FlagSet {
	f := c.flagSet(c.Name(), false)
	c.add(f)
	return f
}

// Run runs the command.
func (c *ProvidersCreateCommand) Run(args []string) int {
	return command.Execute(c, args, func(arguments map[string]command.Argument) error {
		if c.script == "" {
			return command.NewUsageError("pass --script")
		}
		body := gen.ProviderCreate{Name: arguments["name"].StringValue(), Script: *c.scriptInput()}
		if c.envFile != "" {
			env, err := readEnvFile(c.envFile)
			if err != nil {
				return err
			}
			body.Env = &env
		}
		var p gen.Provider
		if err := c.call(http.MethodPost, "/api/admin/providers", body, &p); err != nil {
			return err
		}
		if c.IsJSON() {
			return c.OutputJSON(p)
		}
		c.Success(fmt.Sprintf("Created provider %s (%s)", p.Name, p.Id))
		return nil
	})
}

// ProvidersEditCommand changes a database provider.
type ProvidersEditCommand struct {
	apiCommand
	providerFlags
	unset []string
}

// Name returns the command's name.
func (c *ProvidersEditCommand) Name() string { return "providers edit" }

// Synopsis returns a one-line description of the command.
func (c *ProvidersEditCommand) Synopsis() string { return "Change a provider (admins)" }

// Help returns the command's help text.
func (c *ProvidersEditCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *ProvidersEditCommand) Examples() []command.Example {
	app := c.AppName()
	return []command.Example{
		{Description: "Replace a credential, read from stdin", Command: fmt.Sprintf("echo AWS_SECRET_ACCESS_KEY=... | %s %s aws --env-file -", app, c.Name())},
		{Description: "Remove a variable and change the timeout", Command: fmt.Sprintf("%s %s aws --unset-env OLD_KEY --timeout 20m", app, c.Name())},
	}
}

// Arguments returns the command's positional arguments.
func (c *ProvidersEditCommand) Arguments() []command.Argument {
	return []command.Argument{providerArgument}
}

// FlagSet returns the command's flags.
func (c *ProvidersEditCommand) FlagSet() *flag.FlagSet {
	f := c.flagSet(c.Name(), false)
	c.add(f)
	f.StringSliceVar(&c.unset, "unset-env", nil, "variables to remove from the script's environment")
	return f
}

// Run runs the command.
func (c *ProvidersEditCommand) Run(args []string) int {
	return command.Execute(c, args, func(arguments map[string]command.Argument) error {
		body := gen.ProviderUpdate{Script: c.scriptInput()}
		env := map[string]*string{}
		if c.envFile != "" {
			values, err := readEnvFile(c.envFile)
			if err != nil {
				return err
			}
			for k, v := range values {
				env[k] = &v
			}
		}
		for _, name := range c.unset {
			env[name] = nil
		}
		if len(env) > 0 {
			body.Env = &env
		}
		if body.Script == nil && body.Env == nil {
			return command.NewUsageError("pass --script, --timeout, --env-file or --unset-env")
		}
		p, err := c.resolveWritable(arguments["provider"].StringValue())
		if err != nil {
			return err
		}
		var out gen.Provider
		if err := c.call(http.MethodPatch, "/api/admin/providers/"+url.PathEscape(p.Id), body, &out); err != nil {
			return err
		}
		if c.IsJSON() {
			return c.OutputJSON(out)
		}
		c.Success("Saved provider " + out.Name)
		return nil
	})
}

// ProvidersDeleteCommand deletes a database provider.
type ProvidersDeleteCommand struct {
	apiCommand
}

// Name returns the command's name.
func (c *ProvidersDeleteCommand) Name() string { return "providers delete" }

// Synopsis returns a one-line description of the command.
func (c *ProvidersDeleteCommand) Synopsis() string {
	return "Delete a provider no template uses (admins)"
}

// Help returns the command's help text.
func (c *ProvidersDeleteCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *ProvidersDeleteCommand) Examples() []command.Example {
	return []command.Example{{Description: "Delete a provider", Command: fmt.Sprintf("%s %s aws", c.AppName(), c.Name())}}
}

// Arguments returns the command's positional arguments.
func (c *ProvidersDeleteCommand) Arguments() []command.Argument {
	return []command.Argument{providerArgument}
}

// FlagSet returns the command's flags.
func (c *ProvidersDeleteCommand) FlagSet() *flag.FlagSet { return c.flagSet(c.Name(), false) }

// Run runs the command.
func (c *ProvidersDeleteCommand) Run(args []string) int {
	return command.Execute(c, args, func(arguments map[string]command.Argument) error {
		p, err := c.resolveWritable(arguments["provider"].StringValue())
		if err != nil {
			return err
		}
		if err := c.call(http.MethodDelete, "/api/admin/providers/"+url.PathEscape(p.Id), nil, nil); err != nil {
			return err
		}
		c.Success("Deleted provider " + p.Name)
		return nil
	})
}

// ProvidersScriptsCommand lists the scripts a provider can use.
type ProvidersScriptsCommand struct {
	apiCommand
}

// Name returns the command's name.
func (c *ProvidersScriptsCommand) Name() string { return "providers scripts" }

// Synopsis returns a one-line description of the command.
func (c *ProvidersScriptsCommand) Synopsis() string {
	return "List the scripts in the scripts folder a provider can use (admins)"
}

// Help returns the command's help text.
func (c *ProvidersScriptsCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *ProvidersScriptsCommand) Examples() []command.Example {
	return []command.Example{{Description: "List the scripts", Command: fmt.Sprintf("%s %s", c.AppName(), c.Name())}}
}

// Arguments returns the command's positional arguments: none.
func (c *ProvidersScriptsCommand) Arguments() []command.Argument { return []command.Argument{} }

// FlagSet returns the command's flags.
func (c *ProvidersScriptsCommand) FlagSet() *flag.FlagSet { return c.flagSet(c.Name(), false) }

// Run runs the command.
func (c *ProvidersScriptsCommand) Run(args []string) int {
	return command.Execute(c, args, func(map[string]command.Argument) error {
		var out gen.ProviderScriptList
		if err := c.call(http.MethodGet, "/api/admin/providers/scripts", nil, &out); err != nil {
			return err
		}
		if c.IsJSON() {
			return c.OutputJSON(out)
		}
		if len(out.Items) == 0 {
			c.Ui.Output(printable("No scripts in " + out.Folder + "; whoever runs the server puts them there."))
			c.Ui.Output(printable("Variables providers in the database may set: " + noneIfEmpty(out.AllowedEnv)))
			return nil
		}
		c.Ui.Output(printable(strings.Join(out.Items, "\n")))
		c.Ui.Output(printable("\nVariables providers in the database may set: " + noneIfEmpty(out.AllowedEnv)))
		return nil
	})
}
