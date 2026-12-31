package commands

import (
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/josegonzalez/cli-skeleton/command"
	flag "github.com/spf13/pflag"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/visible"
)

// ProvidersListCommand lists providers.
type ProvidersListCommand struct {
	apiCommand
}

// Name returns the command's name.
func (c *ProvidersListCommand) Name() string { return "providers list" }

// Synopsis returns a one-line description of the command.
func (c *ProvidersListCommand) Synopsis() string { return "List providers and their health (admins)" }

// Help returns the command's help text.
func (c *ProvidersListCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *ProvidersListCommand) Examples() []command.Example {
	return []command.Example{
		{Description: "List the providers", Command: fmt.Sprintf("%s %s", c.AppName(), c.Name())},
	}
}

// Arguments returns the command's positional arguments: none.
func (c *ProvidersListCommand) Arguments() []command.Argument { return []command.Argument{} }

// FlagSet returns the command's flags.
func (c *ProvidersListCommand) FlagSet() *flag.FlagSet { return c.flagSet(c.Name(), true) }

// Run runs the command.
func (c *ProvidersListCommand) Run(args []string) int {
	return command.Execute(c, args, func(map[string]command.Argument) error {
		var list gen.ProviderList
		if err := c.call(http.MethodGet, "/api/admin/providers", nil, &list); err != nil {
			return err
		}
		if c.IsJSON() {
			return c.OutputJSON(list.Items)
		}
		rows := make([][]string, 0, len(list.Items))
		for _, p := range list.Items {
			source := string(p.Source)
			if p.HiddenByConfig {
				source += " (hidden by config)"
			}
			path, _ := providerPath(p)
			rows = append(rows, []string{p.Id, p.Name, string(p.Type), source, string(p.Health), path})
		}
		return c.OutputTable([]string{"ID", "Name", "Type", "Source", "Health", "Script or module"}, rows)
	})
}

// ProvidersShowCommand shows a provider.
type ProvidersShowCommand struct {
	apiCommand
}

// Name returns the command's name.
func (c *ProvidersShowCommand) Name() string { return "providers show" }

// Synopsis returns a one-line description of the command.
func (c *ProvidersShowCommand) Synopsis() string { return "Show a provider and its health (admins)" }

// Help returns the command's help text.
func (c *ProvidersShowCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *ProvidersShowCommand) Examples() []command.Example {
	return []command.Example{
		{Description: "Show the docker provider", Command: fmt.Sprintf("%s %s docker", c.AppName(), c.Name())},
	}
}

// Arguments returns the command's positional arguments.
func (c *ProvidersShowCommand) Arguments() []command.Argument {
	return []command.Argument{providerArgument}
}

// FlagSet returns the command's flags.
func (c *ProvidersShowCommand) FlagSet() *flag.FlagSet { return c.flagSet(c.Name(), false) }

// Run runs the command.
func (c *ProvidersShowCommand) Run(args []string) int {
	return command.Execute(c, args, func(arguments map[string]command.Argument) error {
		p, err := c.resolveProvider(arguments["provider"].StringValue())
		if err != nil {
			return err
		}
		if c.IsJSON() {
			return c.OutputJSON(p)
		}
		health := string(p.Health)
		if p.HealthSince != nil {
			health += " since " + p.HealthSince.UTC().Format(time.RFC3339)
		}
		lastError := "none"
		if p.LastError != nil {
			lastError = visible.Line(*p.LastError)
		}
		unsupported := "none"
		if len(p.UnsupportedModes) > 0 {
			unsupported = strings.Join(p.UnsupportedModes, ", ")
		}
		env := make([]string, len(p.Env))
		for i, e := range p.Env {
			env[i] = e.Name + " (not set)"
			if e.Set {
				env[i] = e.Name + " (set)"
			}
		}
		source := string(p.Source)
		if p.HiddenByConfig {
			source += " (hidden by a declared provider of the same name)"
		}
		label := "Script:      "
		if p.Module != nil {
			label = "Module:      "
		}
		path, timeout := providerPath(p)
		c.Ui.Output(printable(fmt.Sprintf("ID:           %s\nName:         %s\nType:         %s\nSource:       %s\n%s %s\nTimeout:      %s\nEnvironment:  %s\nPassed:       %s\nHealth:       %s\nLast error:   %s\nUnsupported:  %s",
			p.Id, p.Name, p.Type, source, label, visible.Line(path), timeout, noneIfEmpty(env), noneIfEmpty(p.PassEnv), health, lastError, unsupported)))
		return nil
	})
}

// providerPath returns a provider's script or module, and its timeout:
// a module's folder, or the source a declared one fetches.
func providerPath(p gen.Provider) (string, string) {
	switch {
	case p.Module != nil && p.Module.Path == "":
		return p.Module.Source, p.Module.Timeout
	case p.Module != nil:
		return p.Module.Path, p.Module.Timeout
	case p.Script != nil:
		return p.Script.Path, p.Script.Timeout
	}
	return "", ""
}

// noneIfEmpty joins a list with commas, or answers "none".
func noneIfEmpty(list []string) string {
	if len(list) == 0 {
		return "none"
	}
	return strings.Join(list, ", ")
}
