package commands

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/josegonzalez/cli-skeleton/command"
	flag "github.com/spf13/pflag"

	"github.com/josegonzalez/tidepool/internal/api/gen"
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
			rows = append(rows, []string{p.Name, string(p.Type), string(p.Source), string(p.Health), printable(p.Script.Path)})
		}
		return c.OutputTable([]string{"Name", "Type", "Source", "Health", "Script"}, rows)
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
	return []command.Argument{{Name: "provider", Description: "the provider's name", Type: command.ArgumentString}}
}

// FlagSet returns the command's flags.
func (c *ProvidersShowCommand) FlagSet() *flag.FlagSet { return c.flagSet(c.Name(), false) }

// Run runs the command.
func (c *ProvidersShowCommand) Run(args []string) int {
	return command.Execute(c, args, func(arguments map[string]command.Argument) error {
		var p gen.Provider
		if err := c.call(http.MethodGet, "/api/admin/providers/"+url.PathEscape(arguments["provider"].StringValue()), nil, &p); err != nil {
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
			lastError = *p.LastError
		}
		unsupported := "none"
		if len(p.UnsupportedModes) > 0 {
			unsupported = strings.Join(p.UnsupportedModes, ", ")
		}
		c.Ui.Output(printable(fmt.Sprintf("Name:         %s\nType:         %s\nSource:       %s\nScript:       %s\nTimeout:      %s\nHealth:       %s\nLast error:   %s\nUnsupported:  %s",
			p.Name, p.Type, p.Source, p.Script.Path, p.Script.Timeout, health, lastError, unsupported)))
		return nil
	})
}
