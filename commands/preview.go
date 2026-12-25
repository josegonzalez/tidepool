package commands

import (
	"fmt"
	"net/http"
	"net/url"
	"strconv"

	"github.com/josegonzalez/cli-skeleton/command"
	flag "github.com/spf13/pflag"

	"github.com/josegonzalez/tidepool/internal/api/gen"
)

// HTTP previews of a server's ports (PRD §7.18, §7.23): preview add,
// preview list and preview rm.

// portArgument names a port on a server.
var portArgument = command.Argument{Name: "port", Description: "the port on the server, from 1 to 65535", Type: command.ArgumentString}

// parsePort reads a port argument.
func parsePort(s string) (int, error) {
	port, err := strconv.Atoi(s)
	if err != nil || port < 1 || port > 65535 {
		return 0, command.NewUserError(fmt.Sprintf("%q is not a port", s), "Give a port from 1 to 65535, such as 3000.")
	}
	return port, nil
}

// previews returns the server's previews.
func (c *apiCommand) previews(vmID string) ([]gen.Preview, error) {
	var list gen.PreviewList
	err := c.call(http.MethodGet, "/api/vms/"+url.PathEscape(vmID)+"/previews", nil, &list)
	return list.Items, err
}

// accessText is a preview's access as the commands show it: the access
// in force, saying when the template decides it.
func accessText(p gen.Preview) string {
	if p.EffectiveAccess != p.Access {
		return string(p.EffectiveAccess) + " (the template's)"
	}
	return string(p.Access)
}

// PreviewAddCommand adds a preview of a server's port.
type PreviewAddCommand struct {
	apiCommand
	subdomain string
	access    string
}

// Name returns the command's name.
func (c *PreviewAddCommand) Name() string { return "preview add" }

// Synopsis returns a one-line description of the command.
func (c *PreviewAddCommand) Synopsis() string { return "Give a port on a server a preview URL" }

// Help returns the command's help text.
func (c *PreviewAddCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *PreviewAddCommand) Examples() []command.Example {
	return []command.Example{
		{Description: "Preview port 3000 of brave-otter, for signed-in users with access to it",
			Command: fmt.Sprintf("%s %s brave-otter 3000", c.AppName(), c.Name())},
		{Description: "Preview it for anyone with the link", Command: fmt.Sprintf("%s %s brave-otter 3000 --access public", c.AppName(), c.Name())},
		{Description: "Choose the subdomain", Command: fmt.Sprintf("%s %s brave-otter 3000 --subdomain demo", c.AppName(), c.Name())},
	}
}

// Arguments returns the command's positional arguments.
func (c *PreviewAddCommand) Arguments() []command.Argument {
	return []command.Argument{serverArgument, portArgument}
}

// FlagSet returns the command's flags.
func (c *PreviewAddCommand) FlagSet() *flag.FlagSet {
	f := c.flagSet(c.Name(), false)
	f.StringVar(&c.subdomain, "subdomain", "", "the URL's subdomain, in place of <port>-<server>-<owner>")
	f.StringVar(&c.access, "access", "", "private or public; the template's when it forces one, else private")
	return f
}

// Run runs the command.
func (c *PreviewAddCommand) Run(args []string) int {
	return command.Execute(c, args, func(arguments map[string]command.Argument) error {
		port, err := parsePort(arguments["port"].StringValue())
		if err != nil {
			return err
		}
		v, err := c.resolveVM(arguments["server"].StringValue())
		if err != nil {
			return err
		}
		body := gen.PreviewCreate{Port: port}
		if c.subdomain != "" {
			body.Subdomain = &c.subdomain
		}
		if c.access != "" {
			body.Access = &c.access
		}
		var out gen.Preview
		if err := c.call(http.MethodPost, "/api/vms/"+url.PathEscape(v.Id)+"/previews", body, &out); err != nil {
			return err
		}
		if c.IsJSON() {
			return c.OutputJSON(out)
		}
		c.Success(fmt.Sprintf("Port %d of %s is at %s (%s)", out.Port, v.Name, out.Url, accessText(out)))
		return nil
	})
}

// PreviewListCommand lists a server's previews.
type PreviewListCommand struct {
	apiCommand
}

// Name returns the command's name.
func (c *PreviewListCommand) Name() string { return "preview list" }

// Synopsis returns a one-line description of the command.
func (c *PreviewListCommand) Synopsis() string { return "List a server's preview URLs" }

// Help returns the command's help text.
func (c *PreviewListCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *PreviewListCommand) Examples() []command.Example {
	return []command.Example{{Description: "List the previews of brave-otter", Command: fmt.Sprintf("%s %s brave-otter", c.AppName(), c.Name())}}
}

// Arguments returns the command's positional arguments.
func (c *PreviewListCommand) Arguments() []command.Argument {
	return []command.Argument{serverArgument}
}

// FlagSet returns the command's flags.
func (c *PreviewListCommand) FlagSet() *flag.FlagSet { return c.flagSet(c.Name(), true) }

// Run runs the command.
func (c *PreviewListCommand) Run(args []string) int {
	return command.Execute(c, args, func(arguments map[string]command.Argument) error {
		v, err := c.resolveVM(arguments["server"].StringValue())
		if err != nil {
			return err
		}
		items, err := c.previews(v.Id)
		if err != nil {
			return err
		}
		if c.IsJSON() {
			return c.OutputJSON(gen.PreviewList{Items: items})
		}
		rows := make([][]string, 0, len(items))
		for _, p := range items {
			rows = append(rows, []string{strconv.Itoa(p.Port), p.Url, accessText(p), p.Id})
		}
		return c.OutputTable([]string{"Port", "Url", "Access", "Id"}, rows)
	})
}

// PreviewRmCommand removes a server's preview.
type PreviewRmCommand struct {
	apiCommand
}

// Name returns the command's name.
func (c *PreviewRmCommand) Name() string { return "preview rm" }

// Synopsis returns a one-line description of the command.
func (c *PreviewRmCommand) Synopsis() string { return "Remove a preview URL from a server's port" }

// Help returns the command's help text.
func (c *PreviewRmCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *PreviewRmCommand) Examples() []command.Example {
	return []command.Example{{Description: "Remove the preview of port 3000 of brave-otter",
		Command: fmt.Sprintf("%s %s brave-otter 3000", c.AppName(), c.Name())}}
}

// Arguments returns the command's positional arguments.
func (c *PreviewRmCommand) Arguments() []command.Argument {
	return []command.Argument{serverArgument, portArgument}
}

// FlagSet returns the command's flags.
func (c *PreviewRmCommand) FlagSet() *flag.FlagSet { return c.flagSet(c.Name(), false) }

// Run runs the command.
func (c *PreviewRmCommand) Run(args []string) int {
	return command.Execute(c, args, func(arguments map[string]command.Argument) error {
		port, err := parsePort(arguments["port"].StringValue())
		if err != nil {
			return err
		}
		v, err := c.resolveVM(arguments["server"].StringValue())
		if err != nil {
			return err
		}
		items, err := c.previews(v.Id)
		if err != nil {
			return err
		}
		for _, p := range items {
			if p.Port != port {
				continue
			}
			if err := c.call(http.MethodDelete, "/api/previews/"+url.PathEscape(p.Id), nil, nil); err != nil {
				return err
			}
			if c.IsJSON() {
				return c.OutputJSON(p)
			}
			c.Success(fmt.Sprintf("Removed the preview of port %d of %s", port, v.Name))
			return nil
		}
		return command.NewUserError(fmt.Sprintf("%s has no preview of port %d", v.Name, port),
			fmt.Sprintf("List its previews with %s preview list %s.", c.AppName(), v.Name))
	})
}
