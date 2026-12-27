package commands

import (
	"fmt"
	"net/http"
	"net/url"

	"github.com/josegonzalez/cli-skeleton/command"
	flag "github.com/spf13/pflag"

	"github.com/josegonzalez/tidepool/internal/api/gen"
)

// HostsEditCommand changes a host's profile, an agentless host's address and
// port, or where users reach another host themselves.
type HostsEditCommand struct {
	apiCommand
	profile, address string
	port             int
	certNames        string
	directAddress    string
	directPort       int
	flags            *flag.FlagSet
}

// Name returns the command's name.
func (c *HostsEditCommand) Name() string { return "hosts edit" }

// Synopsis returns a one-line description of the command.
func (c *HostsEditCommand) Synopsis() string {
	return "Change a host's profile, addresses or certificates (admins)"
}

// Help returns the command's help text.
func (c *HostsEditCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *HostsEditCommand) Examples() []command.Example {
	return []command.Example{
		{Description: "Move nas to the storage profile and port 2222",
			Command: fmt.Sprintf("%s %s nas --profile storage --port 2222", c.AppName(), c.Name())},
		{Description: "Say where users reach web1 themselves, for direct logins",
			Command: fmt.Sprintf("%s %s web1 --direct-address web1.example.com", c.AppName(), c.Name())},
	}
}

// Arguments returns the command's positional arguments.
func (c *HostsEditCommand) Arguments() []command.Argument { return []command.Argument{hostArgument} }

// FlagSet returns the command's flags.
func (c *HostsEditCommand) FlagSet() *flag.FlagSet {
	f := c.flagSet(c.Name(), false)
	c.flags = f
	f.StringVar(&c.profile, "profile", "", "the host profile's name or id")
	f.StringVar(&c.address, "address", "", "an agentless host's new address")
	f.IntVar(&c.port, "port", 0, "an agentless host's new SSH port")
	f.StringVar(&c.directAddress, "direct-address", "", "where users reach a host with an agent themselves, for direct logins; empty takes it away")
	f.IntVar(&c.directPort, "direct-port", 0, "the SSH port there")
	f.StringVar(&c.certNames, "certificate-names", "", "what certificates for the host name: host, once its sshd has the lines that hosts show prints, or login for the plain login too")
	return f
}

// Run runs the command.
func (c *HostsEditCommand) Run(args []string) int {
	return command.Execute(c, args, func(arguments map[string]command.Argument) error {
		var body gen.HostUpdate
		if c.profile != "" {
			body.Profile = &c.profile
		}
		if c.address != "" {
			body.Address = &c.address
		}
		if c.port != 0 {
			body.Port = &c.port
		}
		if c.flags.Changed("direct-address") {
			body.DirectAddress = &c.directAddress
		}
		if c.directPort != 0 {
			body.DirectPort = &c.directPort
		}
		if c.certNames != "" {
			n := gen.HostUpdateCertificateNames(c.certNames)
			body.CertificateNames = &n
		}
		if body == (gen.HostUpdate{}) {
			return command.NewUsageError("give --profile, --address, --port, --direct-address, --direct-port or --certificate-names")
		}
		h, err := c.findHost(arguments["host"].StringValue())
		if err != nil {
			return err
		}
		if err := c.call(http.MethodPatch, "/api/admin/hosts/"+url.PathEscape(h.Id), body, &h); err != nil {
			return err
		}
		if c.IsJSON() {
			return c.OutputJSON(h)
		}
		c.Success(fmt.Sprintf("Changed %s: %s, profile %s", h.Name, hostWhere(h), h.ProfileName))
		if c.certNames != "" && h.PrincipalsLines != nil {
			c.Ui.Output("\nCertificates: " + certNamesText(h))
		}
		return nil
	})
}
