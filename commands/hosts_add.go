package commands

import (
	"fmt"
	"net/http"
	"os"

	"github.com/josegonzalez/cli-skeleton/command"
	flag "github.com/spf13/pflag"

	"github.com/josegonzalez/tidepool/internal/api/gen"
)

// HostsAddCommand registers an agentless host.
type HostsAddCommand struct {
	apiCommand
	address, profile, keyFile, sharing string
	certNames                          string
	port                               int
	labels                             []string
}

// Name returns the command's name.
func (c *HostsAddCommand) Name() string { return "hosts add" }

// Synopsis returns a one-line description of the command.
func (c *HostsAddCommand) Synopsis() string { return "Register an agentless host (admins)" }

// Help returns the command's help text.
func (c *HostsAddCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *HostsAddCommand) Examples() []command.Example {
	return []command.Example{{Description: "Register nas, pinning its ed25519 host key",
		Command: fmt.Sprintf("%s %s nas --address 10.0.0.5 --profile storage --label env=prod --host-key-file nas_host_ed25519_key.pub", c.AppName(), c.Name())}}
}

// Arguments returns the command's positional arguments.
func (c *HostsAddCommand) Arguments() []command.Argument {
	return []command.Argument{{Name: "name", Description: "the host's name", Type: command.ArgumentString}}
}

// FlagSet returns the command's flags.
func (c *HostsAddCommand) FlagSet() *flag.FlagSet {
	f := c.flagSet(c.Name(), false)
	f.StringVar(&c.address, "address", "", "the host's IP address or host name")
	f.IntVar(&c.port, "port", 0, "the host's SSH port (default 22)")
	f.StringVar(&c.profile, "profile", "", "the host profile's name or id")
	f.StringArrayVar(&c.labels, "label", nil, "a label, as key=value; repeat for more")
	f.StringVar(&c.keyFile, "host-key-file", "", "a file holding the host's SSH public key or a known_hosts line for it; without it the key is accepted on first connection")
	f.StringVar(&c.certNames, "certificate-names", "", "what certificates for the host name: host (default), which needs the lines this command prints in its sshd_config, or login, which needs none, but lets root on another host get in to this one")
	sharingFlag(f, &c.sharing)
	return f
}

// Run runs the command.
func (c *HostsAddCommand) Run(args []string) int {
	return command.Execute(c, args, func(arguments map[string]command.Argument) error {
		if c.address == "" || c.profile == "" {
			return command.NewUsageError("--address and --profile are required")
		}
		labels, err := parseLabels("label", c.labels)
		if err != nil {
			return err
		}
		body := gen.HostRegister{Name: arguments["name"].StringValue(), Address: c.address, Profile: c.profile}
		if labels != nil {
			l := gen.HostLabels(labels)
			body.Labels = &l
		}
		if c.port != 0 {
			body.Port = &c.port
		}
		if c.keyFile != "" {
			b, err := os.ReadFile(c.keyFile)
			if err != nil {
				return err
			}
			key := string(b)
			body.HostKey = &key
		}
		if c.sharing != "" {
			body.HostKeySharing = &c.sharing
		}
		if c.certNames != "" {
			n := gen.HostRegisterCertificateNames(c.certNames)
			body.CertificateNames = &n
		}
		var out gen.HostRegistered
		if err := c.call(http.MethodPost, "/api/hosts", body, &out); err != nil {
			return sharedHint(err)
		}
		if c.IsJSON() {
			return c.OutputJSON(out)
		}
		msg := fmt.Sprintf("Registered %s (%s); add the SSH CA's key to its TrustedUserCAKeys (tidepool keys list)", out.Host.Name, out.Host.Id)
		if out.HostKeyFingerprint != nil {
			msg += "; pinned host key " + *out.HostKeyFingerprint
		}
		c.Success(msg)
		if out.Host.PrincipalsLines != nil {
			c.Ui.Output("\nCertificates: " + certNamesText(out.Host))
		}
		return nil
	})
}
