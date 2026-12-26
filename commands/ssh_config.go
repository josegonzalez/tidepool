package commands

import (
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/josegonzalez/cli-skeleton/command"
	"github.com/posener/complete"
	flag "github.com/spf13/pflag"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/config"
)

// defaultSSHConfigFile is where --write puts the entries, under the
// user's home directory.
const defaultSSHConfigFile = ".ssh/tidepool.config"

// SSHConfigCommand prints, or writes, OpenSSH Host entries for the
// caller's servers, reached through the gateway with ProxyJump (PRD
// §7.11.2), and for the registered hosts they may log in to directly.
type SSHConfigCommand struct {
	apiCommand
	write    bool
	file     string
	identity string
}

// Name returns the command's name.
func (c *SSHConfigCommand) Name() string { return "ssh-config" }

// Synopsis returns a one-line description of the command.
func (c *SSHConfigCommand) Synopsis() string {
	return "Print ssh_config Host entries for your servers and direct hosts"
}

// Help returns the command's help text.
func (c *SSHConfigCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *SSHConfigCommand) Examples() []command.Example {
	return []command.Example{
		{Description: "Print Host entries for your servers", Command: fmt.Sprintf("%s %s", c.AppName(), c.Name())},
		{Description: "Write them to ~/.ssh/tidepool.config, for an Include in ~/.ssh/config",
			Command: fmt.Sprintf("%s %s --write", c.AppName(), c.Name())},
		{Description: "Write them to another file", Command: fmt.Sprintf("%s %s --write --file ~/.ssh/config.d/tidepool", c.AppName(), c.Name())},
	}
}

// Arguments returns the command's positional arguments: none.
func (c *SSHConfigCommand) Arguments() []command.Argument { return []command.Argument{} }

// FlagSet returns the command's flags.
func (c *SSHConfigCommand) FlagSet() *flag.FlagSet {
	f := c.flagSet(c.Name(), false)
	f.BoolVar(&c.write, "write", false, "write the entries to --file, replacing it, instead of printing them")
	f.StringVar(&c.file, "file", "~/"+defaultSSHConfigFile, "the file --write writes")
	f.StringVar(&c.identity, "identity", "", "the key file for direct logins to registered hosts; by default the first of your registered keys in ~/.ssh")
	return f
}

// AutocompleteFlags completes the command's flags.
func (c *SSHConfigCommand) AutocompleteFlags() complete.Flags {
	return command.MergeAutocompleteFlags(c.apiCommand.AutocompleteFlags(),
		complete.Flags{"--write": complete.PredictNothing, "--file": complete.PredictFiles("*"),
			"--identity": complete.PredictFiles("*")})
}

// sshPort is the port a ProxyJump names on each server: the gateway
// serves port 22 of the user's servers as nested connections, whatever
// port a client's config would otherwise use.
const sshPort = 22

// sshHost is one Host entry.
type sshHost struct {
	Host         string `json:"host"`
	HostName     string `json:"hostname"`
	Port         int    `json:"port"`
	User         string `json:"user"`
	ProxyJump    string `json:"proxy_jump,omitempty"`
	HostKeyAlias string `json:"host_key_alias"`
	// Logins are those of a registered host that is reached directly.
	Logins []string `json:"logins,omitempty"`
}

// Run runs the command.
func (c *SSHConfigCommand) Run(args []string) int {
	return command.Execute(c, args, func(map[string]command.Argument) error {
		var me gen.User
		if err := c.call(http.MethodGet, "/api/me", nil, &me); err != nil {
			return err
		}
		var gw gen.Gateway
		if err := c.call(http.MethodGet, "/api/gateway", nil, &gw); err != nil {
			return err
		}
		servers, err := c.ownServers(me.Username)
		if err != nil {
			return err
		}
		shared, err := c.sharedServers()
		if err != nil {
			return err
		}
		hosts := sshHosts(me.Username, gw, servers, shared)
		if err := checkSSHConfig(gw, hosts); err != nil {
			return err
		}
		text := sshConfigText(me.Username, gw, hosts)
		direct, err := c.directHosts()
		if err != nil {
			return err
		}
		more, moreText, err := c.directEntries(direct)
		if err != nil {
			return err
		}
		hosts, text = append(hosts, more...), text+moreText
		path := ""
		if c.write {
			if path, err = c.writeFile(text); err != nil {
				return err
			}
		}
		switch {
		case c.IsJSON():
			// With --write, the file is written first.
			return c.OutputJSON(hosts)
		case !c.write:
			c.Ui.Output(strings.TrimSuffix(text, "\n"))
			return nil
		}
		c.Ui.Output(fmt.Sprintf("Wrote %d Host entries to %s. Include it from ~/.ssh/config with a line `Include %s` before any Host entry.",
			len(hosts), path, path))
		return nil
	})
}

// ownServers lists the user's servers that aren't terminated, every page.
func (c *SSHConfigCommand) ownServers(username string) ([]gen.VM, error) {
	q := url.Values{"limit": {"200"}, "owner": {username}}
	var out []gen.VM
	for {
		var page gen.VMPage
		if err := c.call(http.MethodGet, "/api/vms?"+q.Encode(), nil, &page); err != nil {
			return nil, err
		}
		out = append(out, page.Items...)
		if page.NextCursor == nil {
			return out, nil
		}
		q.Set("cursor", *page.NextCursor)
	}
}

// sharedServers lists the servers shared with the user to connect to
// (§7.17.1), every page.
func (c *SSHConfigCommand) sharedServers() ([]gen.VM, error) {
	q := url.Values{"limit": {"200"}, "shared": {"true"}}
	var out []gen.VM
	for {
		var page gen.VMPage
		if err := c.call(http.MethodGet, "/api/vms?"+q.Encode(), nil, &page); err != nil {
			return nil, err
		}
		for _, v := range page.Items {
			if v.Access != nil && slices.Contains(*v.Access, gen.ServerActionConnect) {
				out = append(out, v)
			}
		}
		if page.NextCursor == nil {
			return out, nil
		}
		q.Set("cursor", *page.NextCursor)
	}
}

// sshHosts are the Host entries for the servers, by name: each is
// reached with ProxyJump through the gateway as the user, and its host
// key, which is the gateway's own, is checked as the gateway's
// (HostKeyAlias), so the client's known_hosts entry for the gateway
// serves every server. A server shared with the user is the Host
// <owner>+<name>, reached by its id, as a registered host may have its
// name (§7.11.2).
func sshHosts(username string, gw gen.Gateway, servers, shared []gen.VM) []sshHost {
	jump, alias := gatewayAddr(gw)
	hosts := make([]sshHost, 0, len(servers)+len(shared))
	for _, v := range servers {
		hosts = append(hosts, sshHost{Host: v.Name, HostName: v.Name, Port: sshPort, User: username, ProxyJump: username + "@" + jump, HostKeyAlias: alias})
	}
	for _, v := range shared {
		name := v.Owner + "+" + v.Name
		hosts = append(hosts, sshHost{Host: name, HostName: v.Id, Port: sshPort, User: username, ProxyJump: username + "@" + jump, HostKeyAlias: alias})
	}
	slices.SortFunc(hosts, func(a, b sshHost) int { return strings.Compare(a.Host, b.Host) })
	return hosts
}

// checkSSHConfig refuses entries that can't go in an ssh_config as they
// are: a gateway host that isn't a hostname or an IP address, or any
// value that is empty or holds whitespace or a control character, which
// could end a line and add a directive of its own.
func checkSSHConfig(gw gen.Gateway, hosts []sshHost) error {
	if !config.ValidHost(gw.Host) {
		return fmt.Errorf("the gateway's host %q can't go in an ssh_config", gw.Host)
	}
	unsafe := func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }
	for _, h := range hosts {
		for _, v := range []string{h.Host, h.HostName, h.User, h.ProxyJump, h.HostKeyAlias} {
			if v == "" || strings.ContainsFunc(v, unsafe) {
				return fmt.Errorf("%q can't go in an ssh_config", v)
			}
		}
	}
	return nil
}

// gatewayAddr is the gateway as ProxyJump names it ([host]:port, or host
// on port 22), and as known_hosts does, for HostKeyAlias.
func gatewayAddr(gw gen.Gateway) (jump, alias string) {
	ipv6 := strings.Contains(gw.Host, ":")
	bracketed := "[" + gw.Host + "]:" + strconv.Itoa(gw.Port)
	switch {
	case gw.Port == 22 && ipv6:
		return bracketed, gw.Host
	case gw.Port == 22:
		return gw.Host, gw.Host
	case ipv6:
		return bracketed, bracketed
	}
	return net.JoinHostPort(gw.Host, strconv.Itoa(gw.Port)), bracketed
}

// sshConfigText is the entries as ssh_config holds them.
func sshConfigText(username string, gw gen.Gateway, hosts []sshHost) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Tidepool servers of %s, through the gateway at %s port %d. Written by `tidepool ssh-config`.\n", username, gw.Host, gw.Port)
	for _, h := range hosts {
		fmt.Fprintf(&b, "\nHost %s\n  HostName %s\n  Port %d\n  User %s\n  ProxyJump %s\n  HostKeyAlias %s\n", h.Host, h.HostName,
			h.Port, h.User, h.ProxyJump, h.HostKeyAlias)
	}
	return b.String()
}

// writeFile writes text to --file, replacing it, with a "~/" in it
// meaning the home directory, and returns its path.
func (c *SSHConfigCommand) writeFile(text string) (string, error) {
	path := c.file
	if strings.HasPrefix(path, "~/") {
		var err error
		if path, err = homePath(path); err != nil {
			return "", err
		}
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return "", fmt.Errorf("writing %s: %w", path, err)
	}
	return path, replaceFile(path, text)
}
