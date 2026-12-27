package commands

import (
	"errors"
	"fmt"
	"net/http"
	"os"
	"slices"
	"strings"

	"github.com/josegonzalez/cli-skeleton/command"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/hosts"
	"github.com/josegonzalez/tidepool/internal/permissions"
)

// Entries for logging in to registered hosts directly (PRD §7.35.4): the Host
// <host>.direct is reached at its own address, and before each connection ssh
// runs `tidepool ssh-cert`, which gets a certificate. The names, addresses and
// logins come from the server, and ssh hands the command to a shell. So each
// is checked against what it may be, the login is written out rather than
// taken from ssh's %r, and the command names the host by its id.

// directSuffix follows a host's name in the entry for direct logins.
const directSuffix = ".direct"

// sshDirect is a registered host with an entry for direct logins.
type sshDirect struct {
	host   gen.Host
	logins []string
}

// directHosts are the registered hosts that take direct logins now, with the
// caller's logins there, their own account first.
func (c *SSHConfigCommand) directHosts() ([]sshDirect, error) {
	var list gen.HostList
	err := c.call(http.MethodGet, "/api/hosts", nil, &list)
	if isStatus(err, http.StatusNotFound) || isStatus(err, http.StatusForbidden) {
		// An older server, or a token that is limited to servers.
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []sshDirect
	for _, h := range list.Items {
		if h.Direct == nil || !h.Direct.Available || h.Access == nil || h.Direct.Address == nil || h.Direct.Port == nil {
			continue
		}
		d := sshDirect{host: h}
		for _, l := range h.Access.Logins {
			if l.Own {
				d.logins = slices.Insert(d.logins, 0, l.Login)
			} else {
				d.logins = append(d.logins, l.Login)
			}
		}
		if len(d.logins) > 0 {
			out = append(out, d)
		}
	}
	slices.SortFunc(out, func(a, b sshDirect) int { return strings.Compare(a.host.Name, b.host.Name) })
	return out, nil
}

// directEntries are the entries for the hosts and their text, with the key
// that the certificates are for.
func (c *SSHConfigCommand) directEntries(ds []sshDirect) ([]sshHost, string, error) {
	if len(ds) == 0 {
		return nil, "", nil
	}
	key := c.identity
	var err error
	if key == "" {
		if key, err = c.registeredKey(); err != nil {
			if ue, ok := errors.AsType[*command.UserError](err); ok && ue.Err == nil {
				c.Ui.Warn("no entries for direct logins to registered hosts: " + err.Error() + "; name your key's file with --identity")
				return nil, "", nil
			}
			return nil, "", err
		}
	}
	if key, err = homePath(key); err != nil {
		return nil, "", err
	}
	pub := strings.TrimSuffix(key, ".pub") + ".pub"
	if _, err := os.Stat(pub); err != nil {
		return nil, "", command.NewUserError("can't read the public key: "+err.Error(), "")
	}
	// The private key, or the public one of a key that only an SSH agent has.
	identity := strings.TrimSuffix(pub, ".pub")
	if _, err := os.Stat(identity); err != nil {
		identity = pub
	}
	dir, err := homePath("~/" + defaultCertDir)
	if err != nil {
		return nil, "", err
	}
	self, err := os.Executable()
	if err != nil {
		return nil, "", fmt.Errorf("finding the tidepool binary: %w", err)
	}
	run := []string{self, "ssh-cert"}
	base, err := c.baseURL()
	if err != nil {
		return nil, "", err
	}
	run = append(run, "--server", base)
	if c.tokenFile != "" {
		if c.tokenFile == "-" {
			c.Ui.Warn("no entries for direct logins to registered hosts: ssh can't get certificates with an API token from standard input; name a file with --token-file, or sign in with `tidepool login`")
			return nil, "", nil
		}
		file, err := homePath(c.tokenFile)
		if err != nil {
			return nil, "", err
		}
		run = append(run, "--token-file", file)
	}
	run = append(run, "--identity", pub, "--dir", dir)
	ds = slices.DeleteFunc(ds, func(d sshDirect) bool {
		if directWritable(d) {
			return false
		}
		c.Ui.Warn(fmt.Sprintf("no entry for direct logins to %q: its name, address or logins can't go in an ssh_config", d.host.Name))
		return true
	})
	return directBlock(ds, identity, dir, run)
}

// directWritable reports whether what the server says of a host may go in an
// ssh_config, and in the command that ssh hands to a shell.
func directWritable(d sshDirect) bool {
	h := d.host
	return hosts.ValidHostName(h.Name) && hostIDRE.MatchString(h.Id) && config.ValidHost(*h.Direct.Address) && *h.Direct.Port >= 1 && *h.Direct.Port <= 65535 &&
		!slices.ContainsFunc(d.logins, func(l string) bool { return !permissions.ValidLogin(l) })
}

// directBlock writes the entries. run is the command that gets a certificate,
// without its arguments.
func directBlock(ds []sshDirect, identity, dir string, run []string) ([]sshHost, string, error) {
	if len(ds) == 0 {
		return nil, "", nil
	}
	var out []sshHost
	var b strings.Builder
	b.WriteString("\n# Registered hosts, past the gateway, with certificates that `tidepool ssh-cert` gets. Ports can't be forwarded.\n")
	command, err := shellWords(run)
	if err != nil {
		return nil, "", err
	}
	for _, d := range ds {
		h := d.host
		addr, port := *h.Direct.Address, *h.Direct.Port
		if !directWritable(d) {
			return nil, "", fmt.Errorf("the entry for the host %q can't go in an ssh_config", h.Name)
		}
		name := h.Name + directSuffix
		known := directFilesIn(dir, h.Id, "x").knownHosts
		var quoted [2]string
		for i, p := range []string{identity, known} {
			if quoted[i], err = configPath(p); err != nil {
				return nil, "", err
			}
		}
		fmt.Fprintf(&b, "\nHost %s\n  HostName %s\n  Port %d\n  User %s\n  IdentityFile %s\n  IdentitiesOnly yes\n  HostKeyAlias %s\n"+
			"  UserKnownHostsFile %s\n  GlobalKnownHostsFile /dev/null\n  StrictHostKeyChecking yes\n  UpdateHostKeys no\n",
			name, addr, port, d.logins[0], quoted[0], directAlias(h.Id), quoted[1])
		for _, l := range d.logins {
			cert, err := configPath(directFilesIn(dir, h.Id, l).cert)
			if err != nil {
				return nil, "", err
			}
			fmt.Fprintf(&b, "Match originalhost %s user %s exec \"%s %s %s\"\n  CertificateFile %s\n", name, l, command, h.Id, l, cert)
		}
		out = append(out, sshHost{Host: name, HostName: addr, Port: port, User: d.logins[0], HostKeyAlias: directAlias(h.Id), Logins: d.logins})
	}
	return out, b.String(), nil
}

// configSafe refuses what an ssh_config or a shell would read as more than
// text, inside quotes too.
func configSafe(s string) error {
	if s == "" || strings.ContainsAny(s, "\"'\\$`") || strings.ContainsFunc(s, func(r rune) bool { return r < ' ' || r == 0x7f }) {
		return command.NewUserError(fmt.Sprintf("%q can't go in an ssh_config", s), "Use a path without quotes, backslashes and dollar signs.")
	}
	return nil
}

// configPath is a path as an ssh_config has it, where % starts a token.
func configPath(p string) (string, error) {
	return `"` + strings.ReplaceAll(p, "%", "%%") + `"`, configSafe(p)
}

// shellWords are words for the shell that ssh runs the command of an exec
// with, between the double quotes that go around it.
func shellWords(words []string) (string, error) {
	out := make([]string, len(words))
	for i, w := range words {
		if err := configSafe(w); err != nil {
			return "", err
		}
		out[i] = "'" + strings.ReplaceAll(w, "%", "%%") + "'"
	}
	return strings.Join(out, " "), nil
}
