package commands

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/josegonzalez/cli-skeleton/command"
	"github.com/posener/complete"
	flag "github.com/spf13/pflag"
	"golang.org/x/crypto/ssh"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/permissions"
)

const (
	// defaultCertDir holds what direct logins need, under the user's home
	// directory.
	defaultCertDir = ".ssh/tidepool-hosts"
	// certReuse is how long ssh-cert gives a certificate it wrote again. A
	// host refuses one whose user lost the access, also when they have it
	// back, so it is short; it is there for tools that open many
	// connections at once.
	// The one from before is also given again for as long after the server
	// didn't give another.
	certReuse = time.Minute
	// certWait is how long ssh-cert waits for the server when the
	// certificate from before still works.
	certWait = 5 * time.Second
)

// SSHCertCommand writes a certificate for direct logins to a registered host
// (PRD §7.35.4). ssh runs it for the entries that ssh-config writes.
type SSHCertCommand struct {
	apiCommand
	identity string
	dir      string
	clock    clock.Clock
	// wait is certWait but in tests.
	wait time.Duration
}

// Name returns the command's name.
func (c *SSHCertCommand) Name() string { return "ssh-cert" }

// Synopsis returns a one-line description of the command.
func (c *SSHCertCommand) Synopsis() string {
	return "Get a certificate to log in to a registered host directly"
}

// Help returns the command's help text.
func (c *SSHCertCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *SSHCertCommand) Examples() []command.Example {
	return []command.Example{
		{Description: "Get a certificate for logins to web1 as deploy, good for an hour at most",
			Command: fmt.Sprintf("%s %s --identity ~/.ssh/id_ed25519.pub web1 deploy", c.AppName(), c.Name())},
	}
}

// Arguments returns the command's positional arguments.
func (c *SSHCertCommand) Arguments() []command.Argument {
	return []command.Argument{hostArgument, {Name: "login", Description: "the account to log in to", Type: command.ArgumentString}}
}

// FlagSet returns the command's flags.
func (c *SSHCertCommand) FlagSet() *flag.FlagSet {
	f := c.flagSet(c.Name(), false)
	f.StringVar(&c.identity, "identity", "", "the file of your registered public key; by default the first one in ~/.ssh")
	f.StringVar(&c.dir, "dir", "~/"+defaultCertDir, "the folder for the certificate and the host's keys")
	return f
}

// AutocompleteFlags completes the command's flags.
func (c *SSHCertCommand) AutocompleteFlags() complete.Flags {
	return command.MergeAutocompleteFlags(c.apiCommand.AutocompleteFlags(),
		complete.Flags{"--identity": complete.PredictFiles("*.pub"), "--dir": complete.PredictDirs("*")})
}

// hostIDRE is a host's id, which becomes part of a file's name.
var hostIDRE = regexp.MustCompile(`^[a-z0-9]{1,64}$`)

// directFiles are where what a direct login needs is kept.
type directFiles struct{ cert, knownHosts string }

func directFilesIn(dir, hostID, login string) directFiles {
	return directFiles{cert: filepath.Join(dir, hostID+"-"+login+"-cert.pub"), knownHosts: filepath.Join(dir, hostID+".known_hosts")}
}

// directAlias is what a host's keys are kept under, which no other entry of
// the user's names.
func directAlias(hostID string) string { return "tidepool-host-" + hostID }

// Run runs the command.
func (c *SSHCertCommand) Run(args []string) int {
	return command.Execute(c, args, func(arguments map[string]command.Argument) error {
		host, login := arguments["host"].StringValue(), arguments["login"].StringValue()
		if !permissions.ValidLogin(login) {
			return command.NewUserError(fmt.Sprintf("%q isn't a login", login), "")
		}
		dir, err := homePath(c.dir)
		if err != nil {
			return err
		}
		if c.identity == "" {
			if c.identity, err = c.registeredKey(); err != nil {
				return err
			}
		}
		if c.identity, err = homePath(c.identity); err != nil {
			return err
		}
		pub, err := c.readPublicKey(c.identity)
		if err != nil {
			return err
		}
		if c.clock == nil {
			c.clock = clock.New()
		}
		// An id asks the server for nothing but the certificate.
		id := host
		if !hostIDRE.MatchString(host) || len(host) != 26 {
			h, err := c.findHost(host)
			if err != nil {
				return err
			}
			id = h.Id
		}
		if !hostIDRE.MatchString(id) {
			return command.NewUserError(fmt.Sprintf("the server gave the host the id %q, which can't be one", id), "")
		}
		files := directFilesIn(dir, id, login)
		old := readCert(files, pub.Line)
		now := c.clock.Now()
		usable := old != nil && certTime(old.ValidBefore).After(now)
		if usable && certAge(files.cert, now) < certReuse {
			return c.wrote(files, old)
		}
		ctx := c.commandContext()
		if usable {
			wait, cancel := context.WithTimeout(ctx, cmp.Or(c.wait, certWait))
			defer cancel()
			ctx = wait
		}
		var out gen.HostDirectCertificate
		err = c.callContext(ctx, http.MethodPost, "/api/hosts/"+url.PathEscape(id)+"/direct-certificates",
			gen.HostDirectCertificateRequest{Login: login, PublicKey: pub.Line}, &out)
		if err != nil {
			// Without the control server, or the host's tunnel to it, the last
			// one goes on working for as long as it is good.
			status, answered := errors.AsType[*apiStatus](err)
			refused := answered && status.Status < 500 && status.Status != http.StatusTooManyRequests && status.Code != "direct_waiting"
			if usable && !refused {
				_ = os.Chtimes(files.cert, now, now)
				c.Ui.Warn("using the certificate from before, which is good until " + certTime(old.ValidBefore).Local().Format(time.RFC1123) + ": " + err.Error())
				return nil
			}
			if refused {
				_ = os.Remove(files.cert)
			}
			return err
		}
		cert, err := parseCert(out.Certificate, pub.Line)
		if err != nil {
			return command.NewUserError("the server's certificate can't be used: "+err.Error(), "")
		}
		known, err := knownHosts(id, out.HostKeys)
		if err != nil {
			return err
		}
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return fmt.Errorf("writing the certificate: %w", err)
		}
		if err := errors.Join(replaceFile(files.knownHosts, known), replaceFile(files.cert, out.Certificate+"\n")); err != nil {
			return err
		}
		return c.wrote(files, cert)
	})
}

// wrote says where the certificate is.
func (c *SSHCertCommand) wrote(f directFiles, cert *ssh.Certificate) error {
	until := certTime(cert.ValidBefore).UTC()
	if c.IsJSON() {
		return c.OutputJSON(map[string]any{"certificate_file": f.cert, "known_hosts_file": f.knownHosts, "expires_at": until.Format(time.RFC3339)})
	}
	c.Ui.Output(fmt.Sprintf("The certificate is in %s, good until %s, for terminals, commands and file transfers. Ports can't be forwarded with it.", f.cert, until.Format(time.RFC3339)))
	return nil
}

func certTime(at uint64) time.Time { return time.Unix(int64(at), 0) } //nolint:gosec // a certificate's time, compared only

// certAge is how long ago the certificate was written.
func certAge(path string, now time.Time) time.Duration {
	info, err := os.Stat(path)
	if err != nil || info.ModTime().After(now) {
		return certReuse
	}
	return now.Sub(info.ModTime())
}

// readCert is the certificate that was written before for the key, nil for
// none.
func readCert(f directFiles, key string) *ssh.Certificate {
	if _, err := os.Stat(f.knownHosts); err != nil {
		return nil
	}
	b, err := os.ReadFile(f.cert) //nolint:gosec // G304: the user's own folder
	if err != nil {
		return nil
	}
	cert, err := parseCert(string(b), key)
	if err != nil {
		return nil
	}
	return cert
}

// parseCert reads a certificate for the key.
func parseCert(text, key string) (*ssh.Certificate, error) {
	if strings.ContainsAny(strings.TrimSpace(text), "\r\n") {
		return nil, errors.New("it has more than a line")
	}
	parsed, _, _, _, err := ssh.ParseAuthorizedKey([]byte(text))
	if err != nil {
		return nil, err
	}
	cert, ok := parsed.(*ssh.Certificate)
	if !ok {
		return nil, errors.New("it isn't a certificate")
	}
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(key))
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(cert.Key.Marshal(), pub.Marshal()) {
		return nil, errors.New("it is for another key")
	}
	return cert, nil
}

// knownHosts is a known_hosts file with the host's keys.
func knownHosts(hostID string, keys []string) (string, error) {
	var b strings.Builder
	for _, k := range keys {
		pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(k))
		if err != nil {
			return "", command.NewUserError("the server gave a host key that isn't one: "+err.Error(), "")
		}
		// Written again from the key, so nothing beside it gets in.
		b.WriteString(directAlias(hostID) + " " + string(ssh.MarshalAuthorizedKey(pub)))
	}
	if b.Len() == 0 {
		return "", command.NewUserError("the server gave no host key, so the host couldn't be told from another", "")
	}
	return b.String(), nil
}

// keyNames are the files ssh tries by itself, in its order.
var keyNames = []string{"id_rsa", "id_ecdsa", "id_ecdsa_sk", "id_ed25519", "id_ed25519_sk"}

// registeredKey is the first public key in ~/.ssh that the user registered.
func (c *apiCommand) registeredKey() (string, error) {
	keys, err := c.sshKeys()
	if err != nil {
		return "", err
	}
	dir, err := homePath("~/.ssh")
	if err != nil {
		return "", err
	}
	var files []string
	for _, n := range keyNames {
		files = append(files, filepath.Join(dir, n+".pub"))
	}
	more, _ := filepath.Glob(filepath.Join(dir, "*.pub"))
	for _, f := range append(files, more...) {
		b, err := os.ReadFile(f) //nolint:gosec // G304: the user's own folder
		if err != nil {
			continue
		}
		pub, _, _, _, err := ssh.ParseAuthorizedKey(b)
		if err != nil {
			continue
		}
		for _, k := range keys {
			if k.Fingerprint == ssh.FingerprintSHA256(pub) {
				return f, nil
			}
		}
	}
	return "", command.NewUserError("none of the public keys in ~/.ssh is one you registered", "Add one with `tidepool ssh-keys add`, or name another file.")
}

// homePath is path with a "~/" in it meaning the home directory.
func homePath(path string) (string, error) {
	rest, ok := strings.CutPrefix(path, "~/")
	if !ok {
		return filepath.Abs(path)
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("finding the home directory: %w", err)
	}
	return filepath.Join(home, rest), nil
}

// replaceFile writes text to the file at path, replacing it whole, readable
// only by the user.
func replaceFile(path, text string) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tidepool-ssh-*")
	if err != nil {
		return fmt.Errorf("writing %s: %w", path, err)
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	_, err = tmp.WriteString(text)
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp.Name(), path)
	}
	if err != nil {
		return fmt.Errorf("writing %s: %w", path, err)
	}
	return nil
}
