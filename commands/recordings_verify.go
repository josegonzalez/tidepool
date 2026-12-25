package commands

import (
	"bytes"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/josegonzalez/cli-skeleton/command"
	flag "github.com/spf13/pflag"
	"golang.org/x/crypto/ssh"

	"github.com/josegonzalez/tidepool/internal/api/gen"
)

// RecordingsVerifyCommand checks a recording's export bundle (PRD
// §7.30.3): every file matches the manifest, the manifest's signature
// is valid, and the key that signed it is the installation's.
type RecordingsVerifyCommand struct {
	apiCommand
	key string
}

// Name returns the command's name.
func (c *RecordingsVerifyCommand) Name() string { return "recordings verify" }

// Synopsis returns a one-line description of the command.
func (c *RecordingsVerifyCommand) Synopsis() string {
	return "Check that a recording's export bundle is complete, unchanged and signed by the installation"
}

// Help returns the command's help text.
func (c *RecordingsVerifyCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *RecordingsVerifyCommand) Examples() []command.Example {
	return []command.Example{
		{Description: "Verify a bundle against the key the configured server publishes",
			Command: fmt.Sprintf("%s %s r5kq2m3n4p.tidepool-export.tar.gz", c.AppName(), c.Name())},
		{Description: "Verify a bundle offline, against a saved copy of the installation's key",
			Command: fmt.Sprintf("%s %s r5kq2m3n4p.tidepool-export.tar.gz --signer tidepool.pub", c.AppName(), c.Name())},
	}
}

// Arguments returns the command's positional arguments.
func (c *RecordingsVerifyCommand) Arguments() []command.Argument {
	return []command.Argument{{Name: "bundle", Description: "the bundle file", Optional: false, Type: command.ArgumentString}}
}

// FlagSet returns the command's flags.
func (c *RecordingsVerifyCommand) FlagSet() *flag.FlagSet {
	f := c.flagSet(c.Name(), false)
	f.StringVar(&c.key, "signer", "", "the installation's public key, or a file holding it (an authorized_keys, allowed_signers or "+
		"known_hosts line); the configured server's when left out")
	return f
}

// parseTrusted reads a public key from an authorized_keys,
// allowed_signers or known_hosts line, or from a file of one.
func parseTrusted(value string) (ssh.PublicKey, error) {
	data := []byte(value)
	if b, err := os.ReadFile(filepath.Clean(value)); err == nil {
		data = b
	}
	for line := range strings.SplitSeq(string(data), "\n") {
		fields := strings.Fields(line)
		for i := range fields {
			if pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(strings.Join(fields[i:], " "))); err == nil {
				return pub, nil
			}
		}
	}
	return nil, command.NewUserError("--signer holds no SSH public key", "Pass the key as GET /api/recordings/export-key gives it.")
}

// Run runs the command.
func (c *RecordingsVerifyCommand) Run(args []string) int {
	return command.Execute(c, args, func(arguments map[string]command.Argument) error {
		path := arguments["bundle"].StringValue()
		v, err := verifyFile(path)
		if err != nil {
			return err
		}
		var trusted ssh.PublicKey
		trustedBy := "--signer"
		if c.key != "" {
			if trusted, err = parseTrusted(c.key); err != nil {
				return err
			}
		} else {
			var key gen.RecordingSigningKey
			if err := c.call(http.MethodGet, "/api/recordings/export-key", nil, &key); err != nil {
				return err
			}
			if trusted, err = parseTrusted(key.PublicKey); err != nil {
				return command.NewUserError("the server's export key can't be read", "Check --server names a Tidepool server.")
			}
			base, _ := c.baseURL()
			trustedBy = base
		}
		if !bytes.Equal(trusted.Marshal(), v.Key.Marshal()) {
			return command.NewUserError(fmt.Sprintf("%s is intact but signed by %s, not the installation's key %s", path,
				ssh.FingerprintSHA256(v.Key), ssh.FingerprintSHA256(trusted)),
				"Check the bundle came from this installation, and that --signer or --server names it.")
		}
		if c.IsJSON() {
			return c.OutputJSON(verifiedJSON(v, path, trustedBy))
		}
		m := v.Manifest
		c.Success(fmt.Sprintf("%s is valid: recording %s of session %s, exported %s, signed by %s (trusted by %s)", path,
			m.RecordingID, m.SessionID, m.CreatedAt.UTC().Format("2006-01-02T15:04:05Z"), ssh.FingerprintSHA256(v.Key), trustedBy))
		if !c.IsQuiet() {
			for _, f := range m.Files {
				c.Ui.Info(fmt.Sprintf("  %s  %q  %d bytes", f.SHA256, f.Name, f.Size))
			}
		}
		return nil
	})
}
