package commands

import (
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"

	"github.com/josegonzalez/cli-skeleton/command"
	flag "github.com/spf13/pflag"
	"golang.org/x/crypto/ssh"

	"github.com/josegonzalez/tidepool/internal/recording/bundle"
)

// bundleType is the media type of a recording's export bundle.
const bundleType = "application/gzip"

// RecordingsExportCommand downloads a recording's signed export bundle
// (PRD §7.30.3).
type RecordingsExportCommand struct {
	apiCommand
	output string
}

// Name returns the command's name.
func (c *RecordingsExportCommand) Name() string { return "recordings export" }

// Synopsis returns a one-line description of the command.
func (c *RecordingsExportCommand) Synopsis() string {
	return "Download a recording's signed export bundle, for audits"
}

// Help returns the command's help text.
func (c *RecordingsExportCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *RecordingsExportCommand) Examples() []command.Example {
	return []command.Example{
		{Description: "Download a recording's bundle to <id>.tidepool-export.tar.gz",
			Command: fmt.Sprintf("%s %s r5kq2m3n4p", c.AppName(), c.Name())},
		{Description: "Download it to a file of your choice",
			Command: fmt.Sprintf("%s %s r5kq2m3n4p -o case-4411.tar.gz", c.AppName(), c.Name())},
	}
}

// Arguments returns the command's positional arguments.
func (c *RecordingsExportCommand) Arguments() []command.Argument {
	return []command.Argument{recordingArgument}
}

// FlagSet returns the command's flags.
func (c *RecordingsExportCommand) FlagSet() *flag.FlagSet {
	f := c.flagSet(c.Name(), false)
	f.StringVarP(&c.output, "output", "o", "", "the file to write; <recording id>.tidepool-export.tar.gz when left out")
	return f
}

// Run runs the command.
func (c *RecordingsExportCommand) Run(args []string) int {
	return command.Execute(c, args, func(arguments map[string]command.Argument) error {
		id := arguments["recording"].StringValue()
		path := c.output
		if path == "" {
			path = filepath.Base(id) + ".tidepool-export.tar.gz"
		}
		resp, err := c.send(c.commandContext(), http.MethodGet, "/api/recordings/"+url.PathEscape(id)+"/export", nil, bundleType)
		if err != nil {
			return err
		}
		defer func() { _ = resp.Body.Close() }()
		f, err := os.OpenFile(filepath.Clean(path), os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
		if err != nil {
			return command.NewUserError("can't write the bundle: "+err.Error(), "")
		}
		_, err = io.Copy(f, resp.Body)
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			return unreadable(err)
		}
		// Check what arrived, so a bundle cut short is reported now.
		v, err := verifyFile(path)
		if err != nil {
			return err
		}
		if c.IsJSON() {
			return c.OutputJSON(verifiedJSON(v, path, ""))
		}
		c.Success(fmt.Sprintf("Wrote recording %s's bundle to %s, signed by %s", id, path, ssh.FingerprintSHA256(v.Key)))
		return nil
	})
}

// verifyFile verifies the bundle in the file, without checking who
// signed it.
func verifyFile(path string) (bundle.Verified, error) {
	f, err := os.Open(filepath.Clean(path))
	if err != nil {
		return bundle.Verified{}, command.NewUserError("can't read the bundle: "+err.Error(), "")
	}
	defer func() { _ = f.Close() }()
	v, err := bundle.Verify(f)
	if err != nil {
		return v, command.NewUserError(path+" isn't a valid bundle: "+err.Error(),
			"Download it again; a bundle that was changed or cut short doesn't verify.")
	}
	return v, nil
}

// verifiedResult is a verified bundle as --json prints it.
type verifiedResult struct {
	File         string        `json:"file"`
	Valid        bool          `json:"valid"`
	RecordingID  string        `json:"recording_id"`
	SessionID    string        `json:"session_id"`
	CreatedAt    string        `json:"created_at"`
	Installation string        `json:"installation,omitempty"`
	Signer       bundle.Signer `json:"signer"`
	TrustedBy    string        `json:"trusted_by,omitempty"`
	Files        []bundle.File `json:"files"`
}

func verifiedJSON(v bundle.Verified, path, trustedBy string) verifiedResult {
	m := v.Manifest
	return verifiedResult{File: path, Valid: true, RecordingID: m.RecordingID, SessionID: m.SessionID,
		CreatedAt: m.CreatedAt.UTC().Format("2006-01-02T15:04:05Z07:00"), Installation: m.Installation, Signer: m.Signer,
		TrustedBy: trustedBy, Files: m.Files}
}
