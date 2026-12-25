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
)

// JobsDownloadCommand downloads a job's artifacts (PRD §7.31).
type JobsDownloadCommand struct {
	apiCommand
	output string
}

// Name returns the command's name.
func (c *JobsDownloadCommand) Name() string { return "jobs download" }

// Synopsis returns a one-line description of the command.
func (c *JobsDownloadCommand) Synopsis() string {
	return "Download a job's artifacts as a .tar.gz file"
}

// Help returns the command's help text.
func (c *JobsDownloadCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *JobsDownloadCommand) Examples() []command.Example {
	return []command.Example{
		{Description: "Download a job's artifacts to job-<id>-artifacts.tar.gz",
			Command: fmt.Sprintf("%s %s 4f1cq2m3n4p5", c.AppName(), c.Name())},
		{Description: "Unpack a job's artifacts here",
			Command: fmt.Sprintf("%s %s 4f1cq2m3n4p5 -o - | tar -xzf -", c.AppName(), c.Name())},
	}
}

// Arguments returns the command's positional arguments.
func (c *JobsDownloadCommand) Arguments() []command.Argument { return []command.Argument{jobArgument} }

// FlagSet returns the command's flags.
func (c *JobsDownloadCommand) FlagSet() *flag.FlagSet {
	f := c.flagSet(c.Name(), false)
	f.StringVarP(&c.output, "output", "o", "", "the file to write, or - for stdout; job-<job id>-artifacts.tar.gz when left out")
	return f
}

// Run runs the command.
func (c *JobsDownloadCommand) Run(args []string) int {
	return command.Execute(c, args, func(arguments map[string]command.Argument) error {
		id := arguments["job"].StringValue()
		resp, err := c.send(c.commandContext(), http.MethodGet, "/api/jobs/"+url.PathEscape(id)+"/artifacts", nil, bundleType)
		if err != nil {
			return err
		}
		defer func() { _ = resp.Body.Close() }()
		if c.output == "-" {
			if _, err := io.Copy(os.Stdout, resp.Body); err != nil {
				return unreadable(err)
			}
			return nil
		}
		path := c.output
		if path == "" {
			path = "job-" + filepath.Base(id) + "-artifacts.tar.gz"
		}
		f, err := os.OpenFile(filepath.Clean(path), os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
		if err != nil {
			return command.NewUserError("can't write the artifacts: "+err.Error(), "")
		}
		n, err := io.Copy(f, resp.Body)
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			return unreadable(err)
		}
		c.Success(fmt.Sprintf("Wrote the artifacts of job %s to %s (%d bytes)", id, path, n))
		return nil
	})
}
