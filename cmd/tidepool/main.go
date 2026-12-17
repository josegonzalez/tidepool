// Command tidepool runs the Tidepool control server, the agent and the CLI.
package main

import (
	"context"
	"os"

	"github.com/josegonzalez/cli-skeleton/command"
	"github.com/josegonzalez/tidepool/commands"
	"github.com/josegonzalez/tidepool/internal/buildinfo"
)

// AppName is the name of the binary.
var AppName = "tidepool"

// Version is set at build time with -ldflags "-X main.Version=...". When it
// is not, buildinfo.Version falls back to the module version or "dev".
var Version string

func main() {
	os.Exit(command.Main(context.Background(), AppName, buildinfo.Version(Version), os.Args[1:], commands.Commands,
		command.WithDescription("Manage ephemeral development servers and audited SSH access."),
		command.WithSupportURL("https://github.com/josegonzalez/tidepool/issues"),
		command.WithIssueURL("https://github.com/josegonzalez/tidepool/issues/new"),
	))
}
