package commands

import (
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/josegonzalez/cli-skeleton/command"
	flag "github.com/spf13/pflag"

	"github.com/josegonzalez/tidepool/internal/api/gen"
)

// HostProfilesShowCommand shows a host profile and the settings in
// effect.
type HostProfilesShowCommand struct {
	apiCommand
	version int
}

// hostProfileArgument is a host profile named by its name or id.
var hostProfileArgument = command.Argument{Name: "profile", Description: "the host profile's name or id", Type: command.ArgumentString}

// hostProfilePath is the API path of the profile arg names, by name or
// id, which the API takes either way.
func hostProfilePath(arg string) string { return "/api/admin/host-profiles/" + url.PathEscape(arg) }

// Name returns the command's name.
func (c *HostProfilesShowCommand) Name() string { return "host-profiles show" }

// Synopsis returns a one-line description of the command.
func (c *HostProfilesShowCommand) Synopsis() string {
	return "Show a host profile and its settings (admins)"
}

// Help returns the command's help text.
func (c *HostProfilesShowCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *HostProfilesShowCommand) Examples() []command.Example {
	return []command.Example{
		{Description: "Show the web profile", Command: fmt.Sprintf("%s %s web", c.AppName(), c.Name())},
		{Description: "Show version 2 of the web profile", Command: fmt.Sprintf("%s %s web --version 2", c.AppName(), c.Name())},
	}
}

// Arguments returns the command's positional arguments.
func (c *HostProfilesShowCommand) Arguments() []command.Argument {
	return []command.Argument{hostProfileArgument}
}

// FlagSet returns the command's flags.
func (c *HostProfilesShowCommand) FlagSet() *flag.FlagSet {
	f := c.flagSet(c.Name(), false)
	f.IntVar(&c.version, "version", 0, "show this version instead of the current one")
	return f
}

// hostSettingsText is a profile's settings, with what direct_allowed means
// for the record.
func hostSettingsText(s gen.HostProfileSettings, set []string) string {
	out := valuesText(s, nil, set)
	if s.Enforcement != nil && *s.Enforcement == gen.HostProfileSpecEnforcementDirectAllowed {
		out += "\nWith direct_allowed, Tidepool doesn't record logins with the host's own keys and passwords. Users can also log in to the host's direct address with certificates from Tidepool: " + avoidable + "."
		var more []string
		if s.Recording != nil && *s.Recording == gen.HostProfileSpecRecordingOutputInput {
			more = append(more, "recording is output_input")
		}
		if s.StandingAccess != nil && !*s.StandingAccess {
			more = append(more, "standing_access is off")
		}
		if len(more) > 0 {
			out += "\nThis profile's " + strings.Join(more, " and ") + ". If you count on complete recordings, set enforcement to gateway_only."
		}
	}
	return out
}

// Run runs the command.
func (c *HostProfilesShowCommand) Run(args []string) int {
	return command.Execute(c, args, func(arguments map[string]command.Argument) error {
		path := hostProfilePath(arguments["profile"].StringValue())
		var p gen.HostProfile
		if err := c.call(http.MethodGet, path, nil, &p); err != nil {
			return err
		}
		if c.version > 0 {
			var v gen.HostProfileVersion
			if err := c.call(http.MethodGet, path+"/versions/"+strconv.Itoa(c.version), nil, &v); err != nil {
				return err
			}
			if c.IsJSON() {
				return c.OutputJSON(v)
			}
			c.Ui.Output(printable(fmt.Sprintf("Profile:      %s (%s)\nVersion:      %d\nPublished:    %s by %s\nProblems:     %s\nSettings (* set by this version):\n%s",
				p.Name, p.Id, v.Version, v.PublishedAt.UTC().Format("2006-01-02T15:04:05Z"), publisher(v.PublishedBy, v.PublishedByName),
				listOrNone(v.Problems), hostSettingsText(v.Settings, specKeysOf(v.Spec)))))
			return nil
		}
		if c.IsJSON() {
			return c.OutputJSON(p)
		}
		c.Ui.Output(printable(fmt.Sprintf("ID:           %s\nName:         %s\nVersion:      %d\nHosts:        %d\nPublished:    %s by %s\nProblems:     %s\nSettings (* set by the profile, the others inherit from host_defaults):\n%s",
			p.Id, p.Name, p.Version, p.Hosts, p.PublishedAt.UTC().Format("2006-01-02T15:04:05Z"), publisher(p.PublishedBy, p.PublishedByName),
			listOrNone(p.Problems), hostSettingsText(p.Settings, p.Overridden))))
		return nil
	})
}
