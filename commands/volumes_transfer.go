package commands

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/josegonzalez/cli-skeleton/command"
	flag "github.com/spf13/pflag"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/config"
)

// VolumesTransferCommand gives a disabled user's volumes, volume
// snapshots and sync home to another user (PRD §7.26.2).
type VolumesTransferCommand struct {
	apiCommand
	overrideQuota bool
}

// Name returns the command's name.
func (c *VolumesTransferCommand) Name() string { return "volumes transfer" }

// Synopsis returns a one-line description of the command.
func (c *VolumesTransferCommand) Synopsis() string {
	return "Give a disabled user's volumes, snapshots and sync home to another user (admins)"
}

// Help returns the command's help text.
func (c *VolumesTransferCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *VolumesTransferCommand) Examples() []command.Example {
	return []command.Example{
		{Description: "Give vera's volumes to sam", Command: fmt.Sprintf("%s %s vera sam", c.AppName(), c.Name())},
		{Description: "Even past sam's storage quota", Command: fmt.Sprintf("%s %s vera sam --override-quota", c.AppName(), c.Name())},
	}
}

// Arguments returns the command's positional arguments.
func (c *VolumesTransferCommand) Arguments() []command.Argument {
	return []command.Argument{userArgument,
		{Name: "to", Description: "the username or id of the enabled user who gets them", Type: command.ArgumentString}}
}

// FlagSet returns the command's flags.
func (c *VolumesTransferCommand) FlagSet() *flag.FlagSet {
	f := c.flagSet(c.Name(), false)
	f.BoolVar(&c.overrideQuota, "override-quota", false, "transfer even past the target's storage quota (audited)")
	return f
}

// Run runs the command.
func (c *VolumesTransferCommand) Run(args []string) int {
	return command.Execute(c, args, func(arguments map[string]command.Argument) error {
		user, to := arguments["user"].StringValue(), arguments["to"].StringValue()
		fromID, err := c.resolveUser(user)
		if err != nil {
			return err
		}
		toID, err := c.resolveUser(to)
		if err != nil {
			return err
		}
		body := gen.VolumeTransferRequest{To: toID}
		if c.overrideQuota {
			body.OverrideQuota = &c.overrideQuota
		}
		var out gen.VolumeTransfer
		if err := c.call(http.MethodPost, "/api/users/"+url.PathEscape(fromID)+"/volumes/transfer", body, &out); err != nil {
			return err
		}
		if c.IsJSON() {
			return c.OutputJSON(out)
		}
		c.Success(fmt.Sprintf("Transferred %s from %s to %s%s", transferText(out), user, to, quotaOverrideText(out)))
		return nil
	})
}

// transferText says what a transfer moved.
func transferText(out gen.VolumeTransfer) string {
	var parts []string
	if out.Volumes > 0 {
		parts = append(parts, fmt.Sprintf("%d volume(s)", out.Volumes))
	}
	if out.Snapshots > 0 {
		parts = append(parts, fmt.Sprintf("%d snapshot(s)", out.Snapshots))
	}
	if out.SyncHome {
		parts = append(parts, "the sync home and its snapshots (moving in a job)")
	}
	return strings.Join(parts, ", ") + " (" + config.FormatSize(out.StorageBytes) + ")"
}

// quotaOverrideText says the override went past a quota, or is "".
func quotaOverrideText(out gen.VolumeTransfer) string {
	if out.QuotaOverride == nil {
		return ""
	}
	return "; past the storage quota: " + *out.QuotaOverride
}
