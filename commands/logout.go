package commands

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"slices"

	"github.com/josegonzalez/cli-skeleton/command"
	"github.com/posener/complete"
	flag "github.com/spf13/pflag"

	"github.com/josegonzalez/tidepool/internal/auth"
)

// LogoutCommand revokes the token `tidepool login` saved and forgets it
// (PRD §7.26.3).
type LogoutCommand struct {
	apiCommand

	all   bool
	local bool
}

// Name returns the command's name.
func (c *LogoutCommand) Name() string { return "logout" }

// Synopsis returns a one-line description of the command.
func (c *LogoutCommand) Synopsis() string { return "Revoke the saved token and forget it" }

// Help returns the command's help text.
func (c *LogoutCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *LogoutCommand) Examples() []command.Example {
	app := c.AppName()
	return []command.Example{
		{Description: "Sign out of the server last signed in to", Command: fmt.Sprintf("%s %s", app, c.Name())},
		{Description: "Sign out of every server", Command: fmt.Sprintf("%s %s --all", app, c.Name())},
		{Description: "Forget a token whose server is gone", Command: fmt.Sprintf("%s %s --server https://tidepool.example.com --local", app, c.Name())},
	}
}

// Arguments returns the command's positional arguments: none.
func (c *LogoutCommand) Arguments() []command.Argument { return []command.Argument{} }

// FlagSet returns the command's flags.
func (c *LogoutCommand) FlagSet() *flag.FlagSet {
	f := c.Meta.FlagSet(c.Name(), command.FlagSetClient)
	f.StringVar(&c.server, "server", "", "the control server's URL, such as https://tidepool.example.com; the last one signed in to by default")
	c.EnvFlag(f, "server")
	f.BoolVar(&c.all, "all", false, "sign out of every server")
	f.BoolVar(&c.local, "local", false, "only forget the token, without telling the server, where it stays valid")
	return f
}

// AutocompleteFlags completes the command's flags.
func (c *LogoutCommand) AutocompleteFlags() complete.Flags {
	return command.MergeAutocompleteFlags(
		c.Meta.AutocompleteFlags(command.FlagSetClient),
		complete.Flags{"--server": complete.PredictAnything, "--all": complete.PredictNothing, "--local": complete.PredictNothing},
	)
}

// Run runs the command.
func (c *LogoutCommand) Run(args []string) int {
	return command.Execute(c, args, func(map[string]command.Argument) error {
		if c.all && c.ValueSource("server") == "flag" {
			return command.NewUsageError("--all means every server; pass it or --server, not both")
		}
		return c.logout()
	})
}

// shown cleans text of the server's for the terminal.
func shown(s string) string { return auth.CleanText(s, 500) }

// reason is err's message alone, to put in a sentence.
func reason(err error) string {
	if ue, ok := errors.AsType[*command.UserError](err); ok {
		return ue.Message
	}
	return shown(err.Error())
}

// tidepoolStatus is isStatus for an answer in the API's own form, which
// something in front of the server, such as a proxy, doesn't give.
func tidepoolStatus(err error, status int) bool {
	s, ok := errors.AsType[*apiStatus](err)
	return ok && s.Status == status && s.Code != ""
}

// deleteToken revokes a saved token on its server, with the token itself.
// A token the server doesn't know is as good as revoked.
func (c *apiCommand) deleteToken(ctx context.Context, server string, t savedToken) error {
	own := apiCommand{Meta: c.Meta, server: server, httpClient: c.httpClient, token: t.Token}
	resp, err := own.send(ctx, http.MethodDelete, "/api/me/tokens/"+url.PathEscape(t.TokenID), nil, "application/json")
	if err == nil {
		_ = resp.Body.Close()
		if resp.StatusCode == http.StatusNoContent {
			return nil
		}
		// Such as the sign-in page of a proxy in front.
		return command.NewUserError(fmt.Sprintf("the answer, %d %s, isn't a Tidepool server's", resp.StatusCode, http.StatusText(resp.StatusCode)), "")
	}
	if tidepoolStatus(err, http.StatusNotFound) {
		return nil
	}
	if ue, ok := errors.AsType[*command.UserError](err); ok {
		ue.Message = shown(ue.Message)
	}
	return err
}

// logout revokes the saved token of the server, or of every one with
// --all, and forgets it. A token the server couldn't be told about is
// kept, so it can be tried again.
func (c *LogoutCommand) logout() error {
	creds, err := c.readCredentials()
	if err != nil {
		return err
	}
	servers := slices.Sorted(maps.Keys(creds.Servers))
	if !c.all {
		base, err := c.baseURL()
		if err != nil {
			return err
		}
		servers = []string{serverKey(base)}
		if _, ok := creds.Servers[servers[0]]; !ok {
			return command.NewUserError("no token is saved for "+servers[0], "")
		}
	}
	if len(servers) == 0 {
		return command.NewUserError("no tokens are saved", "")
	}
	ctx := c.commandContext()
	failed := command.NewMultiError("some tokens weren't revoked and are still saved; --local forgets them anyway")
	for _, server := range servers {
		t := creds.Servers[server]
		done := "Revoked and forgot the token for " + server
		if c.local {
			done = fmt.Sprintf("Forgot the token for %s; it stays valid there until %s", server, t.ExpiresAt.UTC().Format("2006-01-02"))
		} else if err := c.deleteToken(ctx, server, t); tidepoolStatus(err, http.StatusUnauthorized) {
			// Expired, revoked, or waiting for a sign-in through the
			// auth proxy: say what the server says.
			c.Ui.Warn(fmt.Sprintf("%s refused the token (%s). If it is still on your Account page, revoke it there.", server, reason(err)))
			done = "Forgot the token for " + server
		} else if err != nil {
			failed.Append(fmt.Errorf("%s: %s", server, reason(err)))
			continue
		}
		if err := c.forget(context.WithoutCancel(ctx), server, t.TokenID); err != nil {
			return err
		}
		c.Success(done)
	}
	return failed.ErrorOrNil()
}

// forget drops the server's saved token, unless another has replaced it
// since. When the default goes and one server is left, that one is the
// default.
func (c *LogoutCommand) forget(ctx context.Context, server, tokenID string) error {
	return c.changeCredentials(ctx, func(creds *credentials) {
		if creds.Servers[server].TokenID != tokenID {
			return
		}
		delete(creds.Servers, server)
		if creds.Default != server {
			return
		}
		creds.Default = ""
		if len(creds.Servers) == 1 {
			for last := range creds.Servers {
				creds.Default = last
			}
		}
	})
}
