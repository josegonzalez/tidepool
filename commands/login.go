package commands

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"time"

	"github.com/josegonzalez/cli-skeleton/command"
	"github.com/posener/complete"
	flag "github.com/spf13/pflag"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/clock"
)

// LoginCommand signs the CLI in to a server through a browser and saves
// the API token it gets (PRD §7.26.3).
type LoginCommand struct {
	apiCommand

	device bool
	scope  string

	// clock is the system clock when nil.
	clock clock.Clock
}

// Name returns the command's name.
func (c *LoginCommand) Name() string { return "login" }

// Synopsis returns a one-line description of the command.
func (c *LoginCommand) Synopsis() string {
	return "Sign in to a server through a browser"
}

// Help returns the command's help text.
func (c *LoginCommand) Help() string { return command.CommandHelp(c) }

// Examples returns example invocations.
func (c *LoginCommand) Examples() []command.Example {
	app := c.AppName()
	return []command.Example{
		{Description: "Sign in through this machine's browser", Command: fmt.Sprintf("%s %s --server https://tidepool.example.com", app, c.Name())},
		{Description: "Sign in with a code typed in a browser on another machine", Command: fmt.Sprintf("%s %s --server https://tidepool.example.com --device", app, c.Name())},
	}
}

// Arguments returns the command's positional arguments: none.
func (c *LoginCommand) Arguments() []command.Argument { return []command.Argument{} }

// FlagSet returns the command's flags.
func (c *LoginCommand) FlagSet() *flag.FlagSet {
	f := c.Meta.FlagSet(c.Name(), command.FlagSetClient)
	f.StringVar(&c.server, "server", "", "the control server's URL, such as https://tidepool.example.com; the last one signed in to by default")
	c.EnvFlag(f, "server")
	f.BoolVar(&c.device, "device", false, "show a code to type in a browser on any machine, instead of opening one here")
	f.StringVar(&c.scope, "scope", auth.ScopeVMControl, "the widest scope to ask for: read, vm_control or admin (not with --device)")
	return f
}

// AutocompleteFlags completes the command's flags.
func (c *LoginCommand) AutocompleteFlags() complete.Flags {
	return command.MergeAutocompleteFlags(
		c.Meta.AutocompleteFlags(command.FlagSetClient),
		complete.Flags{
			"--server": complete.PredictAnything,
			"--device": complete.PredictNothing,
			"--scope":  complete.PredictSet(auth.ScopeRead, auth.ScopeVMControl, auth.ScopeAdmin),
		},
	)
}

// Run runs the command.
func (c *LoginCommand) Run(args []string) int {
	return command.Execute(c, args, func(map[string]command.Argument) error {
		if err := c.checkFlags(); err != nil {
			return err
		}
		if c.clock == nil {
			c.clock = clock.New()
		}
		return c.signIn()
	})
}

// checkFlags refuses a scope that isn't one, and admin with a code.
func (c *LoginCommand) checkFlags() error {
	switch {
	case !auth.ValidScope(c.scope):
		return command.NewUsageError("--scope must be read, vm_control or admin")
	case c.device && c.scope == auth.ScopeAdmin:
		return command.NewUsageError("--device can't ask for the admin scope")
	}
	return nil
}

// cliTokenRE matches an API token, and the others the ids and codes the
// server answers, which are put in a URL and shown.
var (
	cliTokenRE  = regexp.MustCompile(`^tp_[0-9a-f]{48}$`)
	cliIDRE     = regexp.MustCompile(`^[A-Za-z0-9]{1,64}$`)
	userCodeRE  = regexp.MustCompile(`^[A-Z]{4}-[A-Z]{4}$`)
	checkCodeRE = regexp.MustCompile(`^[A-Z]{4}$`)
)

// randomSecret returns 32 random bytes, base64url.
func randomSecret() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// ask is call without a token, for requests made before there is one. The
// server isn't trusted yet, so its message is cleaned.
func (c *LoginCommand) ask(ctx context.Context, path string, in, out any) error {
	anonymous := apiCommand{Meta: c.Meta, server: c.server, httpClient: c.httpClient, anonymous: true}
	err := anonymous.callContext(ctx, http.MethodPost, path, in, out)
	if ue, ok := errors.AsType[*command.UserError](err); ok {
		ue.Message = shown(ue.Message)
	}
	return err
}

// signIn gets a token through the browser and saves it as the server's.
func (c *LoginCommand) signIn() error {
	if c.IsNoInput() {
		return command.NewUserError("signing in takes a person at a browser", "Without one, make a token on your Account page and name its file with TIDEPOOL_TOKEN_FILE.")
	}
	base, err := c.baseURL()
	if err != nil {
		return err
	}
	var browser [][]string
	if !c.device {
		browser = browserCommands(runtime.GOOS, os.Getenv, exec.LookPath)
	}
	if browser == nil && c.scope == auth.ScopeAdmin {
		return command.NewUserError("the admin scope takes a browser on this machine",
			"Make an admin token on your Account page and name its file with TIDEPOOL_TOKEN_FILE, or ask for a narrower --scope.")
	}
	ctx := c.commandContext()
	// Save what is already saved, so that a token that couldn't be saved
	// is found out before anyone is asked to approve it.
	if err := c.changeCredentials(ctx, func(*credentials) {}); err != nil {
		return err
	}
	var got gen.CLILoginToken
	if browser == nil {
		got, err = c.withCode(ctx, base)
	} else {
		got, err = c.withBrowser(ctx, base, browser)
	}
	if err != nil {
		return err
	}
	if ctx.Err() != nil {
		// Interrupted as the token came: take it back.
		c.discard(context.WithoutCancel(ctx), serverKey(base), got)
		return ctx.Err()
	}
	return c.save(context.WithoutCancel(ctx), serverKey(base), got)
}

// discard revokes a new token that isn't kept, since nothing else holds
// it, and warns when it can't.
func (c *LoginCommand) discard(ctx context.Context, server string, got gen.CLILoginToken) {
	if err := c.deleteToken(ctx, server, savedToken{Token: got.Value, TokenID: got.Token.Id}); err != nil {
		c.Ui.Warn(fmt.Sprintf("The new token isn't used, but couldn't be revoked (%s). Revoke %q on the Account page of %s.",
			reason(err), shown(got.Token.Name), shown(got.Username)))
	}
}

// confirmUser asks before the server's saved token becomes another
// user's: someone else who can read the approval page's link could have
// approved it as themselves, to get what the user does next into their
// own account.
func (c *LoginCommand) confirmUser(server, username string) error {
	creds, err := c.readCredentials()
	if err != nil {
		return err
	}
	old := creds.Servers[server]
	if old.TokenID == "" || old.Username == username {
		return nil
	}
	yes, err := c.Confirm(fmt.Sprintf("The sign-in was approved by %s, and you are signed in to %s as %s. Sign in as %s instead?",
		shown(username), server, shown(old.Username), shown(username)))
	if err == nil && !yes {
		err = command.NewUserError("the sign-in was approved by another user, so nothing was changed", "")
	}
	return err
}

// save saves the new token as the server's and the server as the
// default, then revokes the token it replaces. A token that can't be
// saved is revoked, since nothing else holds it.
func (c *LoginCommand) save(ctx context.Context, server string, got gen.CLILoginToken) error {
	next := savedToken{Token: got.Value, TokenID: got.Token.Id, Username: got.Username, Scope: string(got.Token.Scope), ExpiresAt: got.Token.ExpiresAt}
	if err := c.confirmUser(server, got.Username); err != nil {
		c.discard(ctx, server, got)
		return err
	}
	var old savedToken
	err := c.changeCredentials(ctx, func(creds *credentials) {
		old = creds.Servers[server]
		creds.Servers[server], creds.Default = next, server
	})
	if err != nil {
		c.discard(ctx, server, got)
		return err
	}
	if old.TokenID != "" && old.TokenID != next.TokenID {
		if err := c.deleteToken(ctx, server, old); err != nil {
			c.Ui.Warn(fmt.Sprintf("The token this one replaces couldn't be revoked (%s). If it is still there, revoke it on your Account page.", reason(err)))
		}
	}
	c.Success(fmt.Sprintf("Signed in to %s as %s, with the %s scope until %s", server, shown(next.Username), shown(next.Scope),
		next.ExpiresAt.UTC().Format("2006-01-02")))
	if other, set := os.LookupEnv("TIDEPOOL_SERVER"); set && serverKey(other) != server {
		if other != "" {
			other = serverKey(other)
		}
		c.Ui.Warn(fmt.Sprintf("TIDEPOOL_SERVER is %q, so other commands don't use this server. Unset it, or pass --server %s.", shown(other), server))
	}
	if _, set := os.LookupEnv("TIDEPOOL_TOKEN_FILE"); set {
		c.Ui.Warn("TIDEPOOL_TOKEN_FILE is set, and its token is used instead of this one, only with --server or TIDEPOOL_SERVER. Unset it to use this one.")
	}
	return nil
}

// start registers a request with the server and returns it, with the
// verifier that collects its token.
func (c *LoginCommand) start(ctx context.Context, body gen.CLILoginStart) (gen.CLILogin, string, error) {
	verifier := randomSecret()
	sum := sha256.Sum256([]byte(verifier))
	host, _ := os.Hostname()
	body.Client, body.Scope = auth.CleanText(host, 64), gen.TokenScope(c.scope)
	body.CodeChallenge = base64.RawURLEncoding.EncodeToString(sum[:])
	var req gen.CLILogin
	if err := c.ask(ctx, "/api/cli-login", body, &req); err != nil {
		if isStatus(err, http.StatusNotFound) || isStatus(err, http.StatusUnauthorized) {
			return req, "", command.NewUserError("the server doesn't take tidepool login", "Update the server, or, behind an auth proxy, let /api/cli-login through it.")
		}
		return req, "", err
	}
	if !cliIDRE.MatchString(req.Id) || req.ExpiresIn <= 0 || (body.Device && !userCodeRE.MatchString(stringValue(req.UserCode))) ||
		(!body.Device && !checkCodeRE.MatchString(stringValue(req.CheckCode))) {
		return req, "", command.NewUserError("the server's response isn't valid", "Check --server names a Tidepool server.")
	}
	return req, verifier, nil
}

// collect asks for the request's token. ready is false while the user
// hasn't decided. An interrupt doesn't cut it off, since the server may
// have made the token by then.
func (c *LoginCommand) collect(ctx context.Context, id string, body gen.CLILoginCollect) (got gen.CLILoginToken, ready bool, err error) {
	if err := c.ask(context.WithoutCancel(ctx), "/api/cli-login/"+id+"/token", body, &got); err != nil {
		return got, false, err
	}
	if got.Value == "" {
		return got, false, nil
	}
	if !cliTokenRE.MatchString(got.Value) || got.Token.Id == "" {
		return got, false, command.NewUserError("the server's response isn't valid", "Check --server names a Tidepool server.")
	}
	return got, true, nil
}

// errLoginDenied is what the user's refusal ends the command with.
var errLoginDenied = command.NewUserError("the sign-in was denied in the browser", "")

// notApproved is the error of a sign-in to server that nobody approved.
func notApproved(problem, server string) error {
	return command.NewUserError(problem, "Run "+loginAgain(server)+" again.")
}

// cancelWait is how long an interrupted command takes at most to tell
// the server.
const cancelWait = 2 * time.Second

// cancel withdraws the request id when ctx was interrupted, so it
// doesn't count against the machine's address until it expires. It is
// best effort: the server forgets the request by itself.
func (c *LoginCommand) cancel(ctx context.Context, id, verifier string) {
	if ctx.Err() == nil {
		return
	}
	ctx, stop := context.WithTimeout(context.WithoutCancel(ctx), cancelWait)
	defer stop()
	_ = c.ask(ctx, "/api/cli-login/"+id+"/cancel", gen.CLILoginCancel{CodeVerifier: verifier}, nil)
}

// withBrowser signs in through a browser on this machine, which comes
// back to a listener on 127.0.0.1.
func (c *LoginCommand) withBrowser(ctx context.Context, base string, browser [][]string) (gen.CLILoginToken, error) {
	state := randomSecret()
	cb, err := listenCallback(ctx, state)
	if err != nil {
		return gen.CLILoginToken{}, command.NewUserError("can't listen on 127.0.0.1 for the browser: "+err.Error(), "Use --device instead.")
	}
	defer cb.close()
	req, verifier, err := c.start(ctx, gen.CLILoginStart{Port: &cb.port, State: &state})
	if err != nil {
		return gen.CLILoginToken{}, err
	}
	defer c.cancel(ctx, req.Id, verifier)
	page := base + auth.CLILoginPage + "/" + req.Id
	c.Ui.Output("Approve the sign-in in your browser. If it doesn't open, go to:\n\n  " + page + "\n\nThe page must show this check code:\n\n  " + stringValue(req.CheckCode) + "\n")
	c.Ui.Info("With a browser on another machine, stop this and use --device.")
	file, remove, err := redirectFile(page)
	if err == nil {
		defer remove()
		err = openBrowser(browser, file)
	}
	if err != nil {
		c.Ui.Warn("Can't open the browser: " + err.Error())
	}
	timeout := c.clock.NewTimer(time.Duration(min(req.ExpiresIn, 3600)) * time.Second)
	defer timeout.Stop()
	select {
	case <-ctx.Done():
		return gen.CLILoginToken{}, ctx.Err()
	case <-timeout.C():
		return gen.CLILoginToken{}, notApproved("nobody approved the sign-in in time", base)
	case res := <-cb.result:
		cb.close()
		if res.denied {
			return gen.CLILoginToken{}, errLoginDenied
		}
		got, ready, err := c.collect(ctx, req.Id, gen.CLILoginCollect{CodeVerifier: verifier, Code: &res.code})
		if err == nil && !ready {
			err = notApproved("the server says the sign-in isn't approved yet", base)
		}
		return got, err
	}
}

// withCode signs in with a code the user types in a browser anywhere,
// asking the server until they decide.
func (c *LoginCommand) withCode(ctx context.Context, base string) (gen.CLILoginToken, error) {
	req, verifier, err := c.start(ctx, gen.CLILoginStart{Device: true})
	if err != nil {
		return gen.CLILoginToken{}, err
	}
	defer c.cancel(ctx, req.Id, verifier)
	c.Ui.Output(fmt.Sprintf("In a browser on any machine, go to:\n\n  %s\n\nand type this code, which you should give to nobody:\n\n  %s\n",
		base+auth.CLILoginPage, stringValue(req.UserCode)))
	timeout := c.clock.NewTimer(time.Duration(min(req.ExpiresIn, 3600)) * time.Second)
	defer timeout.Stop()
	every := c.clock.NewTicker(time.Duration(min(max(req.Interval, 1), 60)) * time.Second)
	defer every.Stop()
	for {
		select {
		case <-ctx.Done():
			return gen.CLILoginToken{}, ctx.Err()
		case <-timeout.C():
			return gen.CLILoginToken{}, notApproved("nobody approved the sign-in in time", base)
		case <-every.C():
		}
		got, ready, err := c.collect(ctx, req.Id, gen.CLILoginCollect{CodeVerifier: verifier})
		if err != nil && ctx.Err() == nil && retryable(err) {
			// A laptop between networks asks again, as does one whose
			// server is restarting behind a proxy.
			continue
		}
		if err != nil || ready {
			return got, err
		}
	}
}
