package commands

import (
	"net/http"
	"os"
	"os/exec"
	"runtime"
	"time"

	"github.com/josegonzalez/cli-skeleton/command"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/visible"
)

// sshKeysPage is the Account page's SSH keys tab.
const sshKeysPage = "/account/keys"

// sshKeysWait is how long the CLI waits for the user to change their
// keys in the browser, and sshKeysPoll how often it looks.
const (
	sshKeysWait = 10 * time.Minute
	sshKeysPoll = 2 * time.Second
)

// sshKeysCommand is the base of the commands that change the caller's
// SSH keys. API tokens can't (PRD §7.26.3), so the user does it on their
// Account page while the command waits.
type sshKeysCommand struct {
	apiCommand

	// clock is the system clock when nil.
	clock clock.Clock
}

// say tells the user what to do. With --json it goes to stderr.
func (c *sshKeysCommand) say(text string) {
	if c.IsJSON() {
		c.Ui.Warn(text)
		return
	}
	c.Ui.Output(text)
}

// account returns the caller's username, for the user to sign in to the
// browser as, and refuses to go on without a person.
func (c *sshKeysCommand) account() (string, error) {
	if c.IsNoInput() {
		return "", command.NewUserError("changing your SSH keys takes a person at a browser", "Do it on the SSH keys tab of your Account page.")
	}
	var me gen.User
	if err := c.call(http.MethodGet, "/api/me", nil, &me); err != nil {
		return "", err
	}
	return shown(me.Username), nil
}

// inBrowser opens the SSH keys page and waits until done says that the
// caller's keys have changed as they should. The page's address carries
// no key: a link that filled one in could be sent to a user with
// somebody else's.
func (c *sshKeysCommand) inBrowser(done func([]gen.SSHKey) bool, late string) error {
	base, err := c.baseURL()
	if err != nil {
		return err
	}
	page := base + sshKeysPage
	if browser := browserCommands(runtime.GOOS, os.Getenv, exec.LookPath); browser != nil {
		if err := openBrowser(browser, page); err != nil {
			c.Ui.Warn("Can't open the browser: " + err.Error())
		}
	}
	clk := c.clock
	if clk == nil {
		clk = clock.New()
	}
	ctx := c.commandContext()
	timeout := clk.NewTimer(sshKeysWait)
	defer timeout.Stop()
	every := clk.NewTicker(sshKeysPoll)
	defer every.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-timeout.C():
			return command.NewUserError(late, "You can still do it on "+page+".")
		case <-every.C():
		}
		keys, err := c.sshKeys()
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil && retryable(err) {
			// A laptop between networks asks again, as does one whose
			// server is restarting behind a proxy.
			continue
		}
		if err != nil {
			return err
		}
		if done(keys) {
			return nil
		}
	}
}

// sshKeyLabel names a key in a sentence.
func sshKeyLabel(k gen.SSHKey) string {
	if name := stringValue(k.Name); name != "" {
		return visible.Line(name) + " (" + shown(k.Fingerprint) + ")"
	}
	return shown(k.Fingerprint)
}
