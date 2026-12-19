package commands

import (
	"slices"
	"testing"

	"github.com/josegonzalez/cli-skeleton/command"

	"github.com/josegonzalez/tidepool/internal/directsession"
)

func TestSessionRecordRunsTheWrapper(t *testing.T) {
	t.Parallel()
	var got directsession.WrapOptions
	c := &SessionRecordCommand{Meta: *command.NewMeta(t.Context(), "tidepool", "dev"),
		wrap: func(o directsession.WrapOptions) int { got = o; return 7 }}
	if code := c.Run([]string{"--mosh", "--", "htop", "-d", "5"}); code != 7 {
		t.Fatalf("code = %d", code)
	}
	if !got.Mosh || !slices.Equal(got.Command, []string{"htop", "-d", "5"}) || got.Stdin == nil {
		t.Errorf("options = %+v", got)
	}
	if !c.Hidden() || c.Synopsis() == "" || len(c.Examples()) == 0 ||
		c.AutocompleteArgs() != nil || len(c.Arguments()) != 1 || c.Help() == "" || c.AutocompleteFlags() == nil {
		t.Error("the command's description is incomplete")
	}
	if code := c.Run([]string{"--nope"}); code == 0 {
		t.Error("a bad flag ran the session")
	}
}

func TestLoginShell(t *testing.T) {
	t.Parallel()
	if !IsLoginShell("-tidepool-shell") || IsLoginShell("tidepool") {
		t.Error("IsLoginShell")
	}
	// The forced command runs the recorder, which refuses the session
	// without the agent.
	if code := LoginShell(t.Context(), []string{"-tidepool-shell", "-c", directsession.RecorderCommand("/usr/local/bin/tidepool")}); code == 0 {
		t.Error("a session ran without the agent to record it")
	}
}

func TestSessionRecordWithoutAgent(t *testing.T) {
	t.Parallel()
	// No agent socket: the real wrapper refuses the session.
	c := &SessionRecordCommand{Meta: *command.NewMeta(t.Context(), "tidepool", "dev")}
	c.wrap = nil
	if code := c.Run(nil); code == 0 {
		t.Error("a session ran without the agent to record it")
	}
}
