package main

import (
	"testing"

	"github.com/josegonzalez/cli-skeleton/command/commandtest"
	"github.com/josegonzalez/tidepool/commands"
)

func TestCommands(t *testing.T) {
	t.Parallel()
	commandtest.ValidateCommands(t, AppName, commands.Commands,
		commandtest.SkipCheck(commandtest.CheckSimilarNames, "login", "logout"))
}
