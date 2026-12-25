package commands

import (
	"context"
	"testing"

	"github.com/josegonzalez/cli-skeleton/command"
	"github.com/josegonzalez/cli-skeleton/command/commandtest"
)

func TestCommandsValidate(t *testing.T) {
	t.Parallel()
	commandtest.ValidateCommands(t, "tidepool", Commands,
		commandtest.SkipCheck(commandtest.CheckSimilarNames, "login", "logout"))
}

func TestCommandsFactories(t *testing.T) {
	t.Parallel()
	factories := Commands(context.Background(), command.Meta{})
	if _, ok := factories["version"]; !ok {
		t.Fatal("version command is not registered")
	}
	for name, factory := range factories {
		c, err := factory()
		if err != nil {
			t.Fatalf("%s: factory returned an error: %v", name, err)
		}
		if c == nil {
			t.Fatalf("%s: factory returned a nil command", name)
		}
	}
}
