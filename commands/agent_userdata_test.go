package commands

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/cli-skeleton/command"

	"github.com/josegonzalez/tidepool/internal/agent"
	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/logtest"
	"github.com/josegonzalez/tidepool/internal/vms"
)

func TestAgentUserData(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	write := func(name, body string, mode os.FileMode) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		//exectest:never-run user-data the command only reads.
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
		return path
	}
	good := vms.UserData(vms.UserDataInput{AgentURL: "https://127.0.0.1:1", CAPEM: []byte(testCertPEM(t)), JoinToken: "tpj_x", Install: vms.InstallPrebaked})
	for _, c := range []struct {
		name string
		cmd  AgentCommand
		want string
	}{
		{"with flags", AgentCommand{userData: write("ud", good, 0o600), url: "https://x"}, "can't be combined"},
		{"missing", AgentCommand{userData: filepath.Join(dir, "missing")}, "reading user-data"},
		{"world-readable", AgentCommand{userData: write("open", good, 0o644)}, "anyone can read it"},
		{"group-writable", AgentCommand{userData: write("group", good, 0o620)}, "others can change it"},
		{"world-writable", AgentCommand{userData: write("world", good, 0o602)}, "others can change it"},
		{"not user-data", AgentCommand{userData: write("junk", "#!/bin/sh\n", 0o600)}, "#cloud-config"},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			cmd := c.cmd
			cmd.Meta = *command.NewMeta(t.Context(), "tidepool", "dev")
			cmd.stdout = &logtest.Buffer{}
			cmd.clock = clock.NewFake(time.Now())
			if err := cmd.run(t.Context()); err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("run = %v", err)
			}
		})
	}

	// Good user-data runs the agent until it is canceled.
	var opts agent.Options
	cmd := AgentCommand{Meta: *command.NewMeta(t.Context(), "tidepool", "dev"), userData: write("token", good, 0o600),
		stateDir: dir, stdout: &logtest.Buffer{}, clock: clock.NewFake(time.Now()), options: func(o agent.Options) { opts = o }}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := cmd.run(ctx); err != nil || cmd.url != "https://127.0.0.1:1" {
		t.Errorf("run = %v, url %q", err, cmd.url)
	}
	if _, err := readUserData(dir); err == nil {
		t.Error("a directory read as user-data")
	}

	// The agent reads the join token again each time it joins, so a
	// start's fresh token reaches an agent that is already running.
	token := opts.JoinToken
	if token == nil {
		t.Fatal("the agent has no join token")
	}
	if got, err := token(); err != nil || got != "tpj_x" {
		t.Errorf("token = %q, %v", got, err)
	}
	write("token", strings.Replace(good, "tpj_x", "tpj_y", 1), 0o600)
	if got, err := token(); err != nil || got != "tpj_y" {
		t.Errorf("token after a start = %q, %v", got, err)
	}
	write("token", good, 0o644)
	if _, err := token(); err == nil {
		t.Error("a user-data file anyone can read gave a token")
	}

	// A file owned by another user, unless that is root.
	info, err := os.Stat(write("owned", good, 0o600))
	if err != nil {
		t.Fatal(err)
	}
	err = checkUserDataFile("owned", info, os.Geteuid()+1)
	if root := os.Geteuid() == 0; root != (err == nil) || (!root && !strings.Contains(err.Error(), "neither root nor the agent's user")) {
		t.Errorf("another user's file = %v", err)
	}
}
