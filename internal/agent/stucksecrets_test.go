package agent

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/exectest"
	"github.com/josegonzalez/tidepool/internal/homeseed"
	"github.com/josegonzalez/tidepool/internal/server"
	"github.com/josegonzalez/tidepool/internal/tunnel"
)

// stuckWriter writes a home, as the test's user, with a home-write that
// goes on when it is asked to end, and gives it up at once, as one that is
// killed and can't be collected is given up in the end. started gets each
// one's pid.
func stuckWriter(t *testing.T) (write homeWriter, started <-chan int) {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("runs as root: the writer would change its uid")
	}
	dir := t.TempDir()
	self, pids := filepath.Join(dir, "tidepool"), make(chan int, 4)
	exectest.Write(t, self, "#!/bin/sh\ntrap '' TERM\necho $$ > "+dir+"/new && mv "+dir+"/new "+dir+"/pid\nwhile :; do sleep 0.05; done\n")
	inner := execWriterWait(self, time.Millisecond)
	return func(ctx context.Context, a gen.AgentAccount, home string, dry bool, allow map[string]bool, r io.Reader) (homeseed.Result, error) {
		a.Uid, a.Gid = os.Geteuid(), os.Getegid()
		_ = os.Remove(filepath.Join(dir, "pid"))
		go func() {
			eventually(t, "the writer", func() bool {
				b, _ := os.ReadFile(filepath.Join(dir, "pid"))
				pid, _ := strconv.Atoi(strings.TrimSpace(string(b)))
				if pid == 0 {
					return false
				}
				t.Cleanup(func() { _ = syscall.Kill(-pid, syscall.SIGKILL) })
				pids <- pid
				return true
			})
		}()
		return inner(ctx, a, home, dry, allow, r)
	}, pids
}

// TestStuckHomeWriteIsLeft: a home-write that doesn't end once it was
// ended is left behind, and counts as one that didn't say what it wrote.
func TestStuckHomeWriteIsLeft(t *testing.T) {
	t.Parallel()
	write, started := stuckWriter(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	ended := make(chan error, 1)
	go func() {
		_, err := write(ctx, ada(false), "/home/ada", false, nil, strings.NewReader(""))
		ended <- err
	}()
	pid := within(t, "the writer", started)
	cancel()
	if err := within(t, "the write's end", ended); !errors.Is(err, errUnsaid) || !errors.Is(err, context.Canceled) {
		t.Errorf("the write = %v", err)
	}
	if err := syscall.Kill(pid, 0); err != nil {
		t.Errorf("the write waited for the writer: %v", err)
	}
}

// TestStuckHomeWriteFreesTheSecrets: a refresh whose home-write doesn't end
// ends all the same, so the next one starts.
func TestStuckHomeWriteFreesTheSecrets(t *testing.T) {
	t.Parallel()
	e := newEnv(t, server.AgentLimits{})
	e.newToken(t)
	a := e.newAgent(t, t.TempDir())
	write, started := stuckWriter(t)
	v := newFakeVault(t)
	a.boot.steps.fetcher, a.boot.steps.seeder.write = v.fetcher(), write
	run(t, a)
	e.tunnelSerial(t, "")
	tn, _ := e.hub.Get(vm1)
	p := gen.AgentBootstrap{Account: ada(false), Secrets: &gen.AgentSecrets{Stores: v.stores(), Refs: []gen.AgentSecretRef{fileRef(".npmrc")}}}
	b, _ := json.Marshal(p)
	e.setPlan(http.StatusOK, string(b))
	start := func(run int64) {
		t.Helper()
		eventually(t, "a refresh that starts", func() bool {
			ans, err := tn.Secrets(t.Context(), run)
			return err == nil && ans.Started
		})
		within(t, "the writer", started)
	}
	start(1)
	// What ends the refresh here is a push that fails.
	a.beginFinalPush(t.Context())(errors.New("disk full"))
	eventually(t, "the refresh's end", func() bool { return len(e.sent(tunnel.MessageSecrets)) == 1 })
	start(2)
}

// TestSecretsStepGivesUpTheLock: the bootstrap's secrets step waits for a
// refresh under way only as long as the step may take.
func TestSecretsStepGivesUpTheLock(t *testing.T) {
	t.Parallel()
	b := newBooter(t)
	b.steps.owner = &ownerSteps{}
	if !b.steps.owner.secMu.tryLock() {
		t.Fatal("the lock isn't free")
	}
	defer b.steps.owner.secMu.unlock()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	step, _ := b.stepFunc(gen.Secrets, testPlan("r1", gen.Secrets))
	if _, err := step(ctx); !errors.Is(err, context.Canceled) || !strings.Contains(err.Error(), "the secrets refresh under way") {
		t.Errorf("the step = %v", err)
	}
}
