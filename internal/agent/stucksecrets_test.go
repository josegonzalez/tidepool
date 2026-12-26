package agent

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/agent/agenttest"
	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/exectest"
	"github.com/josegonzalez/tidepool/internal/homeseed"
	"github.com/josegonzalez/tidepool/internal/server"
	"github.com/josegonzalez/tidepool/internal/tunnel"
)

// stuckWaits give a home-write up at once, long before it is killed, as one
// that is killed and can't be collected is given up in the end.
var stuckWaits = writeWaits{asked: time.Hour, stays: time.Millisecond}

// stuckBinary is a home-write that goes on when it is asked to end. pid
// waits for one to start and returns its pid; it ends with the test.
func stuckBinary(t *testing.T) (self string, pid func() int) {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("runs as root: the writer would change its uid")
	}
	dir := t.TempDir()
	self, name := filepath.Join(dir, "tidepool"), filepath.Join(dir, "pid")
	exectest.Write(t, self, "#!/bin/sh\ntrap '' TERM\necho $$ > "+name+".new && mv "+name+".new "+name+"\nwhile :; do sleep 0.05; done\n")
	return self, func() int {
		t.Helper()
		n := 0
		eventually(t, "the writer", func() bool {
			b, _ := os.ReadFile(name)
			n, _ = strconv.Atoi(strings.TrimSpace(string(b)))
			return n > 0
		})
		_ = os.Remove(name)
		t.Cleanup(func() { _ = syscall.Kill(-n, syscall.SIGKILL) })
		return n
	}
}

// stuckWriter is stuckBinary as the writer of a home, as the test's user.
func stuckWriter(t *testing.T) (homeWriter, func() int) {
	t.Helper()
	self, pid := stuckBinary(t)
	inner := execWriterWait(self, stuckWaits)
	return func(ctx context.Context, a gen.AgentAccount, home string, dry bool, allow map[string]bool, r io.Reader) (homeseed.Result, error) {
		a.Uid, a.Gid = os.Geteuid(), os.Getegid()
		return inner(ctx, a, home, dry, allow, r)
	}, pid
}

// stillRuns fails the test unless the process still runs.
func stillRuns(t *testing.T, pid int) {
	t.Helper()
	if err := syscall.Kill(pid, 0); err != nil {
		t.Errorf("the writer was waited for: %v", err)
	}
}

// TestStuckHomeWriteIsLeft: a home-write, also one that removes files, that doesn't end once it was
// ended is left behind, and counts as one that didn't say what it wrote.
func TestStuckHomeWriteIsLeft(t *testing.T) {
	t.Parallel()
	write, started := stuckWriter(t)
	self, removing := stuckBinary(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	ended, removed := make(chan error, 1), make(chan error, 1)
	go func() {
		_, err := write(ctx, ada(false), "/home/ada", false, nil, strings.NewReader(""))
		ended <- err
	}()
	go func() {
		me := gen.AgentAccount{Login: "ada", Uid: os.Geteuid(), Gid: os.Getegid()}
		_, err := execRemoverWait(self, stuckWaits)(ctx, me, "/home/ada", homeseed.RemoveRequest{})
		removed <- err
	}()
	writer, remover := started(), removing()
	cancel()
	const why = ": the process was killed and can't be collected; another process may be tracing it"
	for what, err := range map[string]error{"writing the home": within(t, "the write's end", ended),
		"removing files from the home": within(t, "the removal's end", removed)} {
		if !errors.Is(err, errUnsaid) || !errors.Is(err, errStays) || !errors.Is(err, context.Canceled) || err.Error() != what+why {
			t.Errorf("%s = %v", what, err)
		}
	}
	stillRuns(t, writer)
	stillRuns(t, remover)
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
	start := func(run int64) int {
		t.Helper()
		eventually(t, "a refresh that starts", func() bool {
			ans, err := tn.Secrets(t.Context(), run)
			return err == nil && ans.Started
		})
		return started()
	}
	first := start(1)
	// What ends the refresh here is a push that fails.
	go func() { a.beginFinalPush(t.Context())(errors.New("disk full")) }()
	eventually(t, "the refresh's end", func() bool { return len(e.sent(tunnel.MessageSecrets)) == 1 })
	start(2)
	stillRuns(t, first)
	if err := a.warnStays(&staysError{}); !errors.Is(err, errStays) {
		t.Errorf("the error = %v", err)
	}
	if !strings.Contains(e.agentLg.String(), "went on without a process of the owner's") {
		t.Error("nothing was logged")
	}
}

// TestStuckRemovalFailsTheRefresh: a refresh that can't remove the files of
// refs no longer set, which may hold a secret that was taken away, fails
// and says so, with what it did. The files stay on the record, and the
// next refresh removes them.
func TestStuckRemovalFailsTheRefresh(t *testing.T) {
	t.Parallel()
	h := newSecretHome(t)
	h.refs(fileRef(".a"))
	h.refresh()
	h.refs(fileRef(".b"))
	remove := h.owner.remove
	h.owner.remove = func(context.Context, gen.AgentAccount, string, homeseed.RemoveRequest) ([]homeseed.Removal, error) {
		return nil, &staysError{also: []error{errUnsaid}}
	}
	out, err := h.fetchSecrets(t.Context(), h.p, true)
	if !errors.Is(err, errStays) || !strings.Contains(err.Error(), "the secrets were refreshed, but") {
		t.Errorf("the refresh = %v", err)
	}
	h.has(out, "not removed .a: "+errStays.Error())
	h.recorded(".a", ".b")
	// A start goes on.
	if _, err := h.fetchSecrets(t.Context(), h.p, false); err != nil {
		t.Errorf("a start = %v", err)
	}
	h.p.Secrets = nil
	if _, err := h.fetchSecrets(t.Context(), h.p, true); !errors.Is(err, errStays) {
		t.Errorf("without refs = %v", err)
	}
	h.owner.remove = remove
	h.has(h.refresh(), "removed 2 secret files of refs no longer set")
	h.recorded()
}

// TestStuckReadOfSecretFiles: reading the owner's secret files for masking
// holds nothing up, and what a step wrote meanwhile counts.
func TestStuckReadOfSecretFiles(t *testing.T) {
	t.Parallel()
	a := ada(false)
	reading, goOn := make(chan struct{}), make(chan struct{})
	o := &ownerSteps{sys: HostSystem{Root: agenttest.New(t).Root}, stateDir: t.TempDir()}
	o.run = func(_ context.Context, _ gen.AgentAccount, _ OwnerCommand, out io.Writer) error {
		reading <- struct{}{}
		<-goOn
		_, _ = io.WriteString(out, "old-value")
		return nil
	}
	if err := o.saveSecretFiles(secretFilesState{UID: a.Uid, Paths: []string{"/home/ada/.a"}}); err != nil {
		t.Fatal(err)
	}
	got := make(chan []string, 1)
	go func() { got <- o.secretFiles(a) }()
	within(t, "the read", reading)
	kept := make(chan error, 1)
	go func() { kept <- o.keepSecretFiles(a, fromSecrets, map[string][]byte{".a": []byte("new-value")}, nil) }()
	if err := within(t, "a step that keeps its files", kept); err != nil {
		t.Error(err)
	}
	close(goOn)
	if v := within(t, "the values", got); !slices.Equal(v, []string{"new-value"}) {
		t.Errorf("values = %q", v)
	}
}

// TestSecretFileThatIsAPipe: a named pipe in a secret file's place isn't
// read, which would wait for a writer.
func TestSecretFileThatIsAPipe(t *testing.T) {
	t.Parallel()
	me := gen.AgentAccount{Login: "ada", Uid: os.Geteuid(), Gid: os.Getegid()}
	dir := t.TempDir()
	pipe, file := filepath.Join(dir, "pipe"), filepath.Join(dir, "file")
	if err := errors.Join(syscall.Mkfifo(pipe, 0o600), os.WriteFile(file, []byte("its-value"), 0o600)); err != nil {
		t.Fatal(err)
	}
	o := &ownerSteps{sys: HostSystem{Root: agenttest.New(t).Root}, run: execOwner(t.TempDir())}
	got := make(chan []string, 1)
	go func() { got <- o.readSecretFiles(me, []string{pipe, file}) }()
	if v := within(t, "the values", got); !slices.Equal(v, []string{"its-value"}) {
		t.Errorf("values = %q", v)
	}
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
