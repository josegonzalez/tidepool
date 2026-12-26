package vmsapi_test

import (
	"context"
	"crypto/sha256"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/agent"
	"github.com/josegonzalez/tidepool/internal/agent/agenttest"
	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/enroll"
	"github.com/josegonzalez/tidepool/internal/homesync"
	"github.com/josegonzalez/tidepool/internal/pki"
	"github.com/josegonzalez/tidepool/internal/tunnel"
	"github.com/josegonzalez/tidepool/internal/vms"
)

// homeAt runs the agent's sync jobs in this process on the home at its
// path, and records them.
type homeAt struct {
	root string
	mu   sync.Mutex
	jobs []homesync.Job
}

func (h *homeAt) Run(ctx context.Context, job homesync.Job, _, _ int, b homesync.Broker) (homesync.Result, error) {
	h.mu.Lock()
	h.jobs = append(h.jobs, job)
	h.mu.Unlock()
	job.Root = h.root
	return (&homesync.Engine{Job: job, Broker: b, HTTP: &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}}).Run(ctx)
}

func (h *homeAt) ops() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	var out []string
	for _, j := range h.jobs {
		out = append(out, j.Op)
	}
	return out
}

// startAgent runs v's agent, keeping its state in dir, until its tunnel is
// open. stop ends it, and waits until the tunnel is gone.
func (e *agentEnv) startAgent(t *testing.T, v vms.VM, dir string, home *homeAt) (stop func()) {
	t.Helper()
	m := agenttest.New(t)
	sock, err := os.MkdirTemp("", "tp")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sock) })
	a, err := agent.New(agent.Options{URL: e.url, CAPEM: e.PKI.TLSCAPEM(), StateDir: dir, Version: "test", Clock: e.Clock,
		JoinToken: func() (string, error) {
			tok, _, err := e.Enroll.CreateToken(audit.WithActor(context.Background(), audit.System), enroll.NewToken{Kind: pki.KindVM, TargetID: v.ID})
			return tok, err
		},
		Logger: slog.New(slog.NewJSONHandler(e.logs, nil)), HomeSync: home, DirectSocket: filepath.Join(sock, "s.sock"),
		System: agent.HostSystem{Root: m.Root, Command: m.Run, Kill: m.Kill}})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- a.Run(ctx) }()
	open := func(want bool) {
		t.Helper()
		deadline := time.Now().Add(20 * time.Second)
		for {
			if _, ok := e.hub.Get(pki.Identity{Kind: pki.KindVM, ID: v.ID}); ok == want {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("timed out waiting for the tunnel to be open = %v:\n%s", want, e.logs.String())
			}
			time.Sleep(5 * time.Millisecond)
		}
	}
	stop = sync.OnceFunc(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("Run = %v", err)
		}
		open(false)
	})
	t.Cleanup(stop)
	open(true)
	return stop
}

// restored makes a running sync home server that holds its home's lease,
// restored from an empty home.
func (e *agentEnv) restored(t *testing.T) vms.VM {
	t.Helper()
	v := e.syncServer(t)
	c := e.agent(t, v.ID)
	isNew := true
	if resp := e.post(t, c, "/agent/sync/lease", gen.AgentSyncLeaseRequest{Take: true}); resp.StatusCode != http.StatusOK {
		t.Fatalf("lease = %d %s", resp.StatusCode, resp.Body)
	}
	if resp := e.post(t, c, "/agent/sync/report", gen.AgentSyncReport{Kind: gen.AgentSyncReportKindRestore, Ok: true, New: &isNew}); resp.StatusCode != http.StatusNoContent {
		t.Fatalf("report = %d %s", resp.StatusCode, resp.Body)
	}
	if err := e.Bootstrap(v.ID); err != nil {
		t.Fatal(err)
	}
	return v
}

// TestTerminateAfterAnAgentRestart: a server whose agent starts again
// while it is terminating, so that it gets no plan, still has its home
// pushed, and the terminate finishes.
func TestTerminateAfterAnAgentRestart(t *testing.T) {
	t.Parallel()
	e := newAgentEnv(t)
	e.SyncPush = func(ctx context.Context, id string) error {
		return tunnel.SyncPushAgent(ctx, e.hub, pki.Identity{Kind: pki.KindVM, ID: id})
	}
	v := e.restored(t)
	state, home := t.TempDir(), &homeAt{root: t.TempDir()}
	if err := os.WriteFile(filepath.Join(home.root, "notes.txt"), []byte("kept"), 0o600); err != nil {
		t.Fatal(err)
	}
	stop := e.startAgent(t, v, state, home)
	_, job, err := e.Service.Terminate(e.Ctx, v.ID)
	if err != nil {
		t.Fatal(err)
	}
	stop()
	e.startAgent(t, v, state, home)
	e.RunOK(job)
	if got, err := e.Service.Get(e.Ctx, v.ID); err != nil || got.State != vms.StateTerminated {
		t.Errorf("server = %s, %v", got.State, err)
	}
	if ops := home.ops(); !slices.Equal(ops, []string{homesync.OpPush}) {
		t.Errorf("jobs = %v", ops)
	}
	keys := e.homes.Keys("")
	if !slices.ContainsFunc(keys, func(k string) bool {
		return strings.HasSuffix(k, homesync.BlobKey(fmt.Sprintf("%x", sha256.Sum256([]byte("kept")))))
	}) ||
		!slices.ContainsFunc(keys, func(k string) bool { return strings.HasSuffix(k, homesync.ManifestKey) }) {
		t.Errorf("the push stored %v", keys)
	}
}

// TestNoPushAfterARestartDuringARestore: an agent that starts again partway
// through a restore over a home that was whole before, and has no plan as
// its server is terminating, isn't told how to push it, so nothing takes
// the place of what is stored.
func TestNoPushAfterARestartDuringARestore(t *testing.T) {
	t.Parallel()
	e := newAgentEnv(t)
	v := e.restored(t)
	state, home := t.TempDir(), &homeAt{root: t.TempDir()}
	if err := os.WriteFile(filepath.Join(home.root, "half.txt"), []byte("half"), 0o600); err != nil {
		t.Fatal(err)
	}
	e.startAgent(t, v, state, home)()
	set := func(st vms.State) {
		if _, err := e.Store.DB().Exec(`UPDATE vms SET state = ? WHERE id = ?`, st, v.ID); err != nil {
			t.Fatal(err)
		}
	}
	// The server starts again: its restore begins, and the agent goes away
	// before it ends. A terminate finds nothing to push then and revokes
	// the agent, so the state alone stands for one here.
	set(vms.StateBootstrapping)
	if l, err := e.Service.SyncLeaseOf(t.Context(), v.ID, "", true); err != nil || l.Role != vms.SyncWriter {
		t.Fatalf("lease = %+v, %v", l, err)
	}
	set(vms.StateTerminating)
	e.startAgent(t, v, state, home)
	err := tunnel.SyncPushAgent(t.Context(), e.hub, pki.Identity{Kind: pki.KindVM, ID: v.ID})
	if err == nil || !strings.Contains(err.Error(), "409 conflict") {
		t.Errorf("the push = %v", err)
	}
	if len(home.ops()) != 0 || len(e.homes.Keys("")) != 0 {
		t.Errorf("jobs = %v, stored = %v", home.ops(), e.homes.Keys(""))
	}
}
