//go:build dockere2e

package dockerprovider

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"os/exec"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/permissions"
	"github.com/josegonzalez/tidepool/internal/pki"
	"github.com/josegonzalez/tidepool/internal/vms"
	"github.com/josegonzalez/tidepool/internal/vms/vmstest"
)

// TestServerLifecycle runs a server through the servers service, its
// job queue and the example against real containers: create, the agent
// bootstrapping, stop, start, a start past the agent certificate's life
// with the agent joining again, and terminate. The busybox image runs no
// agent, so the test reports the agent's bootstrap itself. The env's clock
// is fake: each poll advances it a second, so the queue's retries and
// timeouts run, ten times faster than real time.
func TestServerLifecycle(t *testing.T) {
	t.Parallel()
	e := vmstest.New(t, newProvider(t, nil))
	sweep(t, vms.LabelInstallation+"="+e.Service.Installation())
	arch := runtime.GOARCH
	if arch != "amd64" && arch != "arm64" {
		t.Skipf("the example has no image for %s", arch)
	}
	e.CreateTemplate("busybox", `{"provider": "fake", "image": "`+image+`", "size": "small", "regions": ["local"], "arch": "`+arch+`"}`)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- e.Queue.Run(ctx) }()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()

	v, _, err := e.Service.Create(e.Ctx, vms.Creator{UserID: vmstest.Ada, Username: "ada",
		Perms: permissions.Permissions{Templates: []string{permissions.Any}}}, vms.CreateRequest{Template: "busybox"})
	if err != nil {
		t.Fatal(err)
	}
	wait := func(want vms.State) vms.VM {
		t.Helper()
		var got vms.VM
		for deadline := time.Now().Add(2 * time.Minute); time.Now().Before(deadline); tick(e) {
			if got, err = e.Service.Get(t.Context(), v.ID); err != nil {
				t.Fatal(err)
			}
			if got.State == want {
				return got
			}
			if got.State == vms.StateFailed {
				break
			}
		}
		evs, _ := e.Service.Events(t.Context(), v.ID)
		t.Fatalf("the server is %s, not %s: %s\nevents: %+v", got.State, want, got.Error, evs)
		return got
	}
	got := wait(vms.StateBootstrapping)
	name := strings.TrimPrefix(got.InstanceID, "local:")
	if state := containerState(t, name); state != "running" {
		t.Fatalf("container %s is %s", name, state)
	}
	// The user-data the container was given is what the agent reads.
	data, err := exec.Command("docker", "exec", name, "cat", "/etc/tidepool/user-data").Output()
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := vms.ParseUserData(strings.NewReader(string(data)))
	if err != nil || cfg.JoinToken == "" {
		t.Fatalf("user-data = %+v, %v", cfg, err)
	}
	rootOwned(t, name)

	if err := e.Bootstrap(v.ID); err != nil {
		t.Fatal(err)
	}
	wait(vms.StateRunning)
	if _, _, err := e.Service.Stop(e.Ctx, v.ID); err != nil {
		t.Fatal(err)
	}
	wait(vms.StateStopped)
	if state := containerState(t, name); state != "exited" {
		t.Errorf("stopped container is %s", state)
	}
	if _, _, err := e.Service.Start(e.Ctx, v.ID); err != nil {
		t.Fatal(err)
	}
	// The start's job is done once the container runs again.
	waitFor(t, e, func() bool {
		active, _ := e.Queue.ActiveForVM(t.Context(), v.ID)
		return len(active) == 0
	})
	if state := containerState(t, name); state != "running" {
		t.Errorf("started container is %s", state)
	}
	// Within its certificate's life the agent connects with it.
	if err := e.Bootstrap(v.ID); err != nil {
		t.Fatal(err)
	}
	wait(vms.StateRunning)

	// Stopped past the certificate's life, the start copies a fresh join
	// token into the container before it starts, and the agent joins
	// again with it (§7.4.5).
	if _, _, err := e.Service.Stop(e.Ctx, v.ID); err != nil {
		t.Fatal(err)
	}
	wait(vms.StateStopped)
	e.Clock.Advance(pki.AgentCertLifetime + time.Hour)
	if _, _, err := e.Service.Start(e.Ctx, v.ID); err != nil {
		t.Fatal(err)
	}
	waitFor(t, e, func() bool {
		active, _ := e.Queue.ActiveForVM(t.Context(), v.ID)
		return len(active) == 0
	})
	data, err = exec.Command("docker", "exec", name, "cat", "/etc/tidepool/user-data").Output()
	if err != nil {
		t.Fatal(err)
	}
	fresh, err := vms.ParseUserData(strings.NewReader(string(data)))
	if err != nil || fresh.JoinToken == cfg.JoinToken {
		t.Fatalf("user-data after the start = %+v, %v; the create's token was %s", fresh, err, cfg.JoinToken)
	}
	rootOwned(t, name)
	en, err := e.Enroll.Join(t.Context(), fresh.JoinToken, newCSR(t))
	if err != nil {
		t.Fatal(err)
	}
	p, err := e.Service.Plan(t.Context(), v.ID, en.Cert.Serial)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.Service.Bootstrapped(t.Context(), v.ID, vms.Result{Run: p.Run, OK: true}); err != nil {
		t.Fatal(err)
	}
	wait(vms.StateRunning)

	if _, _, err := e.Service.Terminate(e.Ctx, v.ID); err != nil {
		t.Fatal(err)
	}
	wait(vms.StateTerminated)
	if out, _ := exec.Command("docker", "ps", "--all", "--quiet", "--filter", "name=^"+name+"$").Output(); strings.TrimSpace(string(out)) != "" {
		t.Errorf("container %s is still there", name)
	}
}

// rootOwned checks the container's user-data is root's, mode 0600, as the
// agent requires, whichever user ran the script.
func rootOwned(t *testing.T, name string) {
	t.Helper()
	out, err := exec.Command("docker", "exec", name, "stat", "-c", "%u:%g %a", "/etc/tidepool/user-data").Output()
	if err != nil || strings.TrimSpace(string(out)) != "0:0 600" {
		t.Errorf("user-data owner and mode = %q, %v; want 0:0 600", out, err)
	}
}

// containerState is the container's state, or "gone".
func containerState(t *testing.T, name string) string {
	t.Helper()
	out, err := exec.Command("docker", "inspect", "--format", "{{.State.Status}}", name).Output()
	if err != nil {
		return "gone"
	}
	return strings.TrimSpace(string(out))
}

// waitFor waits, two minutes at most in real time, for cond.
func waitFor(t *testing.T, e *vmstest.Env, cond func() bool) {
	t.Helper()
	for deadline := time.Now().Add(2 * time.Minute); !cond(); tick(e) {
		if time.Now().After(deadline) {
			t.Fatal("timed out")
		}
	}
}

// tick waits a tenth of a second and advances the env's clock a second.
func tick(e *vmstest.Env) {
	time.Sleep(100 * time.Millisecond)
	e.Clock.Advance(time.Second)
}

// newCSR is a certificate request for a new key, as an agent makes.
func newCSR(t *testing.T) *x509.CertificateRequest {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, k)
	if err != nil {
		t.Fatal(err)
	}
	csr, err := x509.ParseCertificateRequest(der)
	if err != nil {
		t.Fatal(err)
	}
	return csr
}
