//go:build tofudockere2e

package tofudocker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/providers"
	"github.com/josegonzalez/tidepool/internal/providers/providertest"
	"github.com/josegonzalez/tidepool/internal/providers/tofu"
	"github.com/josegonzalez/tidepool/internal/store"
	"github.com/josegonzalez/tidepool/internal/store/storetest"
)

// image is a small image whose container keeps running, as a server's
// does, and stops at once on SIGTERM; the tests build it from busybox.
const image = "tidepool-tofu-docker-test:1"

var buildOnce = sync.OnceValue(func() error {
	cmd := exec.Command("docker", "build", "--quiet", "--tag", image, "-")
	cmd.Stdin = strings.NewReader("FROM busybox:1.37\nCMD [\"sh\", \"-c\", \"trap 'exit 0' TERM; sleep 86400 & wait\"]\n")
	out, err := cmd.CombinedOutput()
	if err != nil {
		return errors.New(string(out))
	}
	return nil
})

// dockerHost is the Docker the tests use: DOCKER_HOST, or else the
// current docker context's endpoint, since OpenTofu's environment has
// only the provider's env and the CLI reads no context from its HOME.
var dockerHost = sync.OnceValues(func() (string, error) {
	if h := os.Getenv("DOCKER_HOST"); h != "" {
		return h, nil
	}
	out, err := exec.Command("docker", "context", "inspect", "--format", "{{.Endpoints.docker.Host}}").Output()
	if err != nil {
		return "", fmt.Errorf("docker context inspect: %w", err)
	}
	return strings.TrimSpace(string(out)), nil
})

var (
	// pluginCache is OpenTofu's plugin cache, shared by every test so the
	// Docker provider is downloaded once a run: TIDEPOOL_TOFU_PLUGIN_CACHE
	// when set, to keep it between local runs, or else a folder removed
	// when the tests end.
	pluginCache string
)

func TestMain(m *testing.M) {
	os.Exit(run(m))
}

func run(m *testing.M) int {
	pluginCache = os.Getenv("TIDEPOOL_TOFU_PLUGIN_CACHE")
	if pluginCache == "" {
		var err error
		if pluginCache, err = os.MkdirTemp("", "tofu-plugins-"); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		defer func() { _ = os.RemoveAll(pluginCache) }()
	}
	return m.Run()
}

func modulePath(t *testing.T) string {
	t.Helper()
	p, err := filepath.Abs(filepath.Join("..", "..", "examples", "providers", "opentofu-docker"))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func testKey() []byte { return []byte("0123456789abcdef0123456789abcdef") }

// setup is one test's runner and the database it keeps state in.
type setup struct {
	st *store.Store
	p  providers.Provider
}

// newSetup returns the module as a declared OpenTofu provider, env on top
// of the test's Docker host, PATH and sizes. It has no state encryption,
// which costs each OpenTofu run several times what the run itself does:
// TestTofuConforms runs the conformance suite with it, and
// TestKeepsContainerAndEncryptsState this module.
func newSetup(t *testing.T, env map[string]string) setup {
	t.Helper()
	return newSetupWithKey(t, env, nil)
}

// newSetupWithKey is newSetup with the states encrypted under key.
func newSetupWithKey(t *testing.T, env map[string]string, key []byte) setup {
	t.Helper()
	bin, err := exec.LookPath("tofu")
	if err != nil {
		t.Fatal("tofu isn't installed: run `mise install opentofu`")
	}
	if err := buildOnce(); err != nil {
		t.Fatalf("building %s: %v", image, err)
	}
	host, err := dockerHost()
	if err != nil {
		t.Fatal(err)
	}
	vars := map[string]string{
		"PATH":                os.Getenv("PATH"),
		"DOCKER_HOST":         host,
		"TF_VAR_sizes":        `[{name = "small", cpus = 0.5, memory = 128, hourly_cents = 0.25}, {name = "large", cpus = 1, memory = 256}]`,
		"TF_VAR_stop_timeout": "2",
	}
	for k, v := range env {
		vars[k] = v
	}
	decl := config.Provider{Name: "tofu-docker", Type: config.ProviderTypeOpenTofu,
		Module: config.ProviderModule{Path: modulePath(t), Timeout: config.Duration(5 * time.Minute)}}
	b, _ := json.Marshal(vars)
	if err := (&decl.Env).UnmarshalJSON(b); err != nil {
		t.Fatal(err)
	}

	st := storetest.New(t)
	backend := tofu.NewBackend(tofu.BackendOptions{Store: st})
	t.Cleanup(func() { _ = backend.Close() })
	o := config.OpenTofu{Binary: bin, StateEncryption: key != nil, CancelGrace: config.Duration(time.Minute)}
	// The run folders are deep in the test's temporary folder, too long
	// for a Unix socket on macOS; the plugin's socket isn't made there.
	return setup{st: st, p: tofu.New(decl, tofu.Options{
		RunDir:   filepath.Join(t.TempDir(), "runs"),
		CacheDir: pluginCache,
		OpenTofu: func() config.OpenTofu { return o },
		Key:      key,
		Backend:  backend,
		Store:    st,
	})}
}

func template(options map[string]string) *providers.Template {
	arch := runtime.GOARCH
	if arch != "amd64" && arch != "arm64" {
		arch = ""
	}
	return &providers.Template{ID: "tpl", Version: 1, Image: image, Size: "small", Arch: arch, ProviderOptions: options}
}

func TestConforms(t *testing.T) {
	t.Parallel()
	// What a failed run leaves, snapshot volumes included, carries the label.
	sweepVolumes(t, "tidepool.installation=e2e-tofu-conforms")
	sweep(t, "tidepool.installation=e2e-tofu-conforms")
	providertest.RunWith(t, func(t *testing.T) providers.Provider { return newSetup(t, nil).p },
		providertest.Options{Template: template(map[string]string{"runtime": "runc"}), Region: "local",
			Labels: map[string]string{"tidepool.installation": "e2e-tofu-conforms"}})
}

// sweep removes, when the test ends, the containers with the label, so a
// test that stops early leaves nothing behind.
func sweep(t *testing.T, label string) {
	t.Helper()
	t.Cleanup(func() {
		out, err := exec.Command("docker", "container", "ls", "--all", "--quiet", "--filter", "label="+label).Output()
		if err != nil {
			t.Logf("listing containers: %v", err)
			return
		}
		if ids := strings.Fields(string(out)); len(ids) > 0 {
			_ = exec.Command("docker", append([]string{"container", "rm", "--force", "--volumes"}, ids...)...).Run()
		}
	})
}

// call makes one call about resource, failing the test on an error.
func call(t *testing.T, p providers.Provider, req providers.Request, out any) {
	t.Helper()
	req.Version, req.Provider, req.ProviderID = providers.ContractVersion, "tofu-docker", "p"
	if req.Resource == "" {
		req.Resource = "vm:1"
	}
	resp, err := p.Call(context.Background(), req)
	if err != nil {
		if pe, ok := errors.AsType[*providers.Error](err); ok {
			t.Fatalf("%s: %v\n%s", req.Mode, err, pe.Stderr)
		}
		t.Fatalf("%s: %v", req.Mode, err)
	}
	if err := providers.CheckResult(req.Mode, resp); err != nil {
		t.Fatalf("%s: %v", req.Mode, err)
	}
	if out != nil {
		if err := resp.Decode(out); err != nil {
			t.Fatal(err)
		}
	}
}

// inspect is a container's id, state, labels and limits, or ok false
// when there is none.
type container struct {
	ID    string `json:"Id"`
	State struct {
		Running bool `json:"Running"`
	} `json:"State"`
	Config struct {
		Labels map[string]string `json:"Labels"`
	} `json:"Config"`
	HostConfig struct {
		NanoCPUs   int64  `json:"NanoCpus"`
		Memory     int64  `json:"Memory"`
		Privileged bool   `json:"Privileged"`
		Runtime    string `json:"Runtime"`
		Binds      []string
		CapAdd     []string
		Devices    []any
		// NetworkMode is the default bridge unless a network was chosen.
		NetworkMode string
		Sysctls     map[string]string
	} `json:"HostConfig"`
	Mounts []struct {
		Type        string
		Destination string
	}
}

func inspect(t *testing.T, name string) (container, bool) {
	t.Helper()
	out, err := exec.Command("docker", "container", "inspect", name).Output()
	if err != nil {
		return container{}, false
	}
	var cs []container
	if err := json.Unmarshal(out, &cs); err != nil || len(cs) != 1 {
		t.Fatalf("docker container inspect %s: %v %s", name, err, out)
	}
	return cs[0], true
}

func dockerExec(t *testing.T, args ...string) string {
	t.Helper()
	out, err := exec.Command("docker", args...).Output()
	if err != nil {
		t.Fatalf("docker %v: %v", args, err)
	}
	return string(out)
}

// TestKeepsContainerAndEncryptsState creates a server, finds its
// user-data, labels and limits in the container, its state encrypted in
// the database, and the same container kept through stop and start.
func TestKeepsContainerAndEncryptsState(t *testing.T) {
	t.Parallel()
	s := newSetupWithKey(t, nil, testKey())
	// The server's image has a tag of its own, which the test moves.
	tpl := template(nil)
	tpl.Image = image + "-power"
	dockerExec(t, "image", "tag", image, tpl.Image)
	t.Cleanup(func() { _ = exec.Command("docker", "image", "rm", "--force", tpl.Image).Run() })
	labels := map[string]string{"tidepool.installation": "e2e-tofu-power", "tidepool.vm": "1"}
	sweep(t, "tidepool.installation=e2e-tofu-power")
	userData := "#!/bin/sh\necho '$(not run)' very-secret-join-token\n"

	var created providers.CreateResult
	req := providers.Request{Mode: providers.ModeCreate, Region: "local", Labels: labels, Template: tpl,
		VM: &providers.VM{ID: "1", Name: "one", Owner: "alice"}, UserData: userData,
		Volumes: []providers.Volume{{Kind: "home", MountPath: "/home"}}}
	req.Version, req.Provider, req.ProviderID, req.Resource = providers.ContractVersion, "tofu-docker", "p", "vm:1"
	resp, err := s.p.Call(context.Background(), req)
	if err != nil {
		if pe, ok := errors.AsType[*providers.Error](err); ok {
			t.Fatalf("create: %v\n%s", err, pe.Stderr)
		}
		t.Fatal(err)
	}
	if err := resp.Decode(&created); err != nil {
		t.Fatal(err)
	}
	if resp.CostEstimate == nil || resp.CostEstimate.HourlyCents != 0.25 {
		t.Errorf("cost estimate = %+v", resp.CostEstimate)
	}
	name := created.InstanceID
	if !strings.HasPrefix(name, "tpi-") || len(created.Addresses.Private) == 0 {
		t.Errorf("create = %+v", created)
	}
	c, ok := inspect(t, name)
	if !ok || !c.State.Running {
		t.Fatalf("container %s: %+v, found %v", name, c, ok)
	}
	if c.Config.Labels["tidepool.installation"] != "e2e-tofu-power" || c.Config.Labels["tidepool.vm"] != "1" {
		t.Errorf("labels = %v", c.Config.Labels)
	}
	if c.HostConfig.NanoCPUs != 5e8 || c.HostConfig.Memory != 128<<20 || c.HostConfig.Privileged ||
		c.HostConfig.Sysctls["net.ipv4.ip_unprivileged_port_start"] != "23" || len(c.HostConfig.Binds) > 0 || len(c.HostConfig.CapAdd) > 0 || len(c.HostConfig.Devices) > 0 {
		t.Errorf("host config = %+v", c.HostConfig)
	}
	if len(c.Mounts) != 1 || c.Mounts[0].Type != "volume" || c.Mounts[0].Destination != "/home" {
		t.Errorf("mounts = %+v", c.Mounts)
	}
	if got := dockerExec(t, "exec", name, "cat", "/etc/tidepool/user-data"); got != userData {
		t.Errorf("user-data = %q", got)
	}
	if got := dockerExec(t, "exec", name, "stat", "-c", "%a", "/etc/tidepool/user-data"); strings.TrimSpace(got) != "600" {
		t.Errorf("user-data mode = %s", got)
	}

	// The state and the kept inputs are encrypted.
	for _, kind := range []string{"tofu", tofu.StateKindInputs} {
		var b []byte
		if err := s.st.DB().QueryRow(`SELECT state FROM provider_state WHERE resource_key = 'p/vm:1' AND kind = ?`, kind).Scan(&b); err != nil {
			t.Fatalf("%s: %v", kind, err)
		}
		if strings.Contains(string(b), "very-secret-join-token") || strings.Contains(string(b), name) {
			t.Errorf("%s stored in the clear: %.200s", kind, b)
		}
		if kind == "tofu" && !strings.Contains(string(b), "encrypted_data") {
			t.Errorf("state isn't encrypted: %.200s", b)
		}
	}

	dockerExec(t, "exec", name, "sh", "-c", "echo kept > /kept")
	call(t, s.p, providers.Request{Mode: providers.ModeStop, InstanceID: name}, nil)
	if stopped, ok := inspect(t, name); !ok || stopped.State.Running || stopped.ID != c.ID {
		t.Fatalf("after stop: %+v, found %v; want %s stopped", stopped, ok, c.ID)
	}
	var st providers.StatusResult
	call(t, s.p, providers.Request{Mode: providers.ModeStatus, InstanceID: name}, &st)
	if st.State != providers.StateStopped {
		t.Errorf("status = %+v", st)
	}

	// A container started behind Tidepool's back is stopped by the next
	// stop, though the power is off already.
	dockerExec(t, "container", "start", name)
	call(t, s.p, providers.Request{Mode: providers.ModeStop, InstanceID: name}, nil)
	if stopped, ok := inspect(t, name); !ok || stopped.State.Running || stopped.ID != c.ID {
		t.Fatalf("after a second stop: %+v, found %v; want %s stopped", stopped, ok, c.ID)
	}

	// The image's tag moves on the host while the server is stopped; the
	// server keeps its container and the image it was made from.
	build := exec.Command("docker", "build", "--quiet", "--tag", tpl.Image, "-")
	build.Stdin = strings.NewReader("FROM " + image + "\nLABEL tidepool.test.moved=1\n")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("moving %s: %v\n%s", tpl.Image, err, out)
	}

	// A start copies its user-data, with a fresh join token, in before the
	// container starts (§7.4.5). Its size in bytes isn't its length in
	// characters.
	startData := "#!/bin/sh\necho 'non-ASCII é' fresh-start-join-token\n"
	var started providers.StartResult
	call(t, s.p, providers.Request{Mode: providers.ModeStart, InstanceID: name, UserData: startData}, &started)
	if !started.UserDataDelivered {
		t.Errorf("start = %+v", started)
	}
	if started, ok := inspect(t, name); !ok || !started.State.Running || started.ID != c.ID {
		t.Fatalf("after start: %+v, found %v; want %s running", started, ok, c.ID)
	}
	if got := dockerExec(t, "exec", name, "cat", "/kept"); got != "kept\n" {
		t.Errorf("the container's filesystem wasn't kept: %q", got)
	}
	if got := dockerExec(t, "exec", name, "cat", "/etc/tidepool/user-data"); got != startData {
		t.Errorf("user-data after start = %q", got)
	}
	if got := dockerExec(t, "exec", name, "stat", "-c", "%a %u:%g", "/etc/tidepool/user-data"); strings.TrimSpace(got) != "600 0:0" {
		t.Errorf("user-data mode after start = %s", got)
	}

	// A container stopped behind Tidepool's back is started again by the
	// next apply that has the power on.
	dockerExec(t, "container", "stop", "-t", "1", name)
	call(t, s.p, providers.Request{Mode: providers.ModeStart, InstanceID: name}, nil)
	if started, ok := inspect(t, name); !ok || !started.State.Running || started.ID != c.ID {
		t.Fatalf("after a second start: %+v, found %v", started, ok)
	}

	// A container removed behind Tidepool's back is gone.
	dockerExec(t, "container", "rm", "--force", "--volumes", name)
	call(t, s.p, providers.Request{Mode: providers.ModeStatus, InstanceID: name}, &st)
	if st.State != providers.StateGone {
		t.Errorf("status after removal = %+v", st)
	}
	call(t, s.p, providers.Request{Mode: providers.ModeDestroy, InstanceID: name}, nil)
}

// TestDestroyRemovesContainerAndScratch checks destroy removes the
// container and its anonymous volume, and keeps the image.
func TestDestroyRemovesContainerAndScratch(t *testing.T) {
	t.Parallel()
	s := newSetup(t, nil)
	labels := map[string]string{"tidepool.installation": "e2e-tofu-destroy"}
	sweep(t, "tidepool.installation=e2e-tofu-destroy")
	var created providers.CreateResult
	call(t, s.p, providers.Request{Mode: providers.ModeCreate, Region: "local", Labels: labels, Template: template(nil),
		VM: &providers.VM{ID: "2"}, Volumes: []providers.Volume{{Kind: "data", MountPath: "/workspace"}}}, &created)
	c, ok := inspect(t, created.InstanceID)
	if !ok || len(c.Mounts) != 1 {
		t.Fatalf("container = %+v, found %v", c, ok)
	}
	out := dockerExec(t, "container", "inspect", "--format", "{{range .Mounts}}{{.Name}}{{end}}", created.InstanceID)
	volume := strings.TrimSpace(out)
	call(t, s.p, providers.Request{Mode: providers.ModeDestroy, InstanceID: created.InstanceID}, nil)
	if _, ok := inspect(t, created.InstanceID); ok {
		t.Error("the container is still there")
	}
	if err := exec.Command("docker", "volume", "inspect", volume).Run(); err == nil {
		t.Errorf("the scratch volume %s is still there", volume)
	}
	if err := exec.Command("docker", "image", "inspect", image).Run(); err != nil {
		t.Errorf("the image was removed: %v", err)
	}
}

// TestRefusesWhatTheOperatorDoesNotAllow checks a template can't choose a
// runtime, network, size or option the operator didn't allow, nor reach
// the operator's settings, and that a refused create makes nothing.
func TestRefusesWhatTheOperatorDoesNotAllow(t *testing.T) {
	t.Parallel()
	s := newSetup(t, nil)
	sweep(t, "tidepool.installation=e2e-tofu-refused")
	cases := []struct {
		tpl  *providers.Template
		want string
	}{
		{template(map[string]string{"runtime": "privileged"}), `provider_options.runtime "privileged" isn't allowed`},
		{template(map[string]string{"runtime": "sysbox-runc"}), `provider_options.runtime "sysbox-runc" isn't allowed`},
		{template(map[string]string{"network": "host"}), `provider_options.network "host" isn't allowed`},
		{template(map[string]string{"color": "blue"}), `provider_options ["color"] aren't options`},
		{template(map[string]string{"runtimes": "privileged", "networks": "host"}), `["networks","runtimes"] aren't options`},
		{template(map[string]string{"runtime": "runc\n"}), "control characters"},
		{&providers.Template{Image: image, Size: "huge"}, `size "huge" isn't one of the provider's`},
		// A template's value reaches the log escaped, never as it is.
		{&providers.Template{Image: image, Size: "small\x1b[2J"}, `size "small\u001b[2J" isn't one of the provider's`},
		{template(map[string]string{"runtime": "\x1b[2J"}), `provider_options.runtime "\u001b[2J" isn't allowed`},
		{&providers.Template{Image: "-v=/:/host", Size: "small"}, "image must be"},
		{&providers.Template{Image: image, Arch: "s390x"}, "arch must be"},
	}
	for i, c := range cases {
		_, err := s.p.Call(context.Background(), providers.Request{Version: providers.ContractVersion, Provider: "tofu-docker",
			ProviderID: "p", Resource: fmt.Sprintf("vm:r%d", i), Mode: providers.ModeCreate, Region: "local",
			VM: &providers.VM{ID: fmt.Sprintf("r%d", i)}, Labels: map[string]string{"tidepool.installation": "e2e-tofu-refused"},
			Template: c.tpl})
		pe, ok := errors.AsType[*providers.Error](err)
		// OpenTofu wraps its messages, so the log is read without them.
		if !ok || pe.Kind != providers.KindExit || !strings.Contains(strings.Join(strings.Fields(pe.Stderr), " "), c.want) {
			t.Errorf("%+v: err = %v, want %q", c.tpl, err, c.want)
			if ok {
				t.Log(pe.Stderr)
			}
		}
		if ok && strings.ContainsRune(pe.Stderr, 0x1b) {
			t.Errorf("%+v: the log holds a raw escape: %q", c.tpl, pe.Stderr)
		}
	}
	// A volume id must be one the volume folder made, never a host path:
	// the runner refuses it before the module runs.
	_, err := s.p.Call(context.Background(), providers.Request{Version: providers.ContractVersion, Provider: "tofu-docker",
		ProviderID: "p", Resource: "vm:vol", Mode: providers.ModeCreate, Region: "local", VM: &providers.VM{ID: "vol"},
		Template: template(nil), Volumes: []providers.Volume{{ID: "/var/run/docker.sock", MountPath: "/home"}}})
	if pe, ok := errors.AsType[*providers.Error](err); !ok || pe.Kind != providers.KindStart || !strings.Contains(pe.Error(), "isn't one this provider made") {
		t.Errorf("a volume with a path for an id: err = %v", err)
	}
	out := dockerExec(t, "container", "ls", "--all", "--quiet", "--filter", "label=tidepool.installation=e2e-tofu-refused")
	if strings.TrimSpace(out) != "" {
		t.Errorf("a refused create made containers: %s", out)
	}
}

// TestOperatorAllowsRuntimeAndNetwork checks a template gets a runtime
// and network the operator lists.
func TestOperatorAllowsRuntimeAndNetwork(t *testing.T) {
	t.Parallel()
	network := "tidepool-tofu-e2e"
	_ = exec.Command("docker", "network", "create", network).Run()
	t.Cleanup(func() { _ = exec.Command("docker", "network", "rm", network).Run() })
	s := newSetup(t, map[string]string{
		"TF_VAR_runtimes": `["runc", "privileged"]`,
		"TF_VAR_networks": `["` + network + `"]`,
	})
	sweep(t, "tidepool.installation=e2e-tofu-allowed")
	var created providers.CreateResult
	call(t, s.p, providers.Request{Mode: providers.ModeCreate, Region: "local", Template: template(map[string]string{"network": network}),
		VM: &providers.VM{ID: "3"}, Labels: map[string]string{"tidepool.installation": "e2e-tofu-allowed"}}, &created)
	c, ok := inspect(t, created.InstanceID)
	if !ok || c.HostConfig.Privileged || c.HostConfig.NetworkMode != network {
		t.Errorf("container = %+v, found %v", c.HostConfig, ok)
	}
	call(t, s.p, providers.Request{Mode: providers.ModeDestroy, InstanceID: created.InstanceID}, nil)
}
