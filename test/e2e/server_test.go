//go:build e2e

package e2e

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/exectest"
)

// version is the version the server and the agent are built with; they
// match, so the agent never upgrades itself during the run.
const version = "0.0.0-e2e"

// image is the servers' image, built from the shipped base server
// image's Dockerfile, images/base/Dockerfile (§7.3.5).
const image = "tidepool-e2e-server:" + version

// run runs a command, failing the test with its output when it fails,
// and returns its trimmed stdout.
func run(t *testing.T, name string, args ...string) string {
	t.Helper()
	return runEnv(t, nil, name, args...)
}

func runEnv(t *testing.T, env []string, name string, args ...string) string {
	t.Helper()
	cmd := exec.Command(name, args...)
	cmd.Env = append(os.Environ(), env...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("%s %s: %v\nstdout:\n%s\nstderr:\n%s", name, strings.Join(args, " "), err, stdout.String(), stderr.String())
	}
	return strings.TrimSpace(stdout.String())
}

// dockerHost is the Docker the provider drives: DOCKER_HOST, or else the
// current docker context's endpoint, since the provider's script gets
// only the environment its declaration gives it.
func dockerHost(t *testing.T) string {
	t.Helper()
	if h := os.Getenv("DOCKER_HOST"); h != "" {
		return h
	}
	return run(t, "docker", "context", "inspect", "--format", "{{.Endpoints.docker.Host}}")
}

// agentAddrs returns the address the agent listener binds and the host
// the servers' agents reach it at. TIDEPOOL_E2E_AGENT_HOST and
// TIDEPOOL_E2E_AGENT_BIND set them; otherwise, on Linux, both are the
// default bridge's gateway, the host as containers see it, and elsewhere
// (Docker Desktop, OrbStack) the agents use host.docker.internal, which
// reaches the host's loopback.
func agentAddrs(t *testing.T) (bind, host string) {
	t.Helper()
	bind, host = os.Getenv("TIDEPOOL_E2E_AGENT_BIND"), os.Getenv("TIDEPOOL_E2E_AGENT_HOST")
	if host != "" {
		if bind == "" {
			bind = "0.0.0.0"
		}
		return bind, host
	}
	if runtime.GOOS != "linux" {
		return "127.0.0.1", "host.docker.internal"
	}
	gw := run(t, "docker", "network", "inspect", "bridge", "--format", "{{range .IPAM.Config}}{{.Gateway}}{{end}}")
	if net.ParseIP(gw) == nil {
		t.Fatalf("the bridge network's gateway %q isn't an address; set TIDEPOOL_E2E_AGENT_HOST", gw)
	}
	return gw, gw
}

// freePorts returns a port nothing listens on at each of hosts, in
// order. It holds every listener open until all are picked, so it
// never hands out one port twice.
func freePorts(t *testing.T, hosts ...string) []string {
	t.Helper()
	ports := make([]string, len(hosts))
	for i, host := range hosts {
		ln, err := net.Listen("tcp", net.JoinHostPort(host, "0"))
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		_, ports[i], _ = net.SplitHostPort(ln.Addr().String())
	}
	return ports
}

// build builds cmd/tidepool for goos and goarch into dir, statically so
// the agent runs on any image.
func build(t *testing.T, dir, goos, goarch string) string {
	t.Helper()
	bin := filepath.Join(dir, "tidepool")
	if goos == "windows" {
		bin += ".exe"
	}
	runEnv(t, []string{"CGO_ENABLED=0", "GOOS=" + goos, "GOARCH=" + goarch},
		"go", "build", "-ldflags", "-X main.Version="+version, "-o", bin, "../../cmd/tidepool")
	return bin
}

// binaries builds the server for this machine and the agent for the
// Docker daemon's platform, once when they are the same, and returns
// their paths.
func binaries(t *testing.T, arch string) (server, agent string) {
	t.Helper()
	agent = build(t, t.TempDir(), "linux", arch)
	if runtime.GOOS == "linux" && runtime.GOARCH == arch {
		return agent, agent
	}
	return build(t, t.TempDir(), runtime.GOOS, runtime.GOARCH), agent
}

// buildImage builds the servers' image from the shipped base server
// image's Dockerfile, around the agent, from a context laid out as
// GoReleaser's: linux/<arch>/tidepool.
func buildImage(t *testing.T, agent, arch string) {
	t.Helper()
	ctx := t.TempDir()
	dir := filepath.Join(ctx, "linux", arch)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(agent, filepath.Join(dir, "tidepool")); err != nil {
		b, rerr := os.ReadFile(agent)
		if rerr != nil {
			t.Fatal(rerr)
		}
		exectest.Write(t, filepath.Join(dir, "tidepool"), string(b))
	}
	df, err := filepath.Abs(filepath.Join("..", "..", "images", "base", "Dockerfile"))
	if err != nil {
		t.Fatal(err)
	}
	run(t, "docker", "build", "--quiet", "--platform", "linux/"+arch, "--tag", image, "--file", df, ctx)
}

// server is a running `tidepool server`.
type server struct {
	base    string // the HTTP listener's URL
	sshPort string
	dataDir string
	log     string // the file its output goes to
	cmd     *exec.Cmd
}

// startServer writes a configuration with the Docker example provider
// and a template of the suite's image, starts the server and waits for
// it to answer /healthz.
func startServer(t *testing.T, bin, agentBin, arch string) *server {
	t.Helper()
	dir := t.TempDir()
	data := filepath.Join(dir, "data")
	providers := filepath.Join(data, "providers")
	if err := os.MkdirAll(providers, 0o755); err != nil {
		t.Fatal(err)
	}
	// Scripts and the folders above them mustn't be writable by group or
	// others; t.TempDir's folders are 0700 under TMPDIR.
	script, err := os.ReadFile(filepath.Join("..", "..", "examples", "providers", "docker", "provider.sh"))
	if err != nil {
		t.Fatal(err)
	}
	exectest.Write(t, filepath.Join(providers, "docker.sh"), string(script))
	// The server hands this agent to servers of its platform (§7.6.4).
	bins := filepath.Join(dir, "agent")
	if err := os.MkdirAll(filepath.Join(bins, "linux", arch), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(agentBin, filepath.Join(bins, "linux", arch, "tidepool")); err != nil {
		t.Fatal(err)
	}

	bind, agentHost := agentAddrs(t)
	// agent_url needs the agent listener's port before the server starts,
	// so it can't use port 0. The HTTP listener binds before it, and on
	// port 0 could take the agent's port once it's free, so all three
	// ports are picked together instead.
	ports := freePorts(t, bind, "127.0.0.1", "127.0.0.1")
	agentPort := ports[0]
	s := &server{dataDir: data, log: filepath.Join(dir, "server.log")}
	httpAddr := net.JoinHostPort("127.0.0.1", ports[1])
	s.base = "http://" + httpAddr
	s.sshPort = ports[2]
	cfg := map[string]any{
		"server": map[string]any{
			"http_listen":    httpAddr,
			"metrics_listen": "off",
			"ssh_listen":     net.JoinHostPort("127.0.0.1", s.sshPort),
			"agent_listen":   net.JoinHostPort(bind, agentPort),
			"agent_url":      "https://" + net.JoinHostPort(agentHost, agentPort),
		},
		"storage": map[string]any{"data_dir": data},
		"auth":    map[string]any{"bootstrap_admin": "admin:" + tempPassword},
		"providers": []any{map[string]any{
			"name":   "docker",
			"type":   "script",
			"script": map[string]any{"path": "docker.sh"},
			"env": map[string]string{
				"PATH":                     os.Getenv("PATH"),
				"DOCKER_HOST":              dockerHost(t),
				"DOCKER_PROVIDER_SIZES":    "small=1:512m",
				"DOCKER_PROVIDER_RUNTIMES": "runc",
			},
		}},
		"templates": []any{map[string]any{
			"name":     templateName,
			"provider": "docker",
			"image":    image,
			"size":     "small",
			"arch":     arch,
			"regions":  []string{"local"},
			// The image runs the agent (§7.4.3).
			"agent_install": "prebaked",
			// The owner logs in directly too, recorded by the agent
			// (§7.12).
			"network":   map[string]any{"direct_access": true},
			"recording": "output",
		}, map[string]any{
			// Stop on idle (§7.7): only open sessions count, so a server
			// with none stops idleTimeout after its last one closed.
			"name":             idleTemplateName,
			"provider":         "docker",
			"image":            image,
			"size":             "small",
			"arch":             arch,
			"regions":          []string{"local"},
			"agent_install":    "prebaked",
			"idle_timeout":     idleTimeout.String(),
			"warnings":         []string{"5s"},
			"activity_signals": []string{"sessions"},
		}},
	}
	// YAML is a superset of JSON.
	b, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	config := filepath.Join(dir, "tidepool.yml")
	if err := os.WriteFile(config, b, 0o600); err != nil {
		t.Fatal(err)
	}

	out, err := os.Create(s.log)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = out.Close() })
	s.cmd = exec.Command(bin, "server")
	s.cmd.Env = append(os.Environ(), "TIDEPOOL_CONFIG="+config, "TIDEPOOL_AGENT_BINARIES_DIR="+bins)
	s.cmd.Stdout, s.cmd.Stderr = out, out
	if err := s.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.stop(t) })
	t.Cleanup(func() {
		if t.Failed() {
			b, _ := os.ReadFile(s.log)
			t.Logf("server log:\n%s", b)
		}
	})

	deadline := time.Now().Add(30 * time.Second)
	for {
		resp, err := http.Get(s.base + "/healthz")
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return s
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("the server didn't answer /healthz within 30s: %v", err)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// stop stops the server with SIGTERM, and kills it when it doesn't stop
// within 30 seconds.
func (s *server) stop(t *testing.T) {
	if s.cmd.ProcessState != nil {
		return
	}
	_ = s.cmd.Process.Signal(syscall.SIGTERM)
	done := make(chan error, 1)
	go func() { done <- s.cmd.Wait() }()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("tidepool server after SIGTERM: %v", err)
		}
	case <-time.After(30 * time.Second):
		_ = s.cmd.Process.Kill()
		t.Errorf("tidepool server didn't stop within 30s of SIGTERM; killed: %v", <-done)
	}
}

const (
	tempPassword = "a temporary password"
	password     = "the e2e admin's password"
	templateName = "e2e"
	// idleTemplateName's servers stop after idleTimeout without a
	// session.
	idleTemplateName = "e2e-idle"
	idleTimeout      = 10 * time.Second
)

// client calls the API as the signed-in admin.
type client struct {
	base string
	http *http.Client
}

// signIn signs in as the bootstrap admin and changes its temporary
// password.
func signIn(t *testing.T, base string) *client {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	c := &client{base: base, http: &http.Client{Jar: jar, Timeout: 30 * time.Second}}
	c.do(t, http.MethodPost, "/api/session", map[string]string{"username": "admin", "password": tempPassword}, http.StatusOK, nil)
	c.do(t, http.MethodPost, "/api/me/password", map[string]string{"new_password": password}, http.StatusNoContent, nil)
	return c
}

// do sends body as JSON, fails the test unless the answer has status
// want, and decodes it into out.
func (c *client) do(t *testing.T, method, path string, body any, want int, out any) {
	t.Helper()
	status, b := c.raw(t, method, path, body)
	if status != want {
		t.Fatalf("%s %s = %d, want %d\n%s", method, path, status, want, b)
	}
	if out != nil {
		if err := json.Unmarshal(b, out); err != nil {
			t.Fatalf("%s %s: %v\n%s", method, path, err, b)
		}
	}
}

// raw sends body as JSON and returns the answer's status and body.
func (c *client) raw(t *testing.T, method, path string, body any) (int, []byte) {
	t.Helper()
	var r io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		r = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, c.base+path, r)
	if err != nil {
		t.Fatal(err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	return resp.StatusCode, b
}

// eventually calls check every interval until it reports done, failing
// the test with its last message after timeout.
func eventually(t *testing.T, timeout time.Duration, what string, check func() (bool, string)) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		done, msg := check()
		if done {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s: not done within %s: %s", what, timeout, msg)
		}
		time.Sleep(500 * time.Millisecond)
	}
}

// dockerArch is the Docker daemon's architecture as Go names it.
func dockerArch(t *testing.T) string {
	t.Helper()
	arch := run(t, "docker", "version", "--format", "{{.Server.Arch}}")
	switch arch {
	case "amd64", "arm64":
		return arch
	case "x86_64":
		return "amd64"
	case "aarch64":
		return "arm64"
	}
	t.Fatalf("the Docker daemon's architecture %q isn't amd64 or arm64", arch)
	return ""
}

// sshKey makes an Ed25519 key with ssh-keygen and returns its private key
// file and its public key line.
func sshKey(t *testing.T, dir string) (string, string) {
	t.Helper()
	key := filepath.Join(dir, "id_ed25519")
	run(t, "ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "tidepool-e2e", "-f", key)
	pub, err := os.ReadFile(key + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	return key, strings.TrimSpace(string(pub))
}

// sshClient runs the OpenSSH client against the gateway.
type sshClient struct {
	port, key, knownHosts string
	// more are arguments that come before the others.
	more []string
}

// run runs command on the server named target through the gateway and
// returns its stdout and stderr.
func (c sshClient) run(target, command string) (string, string, error) {
	return c.runInput(context.Background(), target, nil, command)
}

// runInput is run with the command's input, none when it is nil, until
// ctx ends.
func (c sshClient) runInput(ctx context.Context, target string, in io.Reader, command string) (string, string, error) {
	cmd := exec.CommandContext(ctx, "ssh", append(slices.Clone(c.more), "-F", "none", "-p", c.port, "-i", c.key,
		"-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes", "-o", "ConnectTimeout=30",
		"-o", "UserKnownHostsFile="+c.knownHosts, "-o", "StrictHostKeyChecking=accept-new",
		"-o", "LogLevel=ERROR", target+"@127.0.0.1", command)...)
	var stdout, stderr bytes.Buffer
	cmd.Stdin, cmd.Stdout, cmd.Stderr = in, &stdout, &stderr
	err := cmd.Run()
	return stdout.String(), stderr.String(), err
}

// containerState returns a container's state (running, exited, ...), or
// "gone" when there is none.
func containerState(t *testing.T, name string) string {
	t.Helper()
	out, err := exec.Command("docker", "container", "inspect", "--format", "{{.State.Status}}", name).Output()
	if err != nil {
		return "gone"
	}
	return strings.TrimSpace(string(out))
}
