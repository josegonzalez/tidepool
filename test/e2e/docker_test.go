//go:build e2e

package e2e

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/josegonzalez/tidepool/internal/api/gen"
)

// suite is what the steps share: the server, the admin's API client and
// OpenSSH set up for the gateway, and the Tidepool server the steps act
// on.
type suite struct {
	srv *server
	// bin is the tidepool binary, for the CLI.
	bin string
	api *client
	ssh sshClient
	vm  gen.VM
	// sessions counts the gateway sessions to vm so far.
	sessions int
	// login is the owner's account on vm, and dir a folder for the
	// suite's files.
	login, dir string
	// installation is the Tidepool installation's id, from the
	// container's labels, so the cleanup finds the volumes it made.
	installation string
	// others counts the steps in apart whose server hasn't been given
	// its volumes yet.
	others sync.WaitGroup
}

// step is one stage of the suite. Steps run in order against one server,
// each after the ones before it passed.
type step struct {
	name string
	run  func(t *testing.T, s *suite)
}

// steps is the suite's steps on its own server, one after another. Later
// milestones add theirs in place.
var steps = []step{
	{"create", stepCreate},
	{"connect", stepConnect},
	{"recording", stepRecording},
	{"starts", stepStarts},
	{"devcontainer", stepDevcontainer},
	{"direct", stepDirect},
	{"sharing", stepSharing},
	{"sshd restart", stepSSHDRestart},
	{"stop", stepStop},
	{"start", stepStart},
	{"reconnect", stepConnectCLI},
	{"recreate", stepRecreate},
	{"terminate", stepTerminate},
}

// apartStep is a step that makes a server, or containers, of its own and
// leaves the suite's server alone. It calls placed once its server has
// its volumes.
type apartStep struct {
	name string
	run  func(t *testing.T, s *suite, placed func())
}

// apart is the steps that run beside steps once the suite's server is
// created, since most of their time is waiting: for a server to start,
// for an idle timeout, for a job. The e2e task lets them all run at once,
// however few cores there are. The owner's home volume is on one
// server at a time, so their servers start while the suite's holds it
// and get a home of their own, as they would after it in order, and
// stepRecreate lets go of it only after each called placed.
var apart = []apartStep{
	{"job", stepJob},
	{"stop on idle", stepIdle},
	{"registered host", stepHost},
	{"host settings refused", stepHostRefused},
	{"host settings reloads", stepHostReloads},
}

// TestDocker runs the steps against the real server, the Docker example
// provider and the local Docker, and beside them stepConnections, which
// needs only the servers' image.
func TestDocker(t *testing.T) {
	if _, err := exec.LookPath("docker"); err != nil {
		t.Fatal("the docker CLI isn't installed")
	}
	if _, err := exec.LookPath("ssh"); err != nil {
		t.Fatal("the OpenSSH client isn't installed")
	}
	arch := dockerArch(t)
	serverBin, agentBin := binaries(t, arch)
	buildImage(t, agentBin, arch)
	t.Run("beside", func(t *testing.T) {
		t.Run("connections", func(t *testing.T) {
			t.Parallel()
			stepConnections(t)
		})
		t.Run("steps", func(t *testing.T) {
			t.Parallel()
			runSteps(t, serverBin, agentBin, arch)
		})
	})
}

// runSteps starts the server and creates the suite's server on it, which
// then goes through the rest of steps in order while the steps in apart
// run beside it on servers of their own.
func runSteps(t *testing.T, serverBin, agentBin, arch string) {
	srv := startServer(t, serverBin, agentBin, arch)
	dir := t.TempDir()
	s := &suite{srv: srv, api: signIn(t, srv.base), dir: dir, bin: serverBin}
	key, pub := sshKey(t, dir)
	s.api.do(t, http.MethodPost, "/api/me/keys", map[string]string{"public_key": pub}, http.StatusCreated, nil)
	s.ssh = sshClient{port: srv.sshPort, key: key, knownHosts: dir + "/known_hosts"}
	t.Cleanup(func() { s.cleanup(t) })

	create, rest := steps[0], steps[1:]
	if !t.Run(create.name, func(t *testing.T) { create.run(t, s) }) {
		t.FailNow()
	}
	s.others.Add(len(apart))
	// The group returns once its parallel subtests have ended, so the
	// cleanups above run after every step.
	t.Run("then", func(t *testing.T) {
		t.Run("server", func(t *testing.T) {
			t.Parallel()
			for _, st := range rest {
				if !t.Run(st.name, func(t *testing.T) { st.run(t, s) }) {
					t.FailNow()
				}
			}
		})
		for _, st := range apart {
			t.Run(st.name, func(t *testing.T) {
				t.Parallel()
				// A step that fails before its server is placed
				// doesn't hold the suite's server back.
				placed := sync.OnceFunc(s.others.Done)
				defer placed()
				st.run(t, s, placed)
			})
		}
	})
}

// container is the Docker container of the suite's server: the name in
// its instance id, <host>:<name>.
func (s *suite) container(t *testing.T) string {
	t.Helper()
	if s.vm.InstanceId == nil {
		t.Fatal("the server has no instance id")
	}
	_, name, ok := strings.Cut(*s.vm.InstanceId, ":")
	if !ok {
		t.Fatalf("instance id %q isn't <host>:<name>", *s.vm.InstanceId)
	}
	return name
}

// cleanup logs what helps tell why a run failed, and removes the
// containers and volumes of the suite's server whatever happened.
func (s *suite) cleanup(t *testing.T) {
	if s.vm.Id == "" {
		return
	}
	if t.Failed() {
		var events gen.VMEventList
		if status, b := s.api.raw(t, http.MethodGet, "/api/vms/"+s.vm.Id+"/events", nil); status == http.StatusOK && json.Unmarshal(b, &events) == nil {
			var log strings.Builder
			for _, e := range events.Items {
				fmt.Fprintf(&log, "%s %s %s\n", e.At.Format(time.TimeOnly), e.Kind, e.Detail)
			}
			t.Logf("server events:\n%s", log.String())
		}
		if s.vm.InstanceId != nil {
			out, _ := exec.Command("docker", "logs", "--tail", "200", s.container(t)).CombinedOutput()
			t.Logf("container log:\n%s", out)
		}
	}
	label := "label=tidepool.vm=" + s.vm.Id
	out, err := exec.Command("docker", "container", "ls", "--all", "--quiet", "--filter", label).Output()
	if err == nil {
		if ids := strings.Fields(string(out)); len(ids) > 0 {
			_ = exec.Command("docker", append([]string{"container", "rm", "--force", "--volumes"}, ids...)...).Run()
		}
	}
	// Terminate keeps the volumes (§7.9); the suite's go at the end.
	if s.installation == "" {
		return
	}
	out, err = exec.Command("docker", "volume", "ls", "--quiet", "--filter", "label=tidepool.installation="+s.installation).Output()
	if err == nil {
		if names := strings.Fields(string(out)); len(names) > 0 {
			_ = exec.Command("docker", append([]string{"volume", "rm", "--force"}, names...)...).Run()
		}
	}
}

// get reads the server again.
func (s *suite) get(t *testing.T) gen.VM {
	t.Helper()
	s.api.do(t, http.MethodGet, "/api/vms/"+s.vm.Id, nil, http.StatusOK, &s.vm)
	return s.vm
}

// waitState waits for the server to reach state, failing at once when it
// fails.
func (s *suite) waitState(t *testing.T, state gen.VMState, timeout time.Duration) {
	t.Helper()
	eventually(t, timeout, "the server becoming "+string(state), func() (bool, string) {
		v := s.get(t)
		if v.State == gen.VMStateFailed && state != gen.VMStateFailed {
			msg := ""
			if v.Error != nil {
				msg = *v.Error
			}
			t.Fatalf("the server failed: %s", msg)
		}
		return v.State == state, "it is " + string(v.State)
	})
}

// stepCreate creates a server from the template, and waits for its agent
// to join and finish the bootstrap.
func stepCreate(t *testing.T, s *suite) {
	// The owner's setup script (§7.20.1) runs in the new home, as them.
	s.api.do(t, http.MethodPut, "/api/me/dotfiles", map[string]string{"script": dotfilesScript}, http.StatusOK, nil)
	var created gen.VMAction
	s.api.do(t, http.MethodPost, "/api/vms", map[string]string{"name": "e2e", "template": templateName}, http.StatusAccepted, &created)
	s.vm = created.Vm
	s.waitState(t, gen.VMStateRunning, 3*time.Minute)
	if s.vm.AgentVersion == nil || *s.vm.AgentVersion != version {
		t.Errorf("agent version = %v, want %s", s.vm.AgentVersion, version)
	}
	if st := containerState(t, s.container(t)); st != "running" {
		t.Errorf("the container is %s, want running", st)
	}
	// Every bootstrap step succeeded.
	var events gen.VMEventList
	s.api.do(t, http.MethodGet, "/api/vms/"+s.vm.Id+"/events", nil, http.StatusOK, &events)
	succeeded := map[gen.BootstrapStep]bool{}
	for _, e := range events.Items {
		if e.Kind == "step" && e.Step != nil && e.Status != nil && *e.Status == gen.BootstrapStatusSucceeded {
			succeeded[*e.Step] = true
		}
	}
	for _, want := range []gen.BootstrapStep{gen.Mounts, gen.Sshd, gen.Account, gen.StepDotfiles} {
		if !succeeded[want] {
			t.Errorf("no succeeded %s step in the events: %+v", want, events.Items)
		}
	}
	// The agent started sshd (§7.3.5): the image runs no sshd of its own.
	started := false
	for _, e := range events.Items {
		if e.Kind == "step" && e.Step != nil && *e.Step == gen.Sshd && strings.HasSuffix(e.Detail, "; started sshd") {
			started = true
		}
	}
	if !started {
		t.Errorf("the sshd step didn't start sshd: %+v", events.Items)
	}
	// The container made its own host key, and sshd left the agent's
	// process for tini, PID 1, to reap.
	name := s.container(t)
	// The setup script ran as the owner, in their home, never as root.
	ran := strings.Fields(dockerExec(t, name, "sh", "-c", `cat /home/*/.dotfiles-ran && stat -c %U /home/*/.dotfiles-ran`))
	if len(ran) != 3 || ran[0] == "root" || ran[0] != ran[2] || ran[1] != "/home/"+ran[0] {
		t.Errorf("the setup script left %q, want the owner's login, their home and the file's owner", ran)
	}
	// Running them again is the server's own (§7.20.1): the request is
	// answered at once, and the run's lines come to the progress log.
	dockerExec(t, name, "sh", "-c", "rm /home/*/.dotfiles-ran")
	var again gen.DotfilesRunStarted
	s.api.do(t, http.MethodPost, "/api/vms/"+s.vm.Id+"/dotfiles/run", nil, http.StatusAccepted, &again)
	eventually(t, time.Minute, "the end of the dotfiles run", func() (bool, string) {
		var evs gen.VMEventList
		s.api.do(t, http.MethodGet, "/api/vms/"+s.vm.Id+"/events", nil, http.StatusOK, &evs)
		for _, e := range evs.Items {
			if e.Id > again.EventId && e.Step != nil && *e.Step == gen.StepDotfiles && e.Status != nil && *e.Status != gen.BootstrapStatusStarted {
				return *e.Status == gen.BootstrapStatusSucceeded, "it " + string(*e.Status) + ": " + e.Detail
			}
		}
		return false, "it hasn't ended"
	})
	dockerExec(t, name, "sh", "-c", "test -s /home/*/.dotfiles-ran")
	s.installation = dockerInspect(t, name, `{{index .Config.Labels "tidepool.installation"}}`)
	dockerExec(t, name, "test", "-s", "/etc/ssh/ssh_host_ed25519_key")
	// sshd logs to the agent's state folder, and takes no passwords.
	dockerExec(t, name, "test", "-f", "/var/lib/tidepool-agent/sshd.log")
	if got := dockerExec(t, name, "sh", "-c", "sshd -T | grep -x 'passwordauthentication no'"); got == "" {
		t.Error("sshd allows passwords")
	}
	if ppid := dockerExec(t, name, "sh", "-c", `ps -o ppid= -p "$(cat /run/sshd.pid)"`); ppid != "1" {
		t.Errorf("sshd's parent is %q, want 1", ppid)
	}
}

// stepSSHDRestart kills sshd, waits for the agent to start it again, and
// connects through the gateway.
func stepSSHDRestart(t *testing.T, s *suite) {
	name := s.container(t)
	before := dockerExec(t, name, "cat", "/run/sshd.pid")
	dockerExec(t, name, "kill", before)
	eventually(t, time.Minute, "the agent starting sshd again", func() (bool, string) {
		out, err := exec.Command("docker", "exec", name, "sh", "-c", `pid=$(cat /run/sshd.pid) && kill -0 "$pid" && echo "$pid"`).Output()
		pid := strings.TrimSpace(string(out))
		return err == nil && pid != "" && pid != before, "sshd's pid is " + pid
	})
	stepConnect(t, s)
}

// dockerExec runs a command in the container and returns its trimmed
// output.
func dockerExec(t *testing.T, name string, args ...string) string {
	t.Helper()
	return run(t, "docker", append([]string{"exec", name}, args...)...)
}

// dotfilesScript is the owner's setup script: it leaves who ran it, and
// where, in their home.
const dotfilesScript = `printf '%s\n%s\n' "$(id -un)" "$PWD" > "$HOME/.dotfiles-ran"
`

// marker is what the command prints; the command line holds the sum, not
// its result, so the output can only come from the server's shell.
const (
	markerCommand = "echo tidepool-e2e-$((6*7)) && id -un"
	marker        = "tidepool-e2e-42"
)

// stepConnect runs a command on the server through the gateway with the
// OpenSSH client.
func stepConnect(t *testing.T, s *suite) {
	checkInput(t, s)
	stdout, stderr, err := s.ssh.run(s.vm.Name, markerCommand)
	if err != nil {
		t.Fatalf("ssh %s: %v\nstdout:\n%s\nstderr:\n%s", s.vm.Name, err, stdout, stderr)
	}
	s.sessions++
	lines := strings.Split(strings.TrimSpace(stdout), "\n")
	if len(lines) != 2 || lines[0] != marker || lines[1] == "root" || lines[1] == "" {
		t.Fatalf("ssh printed %q, want %s and the owner's login\nstderr:\n%s", stdout, marker, stderr)
	}
	s.login = lines[1]
}

// checkInput checks that a command on the server reads the user's input
// and its end, also when it is empty and ends at once.
func checkInput(t *testing.T, s *suite) {
	t.Helper()
	for _, in := range []string{"", "\n\nx"} {
		ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
		out, stderr, err := s.ssh.runInput(ctx, s.vm.Name, strings.NewReader(in), "cat; echo ended")
		cancel()
		s.sessions++
		if err != nil || out != in+"ended\n" {
			t.Fatalf("cat of %q printed %q, %v\nstderr:\n%s", in, out, err, stderr)
		}
	}
}

// stepRecording finds the session, waits for its recording to be kept,
// and reads the .cast as a player does: an asciicast v2 header, then
// events in time order whose output holds what the command printed.
func stepRecording(t *testing.T, s *suite) {
	var sess gen.Session
	eventually(t, 30*time.Second, "the session's recording", func() (bool, string) {
		var page gen.SessionPage
		s.api.do(t, http.MethodGet, "/api/sessions?server="+url.QueryEscape(s.vm.Id), nil, http.StatusOK, &page)
		if len(page.Items) != s.sessions {
			return false, fmt.Sprintf("%d sessions, want %d", len(page.Items), s.sessions)
		}
		sess = page.Items[0]
		if sess.EndedAt == nil || sess.Recording == nil || sess.Recording.State != gen.RecordingStateLocal {
			return false, fmt.Sprintf("the session is %+v", sess)
		}
		return true, ""
	})
	if sess.Command == nil || *sess.Command != markerCommand {
		t.Errorf("the session's command = %v, want %q", sess.Command, markerCommand)
	}
	if sess.ExitStatus == nil || *sess.ExitStatus != 0 {
		t.Errorf("the session's exit status = %v, want 0", sess.ExitStatus)
	}
	if sess.Recording.Incomplete {
		t.Error("the recording is incomplete")
	}

	status, b := s.api.raw(t, http.MethodGet, "/api/recordings/"+sess.Recording.Id+".cast", nil)
	if status != http.StatusOK {
		t.Fatalf("GET the recording = %d\n%s", status, b)
	}
	output := playCast(t, string(b))
	if !strings.Contains(output, marker) {
		t.Errorf("the recording's output %q doesn't hold %s", output, marker)
	}
}

// stepStarts: a session channel starts one thing. sshd would take a
// command after a subsystem it doesn't have, and the session's row would
// still name that one. A client that sends a command, its input and the
// channel's close without waiting for an answer has the command read all
// of the input.
func stepStarts(t *testing.T, s *suite) {
	c := gatewayClient(t, s, s.vm.Name)
	defer func() { _ = c.Close() }()
	sess, err := c.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	if err := sess.RequestSubsystem("tidepool-e2e-none"); err == nil {
		t.Error("sshd started a subsystem it doesn't have")
	}
	if out, err := sess.CombinedOutput("echo ran"); err == nil || len(out) > 0 {
		t.Errorf("a command after a refused subsystem printed %q, %v", out, err)
	}
	_ = sess.Close()

	const file = "/tmp/tidepool-e2e-input"
	want := strings.Repeat("some input\n", 20_000)
	ch, reqs, err := c.OpenChannel("session", nil)
	if err != nil {
		t.Fatal(err)
	}
	go ssh.DiscardRequests(reqs)
	if _, err := ch.SendRequest("exec", false, ssh.Marshal(struct{ Command string }{"cat > " + file})); err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(ch, want); err != nil {
		t.Fatal(err)
	}
	if err := ch.Close(); err != nil {
		t.Fatal(err)
	}
	eventually(t, 10*time.Second, "the command reading its input", func() (bool, string) {
		out, _ := exec.Command("docker", "exec", s.container(t), "cat", file).Output()
		return string(out) == want, fmt.Sprintf("it read %d bytes of %d", len(out), len(want))
	})
}

// playCast checks an asciicast v2 recording and returns its output.
func playCast(t *testing.T, cast string) string {
	t.Helper()
	lines := bufio.NewScanner(strings.NewReader(cast))
	lines.Buffer(nil, 1<<20)
	if !lines.Scan() {
		t.Fatal("the recording is empty")
	}
	var header struct {
		Version int `json:"version"`
		Width   int `json:"width"`
		Height  int `json:"height"`
	}
	if err := json.Unmarshal(lines.Bytes(), &header); err != nil {
		t.Fatalf("the recording's header %q: %v", lines.Text(), err)
	}
	if header.Version != 2 || header.Width <= 0 || header.Height <= 0 {
		t.Errorf("the recording's header = %+v, want version 2 and a size", header)
	}
	var out strings.Builder
	last := 0.0
	for lines.Scan() {
		var ev []any
		if err := json.Unmarshal(lines.Bytes(), &ev); err != nil || len(ev) != 3 {
			t.Fatalf("the recording's event %q isn't [time, code, data]: %v", lines.Text(), err)
		}
		at, ok1 := ev[0].(float64)
		code, ok2 := ev[1].(string)
		data, ok3 := ev[2].(string)
		if !ok1 || !ok2 || !ok3 {
			t.Fatalf("the recording's event %q isn't [time, code, data]", lines.Text())
		}
		if at < last {
			t.Errorf("the recording's event at %v comes after one at %v", at, last)
		}
		last = at
		if code == "o" {
			out.WriteString(data)
		}
	}
	if err := lines.Err(); err != nil {
		t.Fatal(err)
	}
	return out.String()
}

// stepStop stops the server: its container stops and is kept.
func stepStop(t *testing.T, s *suite) {
	s.api.do(t, http.MethodPost, "/api/vms/"+s.vm.Id+"/stop", nil, http.StatusAccepted, nil)
	s.waitState(t, gen.VMStateStopped, 2*time.Minute)
	if st := containerState(t, s.container(t)); st != "exited" {
		t.Errorf("the stopped server's container is %s, want exited", st)
	}
}

// stepStart starts the stopped server, in the same container, and waits
// for its agent to join again.
func stepStart(t *testing.T, s *suite) {
	before := s.container(t)
	s.api.do(t, http.MethodPost, "/api/vms/"+s.vm.Id+"/start", nil, http.StatusAccepted, nil)
	s.waitState(t, gen.VMStateRunning, 3*time.Minute)
	if after := s.container(t); after != before {
		t.Errorf("the started server's container is %s, want %s", after, before)
	}
	if st := containerState(t, before); st != "running" {
		t.Errorf("the started server's container is %s, want running", st)
	}
}

// stepRecreate writes a file to the home and data volumes, terminates
// the server and creates it again with its name, and reads the files
// back: the new server got both volumes again (§7.9).
func stepRecreate(t *testing.T, s *suite) {
	write := `echo kept-home > "$HOME/kept.txt" && echo kept-data > /workspace/kept.txt && ls -ld "$HOME" /workspace`
	if stdout, stderr, err := s.ssh.run(s.vm.Name, write); err != nil {
		t.Fatalf("ssh %s: %v\nstdout:\n%s\nstderr:\n%s", s.vm.Name, err, stdout, stderr)
	}
	s.sessions++
	before := volumeIDs(s.get(t))
	if before["home"] == "" || before["data"] == "" {
		t.Fatalf("the server's volumes = %+v", before)
	}
	old := s.container(t)
	// A server created while this one is gone would take the home volume.
	s.others.Wait()
	stepTerminate(t, s)
	var created gen.VMAction
	s.api.do(t, http.MethodPost, "/api/vms", map[string]string{"name": "e2e", "template": templateName}, http.StatusAccepted, &created)
	s.vm, s.sessions = created.Vm, 0
	s.waitState(t, gen.VMStateRunning, 3*time.Minute)
	if s.container(t) == old {
		t.Fatalf("the new server has the old container %s", old)
	}
	if after := volumeIDs(s.get(t)); after["home"] != before["home"] || after["data"] != before["data"] {
		t.Errorf("the new server's volumes are %+v, want %+v", after, before)
	}
	stdout, stderr, err := s.ssh.run(s.vm.Name, `cat "$HOME/kept.txt" /workspace/kept.txt`)
	if err != nil {
		t.Fatalf("ssh %s: %v\nstdout:\n%s\nstderr:\n%s", s.vm.Name, err, stdout, stderr)
	}
	s.sessions++
	if got := strings.Fields(stdout); len(got) != 2 || got[0] != "kept-home" || got[1] != "kept-data" {
		t.Errorf("the files read %q, want kept-home and kept-data", stdout)
	}
}

// dockerInspect is what the container's inspect format prints.
func dockerInspect(t *testing.T, name, format string) string {
	t.Helper()
	return run(t, "docker", "container", "inspect", "--format", format, name)
}

// volumeIDs are the server's volumes' ids, by kind.
func volumeIDs(v gen.VM) map[string]string {
	out := map[string]string{}
	if v.Volumes != nil {
		for _, vol := range *v.Volumes {
			out[string(vol.Kind)] = vol.Id
		}
	}
	return out
}

// stepTerminate terminates the server: its container goes.
func stepTerminate(t *testing.T, s *suite) {
	name := s.container(t)
	s.api.do(t, http.MethodDelete, "/api/vms/"+s.vm.Id, nil, http.StatusAccepted, nil)
	s.waitState(t, gen.VMStateTerminated, 2*time.Minute)
	if st := containerState(t, name); st != "gone" {
		t.Errorf("the terminated server's container is %s, want gone", st)
	}
}

// stepIdle creates a second server from the idle template, holds a
// session open longer than its idle timeout, and then waits for the
// server to stop on its own once no session is open (§7.7).
func stepIdle(t *testing.T, s *suite, placed func()) {
	idle := &suite{srv: s.srv, api: s.api, ssh: s.ssh}
	t.Cleanup(func() { idle.cleanup(t) })
	var created gen.VMAction
	s.api.do(t, http.MethodPost, "/api/vms", map[string]string{"name": "e2e-idle", "template": idleTemplateName},
		http.StatusAccepted, &created)
	idle.vm = created.Vm
	idle.waitState(t, gen.VMStateRunning, 3*time.Minute)
	placed()
	// An open gateway session keeps the server active past its idle
	// timeout.
	hold := idleTimeout + 5*time.Second
	if stdout, stderr, err := s.ssh.run(idle.vm.Name, fmt.Sprintf("sleep %d", int(hold.Seconds()))); err != nil {
		t.Fatalf("ssh %s: %v\nstdout:\n%s\nstderr:\n%s", idle.vm.Name, err, stdout, stderr)
	}
	if v := idle.get(t); v.State != gen.VMStateRunning {
		t.Fatalf("the server is %s right after a session longer than its idle timeout, want running", v.State)
	}
	closed := time.Now()
	idle.waitState(t, gen.VMStateStopped, 2*time.Minute)
	if took := time.Since(closed); took < idleTimeout-2*time.Second {
		t.Errorf("the server stopped %s after its session closed, before its idle timeout of %s", took, idleTimeout)
	}
	if st := containerState(t, idle.container(t)); st != "exited" {
		t.Errorf("the idle server's container is %s, want exited", st)
	}
	// The system stopped it for being idle.
	var page gen.AuditEventPage
	s.api.do(t, http.MethodGet, "/api/admin/audit?q="+url.QueryEscape("action:vm.stop"), nil, http.StatusOK, &page)
	found := false
	for _, e := range page.Items {
		if e.Target != nil && e.Target.Id != nil && *e.Target.Id == idle.vm.Id {
			found = e.Actor.Kind == gen.AuditActorKindSystem && e.Details != nil && (*e.Details)["reason"] == "idle"
			break
		}
	}
	if !found {
		t.Errorf("no vm.stop audit entry by the system for being idle: %+v", page.Items)
	}
	s.api.do(t, http.MethodDelete, "/api/vms/"+idle.vm.Id, nil, http.StatusAccepted, nil)
	idle.waitState(t, gen.VMStateTerminated, 2*time.Minute)
}
