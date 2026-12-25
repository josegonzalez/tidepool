package commands

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/cli-skeleton/command"

	"github.com/josegonzalez/tidepool/internal/agent"
	"github.com/josegonzalez/tidepool/internal/agent/agenttest"
	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/exectest"
	"github.com/josegonzalez/tidepool/internal/logtest"
)

// TestServerSpawnReachesRunning runs `tidepool server` with a script
// provider and `tidepool agent --user-data` with the user-data the
// provider was given: the server goes from pending to bootstrapping as
// the create job runs, and to running once the agent bootstrapped it on
// a fake machine, each step in the progress log.
func TestServerSpawnReachesRunning(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	script := filepath.Join(dir, "provider.sh")
	exectest.Write(t, script, `#!/bin/sh
set -eu
case "$1" in
create)
  cat >"`+dir+`/create.json"
  printf '%s\n' '{"result":{"instance_id":"i-1","addresses":{"private":["10.0.0.1"]}}}'
  ;;
status)
  cat >/dev/null
  printf '%s\n' '{"result":{"state":"gone"}}'
  ;;
volume-*)
  cat >/dev/null
  exit 64
  ;;
*)
  cat >/dev/null
  printf '%s\n' '{"result":{}}'
  ;;
esac
`)
	st := newServerTest(t, `server:
  public_url: "https://localhost"
  http_listen: ":8282"
  metrics_listen: "off"
  agent_listen: "127.0.0.1:8443"
auth:
  bootstrap_admin: "ada:the first long password"
providers:
  - name: sh
    type: script
    script: { path: `+script+` }
templates:
  - name: go
    provider: sh
    image: tidepool-go
    regions: [local]
    setup_script: "echo hello"
`)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- st.cmd.run(ctx) }()
	st.nextListen(done)
	st.nextListen(done)
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("run = %v", err)
		}
	}()
	admin := &apiSession{t: t, base: "http://" + st.addr(":8282")}
	admin.do(http.MethodPost, "/api/session", gen.SignInRequest{Username: "ada", Password: "the first long password"}, nil, http.StatusOK)
	current := "the first long password"
	admin.do(http.MethodPost, "/api/me/password", gen.PasswordChange{CurrentPassword: &current, NewPassword: "a second long password"}, nil, http.StatusNoContent)

	var created gen.VMAction
	admin.do(http.MethodPost, "/api/vms", gen.VMCreate{}, &created, http.StatusAccepted)
	// The server's stream carries its progress live, and ends when the
	// session that opened it signs out.
	streamed := admin.stream("/api/vms/" + created.Vm.Id + "/stream")
	wait := func(state gen.VMState) gen.VM {
		t.Helper()
		var v gen.VM
		for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
			admin.do(http.MethodGet, "/api/vms/"+created.Vm.Id, nil, &v, http.StatusOK)
			if v.State == state {
				return v
			}
		}
		t.Fatalf("the server is %s, not %s; logs:\n%s", v.State, state, st.logs.String())
		return v
	}
	if v := wait("bootstrapping"); stringValue(v.InstanceId) != "i-1" {
		t.Fatalf("bootstrapping = %+v", v)
	}

	// The provider was given user-data the agent takes as it is.
	data, err := os.ReadFile(filepath.Join(dir, "create.json"))
	if err != nil {
		t.Fatal(err)
	}
	var req struct {
		UserData string `json:"user_data"`
	}
	if err := json.Unmarshal(data, &req); err != nil {
		t.Fatal(err)
	}
	userData := filepath.Join(dir, "user-data")
	if err := os.WriteFile(userData, []byte(req.UserData), 0o600); err != nil {
		t.Fatal(err)
	}
	agentAddr := st.addr("127.0.0.1:8443")
	machine := agenttest.New(t)
	ac := &AgentCommand{Meta: *command.NewMeta(t.Context(), "tidepool", "1.2.3"),
		userData: userData, stateDir: filepath.Join(dir, "state"), stdout: &logtest.Buffer{}, clock: st.cmd.clock,
		system: agent.HostSystem{Root: machine.Root, Command: machine.Run, Kill: machine.Kill},
		dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, agentAddr)
		}}
	actx, acancel := context.WithCancel(t.Context())
	adone := make(chan error, 1)
	go func() { adone <- ac.run(actx) }()
	v := wait("running")
	acancel()
	if err := <-adone; err != nil {
		t.Errorf("agent = %v", err)
	}
	if v.RunningSince == nil || !strings.Contains(st.logs.String(), "tunnel: open") || v.AgentLastSeenAt == nil ||
		stringValue(v.AgentVersion) != "1.2.3" {
		t.Errorf("running = %+v", v)
	}
	// The owner's account, its principal and sudo are on the machine,
	// and each step is in the progress log.
	if got := machine.Read(agent.PrincipalsDir + "/ada"); got != "tidepool:"+v.Id+":ada\n" {
		t.Errorf("principals = %q", got)
	}
	if got := machine.Read(agent.SudoersFile); got != "ada ALL=(ALL) NOPASSWD:ALL\n" {
		t.Errorf("sudoers = %q", got)
	}
	var evs gen.VMEventList
	admin.do(http.MethodGet, "/api/vms/"+created.Vm.Id+"/events", nil, &evs, http.StatusOK)
	var steps []string
	for _, e := range evs.Items {
		if e.Kind == "step" {
			steps = append(steps, string(*e.Step)+" "+string(*e.Status))
		}
	}
	if want := []string{"sshd started", "sshd succeeded", "setup_script started", "setup_script succeeded", "account started",
		"account succeeded"}; strings.Join(steps, ",") != strings.Join(want, ",") {
		t.Errorf("steps = %v", steps)
	}

	// Terminating it destroys the instance and revokes the agent.
	admin.do(http.MethodDelete, "/api/vms/"+created.Vm.Id, nil, &created, http.StatusAccepted)
	wait("terminated")

	admin.do(http.MethodDelete, "/api/session", nil, nil, http.StatusNoContent)
	body := <-streamed
	for _, want := range []string{`"status":"succeeded","step":"sshd"`, "event: state\ndata: {", `"state":"running"`, `"state":"terminated"`} {
		if !strings.Contains(body, want) {
			t.Errorf("the stream lacks %s: %s", want, body)
		}
	}
}
