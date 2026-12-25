package vmsapi_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/dotfiles"
	"github.com/josegonzalez/tidepool/internal/pki"
	"github.com/josegonzalez/tidepool/internal/tunnel"
	"github.com/josegonzalez/tidepool/internal/vms"
	"github.com/josegonzalez/tidepool/internal/vms/vmsapi"
	"github.com/josegonzalez/tidepool/internal/vms/vmstest"
)

func TestAgentDotfilesRoute(t *testing.T) {
	t.Parallel()
	e := newAgentEnv(t)
	if _, err := e.Dotfiles.Set(e.Ctx, vmstest.Ada, dotfiles.Settings{Repo: "https://example.com/ada/dotfiles.git", Command: "make",
		Script: "echo <hi> && true\n"}); err != nil {
		t.Fatal(err)
	}
	v := e.serverOf(t, "go-dev")
	c := e.agent(t, v.ID)
	resp := e.get(t, c, "/agent/dotfiles")
	var d gen.AgentDotfiles
	if resp.StatusCode != http.StatusOK || json.Unmarshal(resp.Body, &d) != nil || d.Repo != "https://example.com/ada/dotfiles.git" ||
		d.Command != "make" || d.Script != "echo <hi> && true\n" || resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("dotfiles = %d %s", resp.StatusCode, resp.Body)
	}
	// A broken store answers 500, and a terminated server's agent has
	// none.
	if _, err := e.Store.DB().Exec(`ALTER TABLE user_dotfiles RENAME TO gone`); err != nil {
		t.Fatal(err)
	}
	if resp := e.get(t, c, "/agent/dotfiles"); resp.StatusCode != http.StatusInternalServerError {
		t.Errorf("broken = %d %s", resp.StatusCode, resp.Body)
	}
	e.Store.DB().Exec(`UPDATE vms SET state = 'terminated' WHERE id = ?`, v.ID) //nolint:errcheck
	if resp := e.get(t, c, "/agent/dotfiles"); resp.StatusCode != http.StatusNotFound || !strings.Contains(string(resp.Body), "unknown_server") {
		t.Errorf("terminated = %d %s", resp.StatusCode, resp.Body)
	}
	// A host's agent isn't a server's.
	k, csr := agentKey(t)
	hc, err := e.PKI.IssueAgent(pki.Identity{Kind: pki.KindHost, ID: "h1"}, csr)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.Store.DB().Exec(`INSERT INTO agent_certs (serial, agent_kind, agent_id, not_before, not_after, issued_at)
		VALUES (?, 'host', 'h1', ?, ?, ?)`, hc.Serial, hc.NotBefore, hc.NotAfter, e.Clock.Now()); err != nil {
		t.Fatal(err)
	}
	if resp := e.get(t, e.client(k, hc.PEM), "/agent/dotfiles"); resp.StatusCode != http.StatusForbidden ||
		!strings.Contains(string(resp.Body), "not_a_server") {
		t.Errorf("host = %d %s", resp.StatusCode, resp.Body)
	}
}

func TestRunDotfilesRoute(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	v := h.create("ada", `{"template":"go-dev"}`)
	h.RunAll()
	if err := h.Bootstrap(v.Vm.Id); err != nil {
		t.Fatal(err)
	}
	path := "/api/vms/" + v.Vm.Id + "/dotfiles/run"
	// The agent isn't connected.
	if resp := h.expect("ada", http.MethodPost, path, "", http.StatusConflict); code(t, resp) != "conflict" ||
		!strings.Contains(string(resp.Body), "no tunnel") {
		t.Errorf("no tunnel = %s", resp.Body)
	}
	// The agent takes each run, and has it under way until it ends.
	var asked []int64
	busy, answer := false, vms.DotfilesStarted
	var failure error
	h.DotfilesRun = func(_ context.Context, _ string, run int64) (vms.AgentAnswer, error) {
		if run == 0 {
			if busy {
				return vms.AgentAnswer{State: vms.DotfilesTaken}, nil
			}
			return vms.AgentAnswer{State: vms.DotfilesIdle}, nil
		}
		asked = append(asked, run)
		return vms.AgentAnswer{State: answer}, failure
	}
	// The run is started, and the answer names the line its own follow.
	var out gen.DotfilesRunStarted
	h.expect("ada", http.MethodPost, path, "", http.StatusAccepted).JSON(t, &out)
	evs, err := h.Service.Events(t.Context(), v.Vm.Id)
	if err != nil {
		t.Fatal(err)
	}
	if last := evs[len(evs)-1]; out.EventId != last.ID || last.Step != vms.StepDotfiles || last.Status != vms.StatusStarted ||
		len(asked) != 1 || asked[0] != out.EventId {
		t.Errorf("started = %+v, last line %+v, the agent was asked for %v", out, last, asked)
	}
	busy = true
	// One run at a time on a server, until the agent says it ended: its
	// messages are the run's lines.
	if resp := h.expect("ada", http.MethodPost, path, "", http.StatusConflict); code(t, resp) != "conflict" ||
		!strings.Contains(string(resp.Body), "under way") {
		t.Errorf("a second run = %s", resp.Body)
	}
	msgs := vmsapi.AgentMessages(h.Service)
	if msgs[tunnel.MessageDotfiles].MaxBody != tunnel.MaxDotfilesBody {
		t.Errorf("the dotfiles message's limit = %d", msgs[tunnel.MessageDotfiles].MaxBody)
	}
	vm := pki.Identity{Kind: pki.KindVM, ID: v.Vm.Id}
	send := func(body string) error {
		body = strings.Replace(body, "{", fmt.Sprintf(`{"run":%d,`, asked[len(asked)-1]), 1)
		return msgs[tunnel.MessageDotfiles].Handle(t.Context(), vm, json.RawMessage(body))
	}
	if err := send(`{"status":"started","detail":"the setup script"}`); err != nil {
		t.Fatal(err)
	}
	// A message of another run, or of none, isn't this run's line.
	for _, body := range []string{`{"run":1,"status":"failed","detail":"another run's"}`, `{"status":"failed","detail":"no run's"}`} {
		if err := msgs[tunnel.MessageDotfiles].Handle(t.Context(), vm, json.RawMessage(body)); err != nil {
			t.Fatal(err)
		}
	}
	if evs, _ := h.Service.Events(t.Context(), v.Vm.Id); evs[len(evs)-1].Detail != "the setup script" {
		t.Errorf("another run's message was written: %+v", evs[len(evs)-1])
	}
	if err := send(`{"status":"failed","detail":"the setup script failed: exit status 1\nboom"}`); err != nil {
		t.Fatal(err)
	}
	busy = false
	if err := send(`{"status":"retrying"}`); !errors.Is(err, tunnel.ErrProtocol) {
		t.Errorf("a status that isn't a run's = %v", err)
	}
	var list gen.VMEventList
	h.expect("ada", http.MethodGet, "/api/vms/"+v.Vm.Id+"/events", "", http.StatusOK).JSON(t, &list)
	if last := list.Items[len(list.Items)-1]; last.Id <= out.EventId || last.Step == nil || *last.Step != gen.StepDotfiles ||
		*last.Status != gen.BootstrapStatusFailed || last.Detail != "the setup script failed: exit status 1\nboom" {
		t.Errorf("the run's last line = %+v", last)
	}
	h.expect("ada", http.MethodPost, path, "", http.StatusAccepted)
	if err := send(`{"status":"succeeded"}`); err != nil {
		t.Fatal(err)
	}
	// Bob sees no server of ada's; an admin isn't another's server's
	// owner.
	h.expect("bob", http.MethodPost, path, "", http.StatusNotFound)
	b := h.create("bob", `{"template":"go-dev"}`)
	h.expect("ada", http.MethodPost, "/api/vms/"+b.Vm.Id+"/dotfiles/run", "", http.StatusForbidden)
	// A server that isn't running yet has no agent to run them.
	if resp := h.expect("bob", http.MethodPost, "/api/vms/"+b.Vm.Id+"/dotfiles/run", "", http.StatusConflict); !strings.Contains(string(resp.Body), "must be running with its agent connected") {
		t.Errorf("a server that isn't running = %s", resp.Body)
	}
	// A run that can't be audited fails, and isn't started.
	h.exec(t, `CREATE TRIGGER fault BEFORE INSERT ON audit_events BEGIN SELECT RAISE(ABORT, 'injected'); END`)
	h.expect("ada", http.MethodPost, path, "", http.StatusInternalServerError)
	h.exec(t, `DROP TRIGGER fault`)
	// The agent's failure is a conflict that says why, and so is an
	// agent with a run under way.
	h.Clock.Advance(time.Minute)
	failure = errors.New("the server has no owner's account yet")
	if resp := h.expect("ada", http.MethodPost, path, "", http.StatusConflict); !strings.Contains(string(resp.Body), "no owner's account") {
		t.Errorf("failure = %s", resp.Body)
	}
	answer, failure = vms.DotfilesTaken, nil
	if resp := h.expect("ada", http.MethodPost, path, "", http.StatusConflict); !strings.Contains(string(resp.Body), "under way") {
		t.Errorf("a busy agent = %s", resp.Body)
	}
	// More than the minute's runs is refused.
	h.Clock.Advance(time.Minute)
	answer = vms.DotfilesStarted
	for range vms.MaxDotfilesRuns {
		if resp := h.do("ada", http.MethodPost, path, ""); resp.StatusCode == http.StatusAccepted {
			if err := send(`{"status":"succeeded"}`); err != nil {
				t.Fatal(err)
			}
		}
	}
	if resp := h.expect("ada", http.MethodPost, path, "", http.StatusTooManyRequests); code(t, resp) != "too_many_requests" {
		t.Errorf("past the cap = %s", resp.Body)
	}
	if status, msg := vmsapi.DotfilesRunProblem(nil); status != 0 || msg != "" {
		t.Errorf("no problem = %d %q", status, msg)
	}
}

// TestCreateWithRepo: a create takes a repository and a branch, and the
// server shows them.
func TestCreateWithRepo(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	v := h.create("ada", `{"template":"go-dev","repo":"https://example.com/acme/api.git","branch":"main"}`)
	if v.Vm.Repo == nil || *v.Vm.Repo != "https://example.com/acme/api.git" || v.Vm.Branch == nil || *v.Vm.Branch != "main" {
		t.Errorf("created = %+v", v.Vm)
	}
	w := h.create("ada", `{"template":"go-dev"}`)
	if w.Vm.Repo != nil || w.Vm.Branch != nil {
		t.Errorf("created without a repo = %+v", w.Vm)
	}
	// A template with devcontainers builds what the repository says,
	// as the owner: a create with a repository there needs a person at
	// a browser, not an API token.
	h.CreateTemplate("contained", `{"provider": "fake", "image": "img", "size": "small", "regions": ["local"], "devcontainers": true}`)
	body := `{"template":"contained","repo":"https://example.com/acme/web.git"}`
	if resp := h.expect("ada", http.MethodPost, "/api/vms", body, http.StatusForbidden, "X-Test-Scope", "full"); code(t, resp) != "session_required" ||
		!strings.Contains(string(resp.Body), "browser session") {
		t.Errorf("a token's create = %s", resp.Body)
	}
	h.expect("ada", http.MethodPost, "/api/vms", body, http.StatusAccepted)
	h.expect("ada", http.MethodPost, "/api/vms", `{"template":"contained"}`, http.StatusAccepted, "X-Test-Scope", "full")
	h.expect("ada", http.MethodPost, "/api/vms", `{"template":"go-dev","repo":"https://example.com/acme/web.git"}`, http.StatusAccepted,
		"X-Test-Scope", "full")
	// What a URL may not hold.
	for _, repo := range []string{"https://ada@example.com/x.git", "https://example.com/acme/.github", "ssh://git@-host/x.git"} {
		if resp := h.expect("ada", http.MethodPost, "/api/vms", `{"template":"go-dev","repo":"`+repo+`"}`, http.StatusBadRequest); code(t, resp) != "bad_request" {
			t.Errorf("create with %s = %s", repo, resp.Body)
		}
	}
}

// TestPlanJSONOwnerSteps: a plan names how the dotfiles run and the
// repository to clone.
func TestPlanJSONOwnerSteps(t *testing.T) {
	t.Parallel()
	p := vmsapi.PlanJSON(vms.Plan{Steps: []string{vms.StepDotfiles, vms.StepRepo, vms.StepDevcontainer},
		Dotfiles: &vms.DotfilesPlan{OnlyIfNew: true}, Repo: &vms.RepoPlan{URL: "git@host:a/b.git", Branch: "dev", Dir: "/workspace/b"}})
	if p.Dotfiles == nil || !*p.Dotfiles.OnlyIfNew || p.Repo == nil || p.Repo.Url != "git@host:a/b.git" || *p.Repo.Branch != "dev" ||
		p.Repo.Dir != "/workspace/b" || len(p.Steps) != 3 || !p.Steps[0].Valid() || !p.Steps[2].Valid() {
		t.Errorf("plan = %+v", p)
	}
	p = vmsapi.PlanJSON(vms.Plan{Repo: &vms.RepoPlan{URL: "https://example.com/x", Dir: "/home/ada/x"}})
	if p.Dotfiles != nil || p.Repo.Branch != nil {
		t.Errorf("plan = %+v", p)
	}
}
