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
	"github.com/josegonzalez/tidepool/internal/pki"
	"github.com/josegonzalez/tidepool/internal/tunnel"
	"github.com/josegonzalez/tidepool/internal/vms"
	"github.com/josegonzalez/tidepool/internal/vms/vmsapi"
)

func TestRefreshSecretsRoute(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	v := h.create("ada", `{"template":"go-dev"}`)
	h.RunAll()
	if err := h.Bootstrap(v.Vm.Id); err != nil {
		t.Fatal(err)
	}
	path := "/api/vms/" + v.Vm.Id + "/secrets/refresh"
	// The agent isn't connected.
	if resp := h.expect("ada", http.MethodPost, path, "", http.StatusConflict); code(t, resp) != "conflict" ||
		!strings.Contains(string(resp.Body), "no tunnel") {
		t.Errorf("no tunnel = %s", resp.Body)
	}
	var asked []int64
	busy, answer := false, vms.DotfilesStarted
	var failure error
	h.SecretsRefresh = func(_ context.Context, _ string, run int64) (vms.AgentAnswer, error) {
		if run == 0 {
			if busy {
				return vms.AgentAnswer{State: vms.DotfilesTaken}, nil
			}
			return vms.AgentAnswer{State: vms.DotfilesIdle}, nil
		}
		asked = append(asked, run)
		return vms.AgentAnswer{State: answer}, failure
	}
	// The refresh is started, and the answer names its line.
	var out gen.SecretsRefreshStarted
	h.expect("ada", http.MethodPost, path, "", http.StatusAccepted).JSON(t, &out)
	evs, err := h.Service.Events(t.Context(), v.Vm.Id)
	if err != nil {
		t.Fatal(err)
	}
	if last := evs[len(evs)-1]; out.EventId != last.ID || last.Step != vms.StepSecrets || last.Status != vms.StatusStarted ||
		len(asked) != 1 || asked[0] != out.EventId {
		t.Errorf("started = %+v, last line %+v, the agent was asked for %v", out, last, asked)
	}
	busy = true
	if resp := h.expect("ada", http.MethodPost, path, "", http.StatusConflict); code(t, resp) != "conflict" ||
		!strings.Contains(string(resp.Body), "under way") {
		t.Errorf("a second refresh = %s", resp.Body)
	}
	// The agent's secrets message ends it.
	msgs := vmsapi.AgentMessages(h.Service)
	if msgs[tunnel.MessageSecrets].MaxBody != tunnel.MaxSecretsBody {
		t.Errorf("the secrets message's limit = %d", msgs[tunnel.MessageSecrets].MaxBody)
	}
	vm := pki.Identity{Kind: pki.KindVM, ID: v.Vm.Id}
	send := func(body string) error {
		body = strings.Replace(body, "{", fmt.Sprintf(`{"run":%d,`, asked[len(asked)-1]), 1)
		return msgs[tunnel.MessageSecrets].Handle(t.Context(), vm, json.RawMessage(body))
	}
	if err := send(`{"status":"started"}`); !errors.Is(err, tunnel.ErrProtocol) {
		t.Errorf("a status that isn't an end = %v", err)
	}
	if err := send(`{"status":"succeeded","detail":"fetched 1 secrets: 1 environment variables, 0 files written\ntoken (store vault)"}`); err != nil {
		t.Fatal(err)
	}
	busy = false
	var list gen.VMEventList
	h.expect("ada", http.MethodGet, "/api/vms/"+v.Vm.Id+"/events", "", http.StatusOK).JSON(t, &list)
	if last := list.Items[len(list.Items)-1]; last.Id <= out.EventId || last.Step == nil || *last.Step != gen.Secrets ||
		*last.Status != gen.BootstrapStatusSucceeded || !strings.HasPrefix(last.Detail, "fetched 1 secrets") {
		t.Errorf("the refresh's last line = %+v", last)
	}
	// Bob sees no server of ada's; ada isn't bob's server's owner.
	h.expect("bob", http.MethodPost, path, "", http.StatusNotFound)
	b := h.create("bob", `{"template":"go-dev"}`)
	h.expect("ada", http.MethodPost, "/api/vms/"+b.Vm.Id+"/secrets/refresh", "", http.StatusForbidden)
	if resp := h.expect("bob", http.MethodPost, "/api/vms/"+b.Vm.Id+"/secrets/refresh", "", http.StatusConflict); !strings.Contains(string(resp.Body), "must be running with its agent connected") {
		t.Errorf("a server that isn't running = %s", resp.Body)
	}
	// A refresh that can't be audited fails, and isn't started.
	h.exec(t, `CREATE TRIGGER fault BEFORE INSERT ON audit_events BEGIN SELECT RAISE(ABORT, 'injected'); END`)
	h.expect("ada", http.MethodPost, path, "", http.StatusInternalServerError)
	h.exec(t, `DROP TRIGGER fault`)
	// The agent's failure is a conflict that says why, and so is an
	// agent with a refresh under way.
	h.Clock.Advance(time.Minute)
	failure = errors.New("its version can't refresh secrets; upgrade it")
	if resp := h.expect("ada", http.MethodPost, path, "", http.StatusConflict); !strings.Contains(string(resp.Body), "upgrade it") {
		t.Errorf("failure = %s", resp.Body)
	}
	answer, failure = vms.DotfilesTaken, nil
	if resp := h.expect("ada", http.MethodPost, path, "", http.StatusConflict); !strings.Contains(string(resp.Body), "under way") {
		t.Errorf("a busy agent = %s", resp.Body)
	}
	// More than the minute's refreshes is refused.
	h.Clock.Advance(time.Minute)
	answer = vms.DotfilesStarted
	for range vms.MaxSecretsRefreshes {
		if resp := h.do("ada", http.MethodPost, path, ""); resp.StatusCode == http.StatusAccepted {
			if err := send(`{"status":"failed","detail":"the secret token (store vault): HTTP 403"}`); err != nil {
				t.Fatal(err)
			}
		}
	}
	if resp := h.expect("ada", http.MethodPost, path, "", http.StatusTooManyRequests); code(t, resp) != "too_many_requests" {
		t.Errorf("past the cap = %s", resp.Body)
	}
	if status, msg := vmsapi.SecretsRefreshProblem(nil); status != 0 || msg != "" {
		t.Errorf("no problem = %d %q", status, msg)
	}
}

// TestServerSecretsHealth: the detail says when the server last fetched its
// secrets and how the scheduled refreshes fail, to its owner and admins.
func TestServerSecretsHealth(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	v := h.create("ada", `{"template":"go-dev"}`)
	path := "/api/vms/" + v.Vm.Id
	health := func() *gen.SecretsRefreshHealth {
		t.Helper()
		var out gen.VM
		h.expect("ada", http.MethodGet, path, "", http.StatusOK).JSON(t, &out)
		return out.SecretsRefresh
	}
	if got := health(); got != nil {
		t.Errorf("before a fetch = %+v", got)
	}
	at := h.Clock.Now().UTC()
	if _, err := h.Store.DB().Exec(`UPDATE vms SET secrets_refreshed_at = ?, secrets_failures = 1, secrets_failing_since = ?, secrets_error = 'no'
		WHERE id = ?`, at, at, v.Vm.Id); err != nil {
		t.Fatal(err)
	}
	if got := health(); got == nil || !got.LastSuccessAt.Equal(at) || got.Failures != 1 || !got.FailingSince.Equal(at) || *got.Error != "no" {
		t.Errorf("after a failure = %+v", got)
	}
}
