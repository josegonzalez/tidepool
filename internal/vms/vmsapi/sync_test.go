package vmsapi_test

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptrace"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/api/apitest"
	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/homesync"
	"github.com/josegonzalez/tidepool/internal/objstore/objstoretest"
	"github.com/josegonzalez/tidepool/internal/permissions"
	"github.com/josegonzalez/tidepool/internal/pki"
	"github.com/josegonzalez/tidepool/internal/vms"
	"github.com/josegonzalez/tidepool/internal/vms/vmsapi"
	"github.com/josegonzalez/tidepool/internal/vms/vmstest"
)

const syncSpec = `{"provider": "fake", "image": "img", "regions": ["local"], "home": {"mode": "sync", "size": "10M"}}`

// syncServer makes a sync home server, bootstrapping, on a fake object
// store.
func (e *agentEnv) syncServer(t *testing.T) vms.VM {
	t.Helper()
	if e.Config.Storage.ObjectStorage.Endpoint == "" {
		e.homes = objstoretest.New(t, e.Clock.Now)
		e.ObjectStorage(e.homes.Config(), "")
	}
	tpl := e.CreateTemplate("synced", syncSpec)
	v, job, err := e.Service.Create(e.Ctx, vms.Creator{UserID: vmstest.Ada, Username: "ada",
		Perms: permissions.Permissions{Templates: []string{permissions.Any}}}, vms.CreateRequest{Template: tpl.ID})
	if err != nil {
		t.Fatal(err)
	}
	e.RunOK(job)
	return v
}

func (e *agentEnv) post(t *testing.T, c *http.Client, path string, body any) apitest.Response {
	t.Helper()
	b, _ := json.Marshal(body)
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, e.url+path, bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	return e.api.Send(t, c, req)
}

func TestAgentSyncRoutes(t *testing.T) {
	t.Parallel()
	e := newAgentEnv(t)
	v := e.syncServer(t)
	c := e.agent(t, v.ID)
	// The plan has the sync block and step.
	var p gen.AgentBootstrap
	if resp := e.bootstrap(t, c); json.Unmarshal(resp.Body, &p) != nil || p.Sync == nil || p.Sync.Home != "/home/ada" ||
		p.Sync.PushIntervalSeconds != 900 || p.Sync.MaxBytes != 10<<20 || p.Steps[len(p.Steps)-1] != gen.SyncRestore {
		t.Fatalf("bootstrap = %s", resp.Body)
	}
	resp := e.post(t, c, "/agent/sync/lease", gen.AgentSyncLeaseRequest{Take: true})
	var l gen.AgentSyncLease
	if resp.StatusCode != http.StatusOK || json.Unmarshal(resp.Body, &l) != nil || l.Role != gen.AgentSyncLeaseRoleWriter || l.Ready {
		t.Fatalf("lease = %d %s", resp.StatusCode, resp.Body)
	}
	// Writes wait for the restore.
	size := int64(3)
	put := gen.AgentSyncPresignRequest{Ops: []gen.AgentSyncOp{{Op: gen.AgentSyncOpOpPUT, Key: "manifest.json", Size: &size}}}
	if resp := e.post(t, c, "/agent/sync/presign", put); resp.StatusCode != http.StatusConflict ||
		!strings.Contains(string(resp.Body), "not_lease_holder") {
		t.Errorf("early put = %d %s", resp.StatusCode, resp.Body)
	}
	isNew := true
	if resp := e.post(t, c, "/agent/sync/report", gen.AgentSyncReport{Kind: gen.AgentSyncReportKindRestore, Ok: true, New: &isNew}); resp.StatusCode != http.StatusNoContent {
		t.Fatalf("report = %d %s", resp.StatusCode, resp.Body)
	}
	after := "x"
	ops := gen.AgentSyncPresignRequest{Ops: []gen.AgentSyncOp{put.Ops[0], {Op: gen.AgentSyncOpOpLIST, Key: "blobs/", After: &after}}}
	resp = e.post(t, c, "/agent/sync/presign", ops)
	var signed gen.AgentSyncPresign
	if resp.StatusCode != http.StatusOK || json.Unmarshal(resp.Body, &signed) != nil || len(signed.Urls) != 2 ||
		signed.Urls[0].Method != http.MethodPut || signed.Urls[1].Method != http.MethodGet || resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("presign = %d %s", resp.StatusCode, resp.Body)
	}
	// Errors.
	files, bytes := 1, int64(3)
	warn := []string{"a: changed"}
	msg := "boom"
	for name, tc := range map[string]struct {
		path string
		body any
		code string
	}{
		"bad key":   {"/agent/sync/presign", gen.AgentSyncPresignRequest{Ops: []gen.AgentSyncOp{{Op: gen.AgentSyncOpOpGET, Key: "../x"}}}, "bad_request"},
		"over size": {"/agent/sync/presign", gen.AgentSyncPresignRequest{Ops: []gen.AgentSyncOp{{Op: gen.AgentSyncOpOpPUT, Key: "manifest.json", Size: ptr(int64(11 << 20))}}}, "sync_limit"},
	} {
		if resp := e.post(t, c, tc.path, tc.body); !strings.Contains(string(resp.Body), tc.code) {
			t.Errorf("%s = %d %s", name, resp.StatusCode, resp.Body)
		}
	}
	// A failed push and one with warnings are recorded.
	for _, rep := range []gen.AgentSyncReport{{Kind: gen.AgentSyncReportKindPush, Error: &msg},
		{Kind: gen.AgentSyncReportKindPush, Ok: true, Files: &files, Bytes: &bytes, Warnings: &warn}} {
		if resp := e.post(t, c, "/agent/sync/report", rep); resp.StatusCode != http.StatusNoContent {
			t.Errorf("report = %d %s", resp.StatusCode, resp.Body)
		}
	}
	// A server that isn't a sync home's.
	plain, pjob, err := e.Service.Create(e.Ctx, vms.Creator{UserID: vmstest.Ada, Username: "ada",
		Perms: permissions.Permissions{Templates: []string{permissions.Any}}}, vms.CreateRequest{Template: e.Template.ID})
	if err != nil {
		t.Fatal(err)
	}
	e.RunOK(pjob)
	pc := e.agent(t, plain.ID)
	if resp := e.post(t, pc, "/agent/sync/lease", gen.AgentSyncLeaseRequest{}); resp.StatusCode != http.StatusConflict ||
		!strings.Contains(string(resp.Body), "not_sync") {
		t.Errorf("plain = %d %s", resp.StatusCode, resp.Body)
	}
	if resp := e.post(t, pc, "/agent/sync/presign", put); !strings.Contains(string(resp.Body), "not_sync") {
		t.Errorf("plain presign = %d %s", resp.StatusCode, resp.Body)
	}
	if resp := e.post(t, pc, "/agent/sync/report", gen.AgentSyncReport{Kind: gen.AgentSyncReportKindPush}); !strings.Contains(string(resp.Body), "not_sync") {
		t.Errorf("plain report = %d %s", resp.StatusCode, resp.Body)
	}
	// Without object storage.
	e.Config.Storage.ObjectStorage = config.ObjectStorage{}
	if resp := e.post(t, c, "/agent/sync/presign", put); !strings.Contains(string(resp.Body), "no_object_storage") {
		t.Errorf("no storage = %d %s", resp.StatusCode, resp.Body)
	}
	// A broken store answers 500.
	e.Store.DB().Exec(`DROP TABLE sync_homes`) //nolint:errcheck
	if resp := e.post(t, c, "/agent/sync/lease", gen.AgentSyncLeaseRequest{}); resp.StatusCode != http.StatusInternalServerError {
		t.Errorf("broken = %d %s", resp.StatusCode, resp.Body)
	}
	if !strings.Contains(e.logs.String(), "a sync request failed") {
		t.Errorf("logs = %s", e.logs.String())
	}
}

// TestAgentSyncReplacedAgent: a request whose body ends only once another
// agent joined for the server is refused: its certificate was checked as
// the request began.
func TestAgentSyncReplacedAgent(t *testing.T) {
	t.Parallel()
	for path, body := range map[string]any{
		"/agent/sync/report": gen.AgentSyncReport{Kind: gen.AgentSyncReportKindRestore, Ok: true},
		"/agent/sync/lease":  gen.AgentSyncLeaseRequest{Take: true},
		"/agent/sync/presign": map[string]any{"ops": []map[string]string{{"op": "DELETE",
			"key": homesync.BlobKey(strings.Repeat("d", 64))}}},
	} {
		t.Run(path, func(t *testing.T) {
			t.Parallel()
			e := newAgentEnv(t)
			v := e.syncServer(t)
			c := e.agent(t, v.ID)
			b, _ := json.Marshal(body)
			pr, pw := io.Pipe()
			req, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, e.url+path, pr)
			req.Header.Set("Content-Type", "application/json")
			// The server asks for the body once it checked the certificate
			// and began to read.
			req.Header.Set("Expect", "100-continue")
			asked := make(chan struct{})
			req = req.WithContext(httptrace.WithClientTrace(req.Context(), &httptrace.ClientTrace{Got100Continue: func() { close(asked) }}))
			c.Transport.(*http.Transport).ExpectContinueTimeout = time.Minute
			go func() {
				<-asked
				e.agent(t, v.ID)
				_, _ = pw.Write(b)
				_ = pw.Close()
			}()
			resp, err := c.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = resp.Body.Close() }()
			got, _ := io.ReadAll(resp.Body)
			if resp.StatusCode != http.StatusUnauthorized || !strings.Contains(string(got), "invalid_certificate") {
				t.Errorf("answered %d %s", resp.StatusCode, got)
			}
		})
	}
}

func TestAgentSyncRateLimitAndHosts(t *testing.T) {
	t.Parallel()
	e := newAgentEnv(t, 5)
	v := e.syncServer(t)
	c := e.agent(t, v.ID)
	var last apitest.Response
	for range 10 {
		last = e.post(t, c, "/agent/sync/lease", gen.AgentSyncLeaseRequest{})
		if last.StatusCode == http.StatusTooManyRequests {
			break
		}
	}
	if last.StatusCode != http.StatusTooManyRequests || last.Header.Get("Retry-After") == "" {
		t.Errorf("last = %d %s", last.StatusCode, last.Body)
	}
	// Listing pages count against a limit of their own.
	list := gen.AgentSyncPresignRequest{Ops: []gen.AgentSyncOp{{Op: gen.AgentSyncOpOpLIST, Key: homesync.BlobsPrefix}}}
	if resp := e.post(t, c, "/agent/sync/presign", list); resp.StatusCode != http.StatusOK {
		t.Errorf("list = %d %s", resp.StatusCode, resp.Body)
	}
	get := gen.AgentSyncPresignRequest{Ops: []gen.AgentSyncOp{{Op: gen.AgentSyncOpOpGET, Key: homesync.ManifestKey}}}
	if resp := e.post(t, c, "/agent/sync/presign", get); resp.StatusCode != http.StatusTooManyRequests {
		t.Errorf("get = %d %s", resp.StatusCode, resp.Body)
	}
	k, csr := agentKey(t)
	hc, err := e.PKI.IssueAgent(pki.Identity{Kind: pki.KindHost, ID: "h1"}, csr)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.Store.DB().Exec(`INSERT INTO agent_certs (serial, agent_kind, agent_id, not_before, not_after, issued_at)
		VALUES (?, 'host', 'h1', ?, ?, ?)`, hc.Serial, hc.NotBefore, hc.NotAfter, e.Clock.Now()); err != nil {
		t.Fatal(err)
	}
	if resp := e.post(t, e.client(k, hc.PEM), "/agent/sync/lease", gen.AgentSyncLeaseRequest{}); resp.StatusCode != http.StatusForbidden {
		t.Errorf("host = %d %s", resp.StatusCode, resp.Body)
	}
}

func TestSyncJSON(t *testing.T) {
	t.Parallel()
	for n, want := range map[int64]string{0: "0", 1023: "1023", 1536: "1.5K", 3 << 20: "3M", 5 << 40: "5T", 5 << 50: "5120T"} {
		if got := vmsapi.HumanSize(n); got != want {
			t.Errorf("HumanSize(%d) = %q, want %q", n, got, want)
		}
	}
	if j := vmsapi.SyncJSON(vms.SyncStatus{Bytes: 1536}); j.Role != gen.VMSyncRoleNone || j.Size != "1.5K" || j.HolderId != nil || j.PushedAt != nil {
		t.Errorf("empty = %+v", j)
	}
	if j := vmsapi.SyncJSON(vms.SyncStatus{Role: vms.SyncWriter, HolderID: "v1", Error: "x"}); j.Role != gen.VMSyncRoleWriter ||
		*j.HolderId != "v1" || *j.Error != "x" {
		t.Errorf("writer = %+v", j)
	}
}

func TestSyncTerminateAndDetail(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.ObjectStorage(objstoretest.New(t, h.Clock.Now).Config(), "")
	h.CreateTemplate("synced", syncSpec)
	id := h.create("bob", `{"template":"synced"}`).Vm.Id
	h.RunAll()
	if _, err := h.Service.SyncLeaseOf(t.Context(), id, "", true); err != nil {
		t.Fatal(err)
	}
	got := h.get("bob", id)
	if got.Sync == nil || got.Sync.Role != gen.VMSyncRoleWriter || got.Sync.HolderId == nil || *got.Sync.HolderId != id {
		t.Fatalf("sync = %+v", got.Sync)
	}
	if plain := h.get("bob", h.create("bob", `{"template":"go-dev"}`).Vm.Id); plain.Sync != nil {
		t.Errorf("plain sync = %+v", plain.Sync)
	}
	h.Store.DB().Exec(`UPDATE sync_homes SET unpushed = 1, lease_ready = 1`) //nolint:errcheck
	h.Store.DB().Exec(`UPDATE vms SET state = 'stopped' WHERE id = ?`, id)   //nolint:errcheck
	if c := code(t, h.expect("bob", http.MethodDelete, "/api/vms/"+id, "", http.StatusConflict)); c != "sync_unpushed" {
		t.Errorf("unpushed = %s", c)
	}
	if c := code(t, h.expect("bob", http.MethodDelete, "/api/vms/"+id+"?force=true", "", http.StatusForbidden)); c != "forbidden" {
		t.Errorf("developer force = %s", c)
	}
	h.expect("ada", http.MethodDelete, "/api/vms/"+id+"?force=maybe", "", http.StatusBadRequest)
	h.expect("ada", http.MethodDelete, "/api/vms/"+id+"?force=false", "", http.StatusConflict)
	var act gen.VMAction
	h.expect("ada", http.MethodDelete, "/api/vms/"+id+"?force=true", "", http.StatusAccepted).JSON(t, &act)
	if act.Vm.State != "terminating" {
		t.Errorf("force = %+v", act.Vm)
	}
}

// TestAgentSyncUnmeasured asks for a PUT while URLs presigned before
// expired unmeasured: the agent is told to wait and ask again, not that
// the home is over a limit (#255).
func TestAgentSyncUnmeasured(t *testing.T) {
	t.Parallel()
	e := newAgentEnv(t)
	v := e.syncServer(t)
	c := e.agent(t, v.ID)
	if resp := e.post(t, c, "/agent/sync/lease", gen.AgentSyncLeaseRequest{Take: true}); resp.StatusCode != http.StatusOK {
		t.Fatalf("lease = %d %s", resp.StatusCode, resp.Body)
	}
	isNew := true
	if resp := e.post(t, c, "/agent/sync/report", gen.AgentSyncReport{Kind: gen.AgentSyncReportKindRestore, Ok: true, New: &isNew}); resp.StatusCode != http.StatusNoContent {
		t.Fatalf("report = %d %s", resp.StatusCode, resp.Body)
	}
	put := gen.AgentSyncPresignRequest{Ops: []gen.AgentSyncOp{{Op: gen.AgentSyncOpOpPUT, Key: "manifest.json", Size: ptr(int64(3))}}}
	if resp := e.post(t, c, "/agent/sync/presign", put); resp.StatusCode != http.StatusOK {
		t.Fatalf("presign = %d %s", resp.StatusCode, resp.Body)
	}
	e.Clock.Advance(vms.SyncURLTTL)
	resp := e.post(t, c, "/agent/sync/presign", put)
	if resp.StatusCode != http.StatusTooManyRequests || !strings.Contains(string(resp.Body), "sync_unmeasured") ||
		resp.Header.Get("Retry-After") != "60" {
		t.Errorf("unmeasured = %d %s, Retry-After %q", resp.StatusCode, resp.Body, resp.Header.Get("Retry-After"))
	}
	// Deletes go on, and PUTs once the sweep measured the home.
	del := gen.AgentSyncPresignRequest{Ops: []gen.AgentSyncOp{{Op: gen.AgentSyncOpOpDELETE, Key: "blobs/" + strings.Repeat("a", 64)}}}
	if resp := e.post(t, c, "/agent/sync/presign", del); resp.StatusCode != http.StatusOK {
		t.Errorf("delete = %d %s", resp.StatusCode, resp.Body)
	}
	if n, err := e.Service.SweepSync(t.Context()); n != 1 || err != nil {
		t.Fatalf("sweep = %d, %v", n, err)
	}
	if resp := e.post(t, c, "/agent/sync/presign", put); resp.StatusCode != http.StatusOK {
		t.Errorf("measured = %d %s", resp.StatusCode, resp.Body)
	}
}

// TestAgentSyncPushSettings: the agent of a terminating server that owes
// a push gets the sync settings for it, though it has no plan, and
// nothing before its server holds a restored home.
func TestAgentSyncPushSettings(t *testing.T) {
	t.Parallel()
	e := newAgentEnv(t)
	v := e.syncServer(t)
	c := e.agent(t, v.ID)
	get := func() apitest.Response {
		t.Helper()
		req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, e.url+"/agent/sync", nil)
		return e.api.Send(t, c, req)
	}
	if resp := get(); resp.StatusCode != http.StatusConflict || !strings.Contains(string(resp.Body), `"conflict"`) {
		t.Errorf("before the lease = %d %s", resp.StatusCode, resp.Body)
	}
	if resp := e.post(t, c, "/agent/sync/lease", gen.AgentSyncLeaseRequest{Take: true}); resp.StatusCode != http.StatusOK {
		t.Fatalf("lease = %d %s", resp.StatusCode, resp.Body)
	}
	if resp := get(); resp.StatusCode != http.StatusConflict {
		t.Errorf("before the restore = %d %s", resp.StatusCode, resp.Body)
	}
	isNew := true
	if resp := e.post(t, c, "/agent/sync/report", gen.AgentSyncReport{Kind: gen.AgentSyncReportKindRestore, Ok: true, New: &isNew}); resp.StatusCode != http.StatusNoContent {
		t.Fatalf("report = %d %s", resp.StatusCode, resp.Body)
	}
	var plan gen.AgentBootstrap
	if err := json.Unmarshal(e.bootstrap(t, c).Body, &plan); err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.Service.Terminate(e.Ctx, v.ID); err != nil {
		t.Fatal(err)
	}
	if resp := e.bootstrap(t, c); resp.StatusCode != http.StatusNotFound {
		t.Errorf("a terminating server's plan = %d %s", resp.StatusCode, resp.Body)
	}
	resp := get()
	var got gen.AgentSyncPush
	if resp.StatusCode != http.StatusOK || json.Unmarshal(resp.Body, &got) != nil {
		t.Fatalf("settings = %d %s", resp.StatusCode, resp.Body)
	}
	if got.Uid != plan.Account.Uid || got.Gid != plan.Account.Gid || !reflect.DeepEqual(got.Sync, *plan.Sync) {
		t.Errorf("settings = %+v, the plan's %+v", got, plan.Sync)
	}
	// What can't be read is an error, not a push of the wrong files.
	for _, broken := range []string{`ALTER TABLE users RENAME COLUMN home_excludes TO gone`, `ALTER TABLE users RENAME COLUMN uid TO gone_uid`,
		`DROP TABLE sync_homes`} {
		if _, err := e.Store.DB().Exec(broken); err != nil {
			t.Fatal(err)
		}
		if resp := get(); resp.StatusCode != http.StatusInternalServerError {
			t.Errorf("after %s = %d %s", broken, resp.StatusCode, resp.Body)
		}
	}
}
