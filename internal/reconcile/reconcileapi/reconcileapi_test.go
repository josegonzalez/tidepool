package reconcileapi

import (
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/josegonzalez/tidepool/internal/api/apitest"
	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/hostkeys"
	"github.com/josegonzalez/tidepool/internal/hosts"
	"github.com/josegonzalez/tidepool/internal/jobs"
	"github.com/josegonzalez/tidepool/internal/permissions"
	"github.com/josegonzalez/tidepool/internal/providers"
	"github.com/josegonzalez/tidepool/internal/reconcile"
	"github.com/josegonzalez/tidepool/internal/server"
	"github.com/josegonzalez/tidepool/internal/vms"
	"github.com/josegonzalez/tidepool/internal/vms/vmstest"
)

type harness struct {
	*vmstest.Env
	t     *testing.T
	svc   *reconcile.Service
	keys  *hostkeys.Service
	hosts *hosts.Service
	h     http.Handler
	v     *apitest.Validator
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	e := vmstest.New(t, nil)
	h := &harness{Env: e, t: t, v: apitest.New(t)}
	h.svc = reconcile.New(reconcile.Options{Store: e.Store, Recorder: e.Recorder, Queue: e.Queue, Providers: e.Providers,
		VMs: e.Service, Config: func() *config.Config { return e.Config }, Clock: e.Clock, Logger: slog.New(slog.DiscardHandler)})
	h.keys = hostkeys.New(hostkeys.Options{Store: e.Store, Recorder: e.Recorder, Clock: e.Clock, Logger: slog.New(slog.DiscardHandler)})
	h.hosts = hosts.New(hosts.Options{Store: e.Store, Recorder: e.Recorder, Config: func() *config.Config { return e.Config }, Clock: e.Clock,
		Logger: slog.New(slog.DiscardHandler)})
	signIn := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			p := &auth.Principal{User: auth.User{ID: vmstest.Bob, Username: "bob"}, Role: auth.RoleDeveloper}
			if r.Header.Get("X-Test-User") == "ada" {
				p = &auth.Principal{User: auth.User{ID: vmstest.Ada, Username: "ada"}, Role: auth.RoleAdmin}
			}
			next.ServeHTTP(w, r.WithContext(auth.WithPrincipal(r.Context(), p)))
		})
	}
	srv := server.New(server.Options{Config: func() *config.Config { return e.Config }, Logger: slog.New(slog.DiscardHandler),
		Clock: e.Clock, Registry: prometheus.NewRegistry(), Middleware: []func(http.Handler) http.Handler{signIn},
		Mount: Mount(Options{Service: h.svc, HostKeys: h.keys, Hosts: h.hosts})})
	h.h = srv.Handler()
	return h
}

func (h *harness) send(user, method, target, body string, status int) apitest.Response {
	h.t.Helper()
	var r io.Reader = http.NoBody
	if body != "" {
		r = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, target, r)
	req.Header.Set("X-Test-User", user)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	resp := h.v.Serve(h.t, h.h, req)
	if resp.StatusCode != status {
		h.t.Fatalf("%s %s = %d, want %d: %s", method, target, resp.StatusCode, status, resp.Body)
	}
	return resp
}

func check(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func (h *harness) running(name string) vms.VM {
	h.t.Helper()
	v, job, err := h.Service.Create(h.Ctx, vms.Creator{UserID: vmstest.Ada, Username: "ada",
		Perms: permissions.Permissions{Templates: []string{permissions.Any}}}, vms.CreateRequest{Name: name})
	check(h.t, err)
	h.RunOK(job)
	check(h.t, h.Bootstrap(v.ID))
	v, err = h.Service.Get(h.Ctx, v.ID)
	check(h.t, err)
	return v
}

func (h *harness) call(id string, req providers.Request) providers.Response {
	h.t.Helper()
	resp, err := h.Providers.Call(h.Ctx, "fake", "vm:"+id, req)
	check(h.t, err)
	return resp
}

func (h *harness) orphan(vmID string) string {
	h.t.Helper()
	resp := h.call(vmID, providers.Request{Mode: providers.ModeCreate,
		Labels: map[string]string{vms.LabelInstallation: h.Service.Installation(), vms.LabelVM: vmID}})
	var res providers.CreateResult
	check(h.t, resp.Decode(&res))
	return res.InstanceID
}

func (h *harness) list() gen.NeedsAttentionList {
	h.t.Helper()
	h.Clock.Advance(time.Second)
	check(h.t, h.svc.Check(h.Ctx))
	var out gen.NeedsAttentionList
	h.send("ada", http.MethodGet, "/api/admin/needs-attention", "", http.StatusOK).JSON(h.t, &out)
	return out
}

const (
	ghost  = "aaaaaaaaaaaaaaaaaaaaaaaaaa"
	ghost2 = "bbbbbbbbbbbbbbbbbbbbbbbbbb"
)

func TestNeedsAttention(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	// Developers can't see it.
	h.send("bob", http.MethodGet, "/api/admin/needs-attention", "", http.StatusForbidden)

	empty := h.list()
	if len(empty.Items) != 0 || len(empty.Checks) != 1 || empty.Checks[0].Provider != "fake" {
		t.Fatalf("empty = %+v", empty)
	}
	var acc gen.JobAccepted
	h.send("ada", http.MethodPost, "/api/admin/needs-attention/check", "", http.StatusAccepted).JSON(t, &acc)
	if acc.JobId == "" {
		t.Fatal("no job")
	}

	v := h.running("one")
	stopped := h.running("two")
	h.call(v.ID, providers.Request{Mode: providers.ModeDestroy, InstanceID: v.InstanceID})
	h.call(stopped.ID, providers.Request{Mode: providers.ModeStop, InstanceID: stopped.InstanceID})
	a := h.orphan(ghost)
	b := h.orphan(ghost2)
	got := h.list()
	if len(got.Items) != 4 {
		t.Fatalf("items = %+v", got.Items)
	}
	byKind := map[gen.NeedsAttentionKind][]gen.NeedsAttentionItem{}
	for _, it := range got.Items {
		byKind[it.Kind] = append(byKind[it.Kind], it)
	}
	row, mismatch := byKind[gen.OrphanRow][0], byKind[gen.StateMismatch][0]
	if row.Vm == nil || row.Vm.Id != v.ID || mismatch.InstanceState == nil || *mismatch.InstanceState != gen.NeedsAttentionItemInstanceStateStopped {
		t.Fatalf("row %+v, mismatch %+v", row, mismatch)
	}
	orphans := byKind[gen.OrphanResource]
	var first, second gen.NeedsAttentionItem
	for _, it := range orphans {
		switch it.InstanceId {
		case a:
			first = it
		case b:
			second = it
		}
	}

	// Actions that don't fit, and bad input.
	h.send("ada", http.MethodPost, "/api/admin/needs-attention/"+mismatch.Id+"/remove", "", http.StatusConflict)
	h.send("ada", http.MethodPost, "/api/admin/needs-attention/nope/destroy", "", http.StatusNotFound)
	h.send("ada", http.MethodPost, "/api/admin/needs-attention/"+row.Id+"/relink", `{"instance_id": "i-404"}`, http.StatusBadRequest)
	h.send("ada", http.MethodPost, "/api/admin/needs-attention/"+row.Id+"/relink", `{`, http.StatusBadRequest)
	h.send("ada", http.MethodPost, "/api/admin/needs-attention/"+first.Id+"/adopt", `{`, http.StatusBadRequest)
	h.send("ada", http.MethodPost, "/api/admin/needs-attention/"+first.Id+"/adopt",
		`{"owner": "bob", "template": "go-dev", "name": "one", "region": "mars"}`, http.StatusBadRequest)
	h.send("ada", http.MethodPost, "/api/admin/needs-attention/"+first.Id+"/adopt",
		`{"owner": "ada", "template": "go-dev", "name": "two"}`, http.StatusConflict)
	h.send("bob", http.MethodPost, "/api/admin/needs-attention/"+first.Id+"/destroy", "", http.StatusForbidden)

	// Relink the orphan row to the first orphan instance.
	var relinked gen.VM
	h.send("ada", http.MethodPost, "/api/admin/needs-attention/"+row.Id+"/relink", `{"instance_id": "`+a+`"}`, http.StatusOK).
		JSON(t, &relinked)
	if relinked.InstanceId == nil || *relinked.InstanceId != a {
		t.Fatalf("relinked = %+v", relinked)
	}
	// Destroy the second, twice.
	h.send("ada", http.MethodPost, "/api/admin/needs-attention/"+second.Id+"/destroy", "", http.StatusAccepted).JSON(t, &acc)
	h.send("ada", http.MethodPost, "/api/admin/needs-attention/"+second.Id+"/destroy", "", http.StatusConflict)
	var listed gen.NeedsAttentionList
	h.send("ada", http.MethodGet, "/api/admin/needs-attention", "", http.StatusOK).JSON(t, &listed)
	for _, it := range listed.Items {
		if it.Id == second.Id && (it.Destroy == nil || it.Destroy.JobId != acc.JobId || it.Destroy.State != gen.NeedsAttentionDestroyStatePending) {
			t.Fatalf("destroying = %+v", it)
		}
	}
	// The mismatch's server is re-made from its instance: remove it and
	// adopt the instance back.
	h.call(stopped.ID, providers.Request{Mode: providers.ModeStart, InstanceID: stopped.InstanceID})
	h.call(stopped.ID, providers.Request{Mode: providers.ModeDestroy, InstanceID: stopped.InstanceID})
	got = h.list()
	var removable string
	for _, it := range got.Items {
		if it.Kind == gen.OrphanRow {
			removable = it.Id
		}
	}
	// Not while a job runs for the server.
	running, _, err := h.Queue.Enqueue(h.Ctx, vms.KindStop, map[string]string{"vm_id": stopped.ID}, jobs.ForVM(stopped.ID))
	check(t, err)
	setJob := func(state string) {
		_, err := h.Store.DB().Exec(`UPDATE jobs SET state = ? WHERE id = ?`, state, running.ID)
		check(t, err)
	}
	setJob("running")
	if resp := h.send("ada", http.MethodPost, "/api/admin/needs-attention/"+removable+"/remove", "", http.StatusConflict); !strings.Contains(
		string(resp.Body), "A job is running for the server; try again once it is done.") {
		t.Errorf("remove while a job runs = %s", resp.Body)
	}
	setJob("succeeded")
	var removed gen.VM
	h.send("ada", http.MethodPost, "/api/admin/needs-attention/"+removable+"/remove", "", http.StatusOK).JSON(t, &removed)
	if removed.State != gen.VMStateTerminated {
		t.Fatalf("removed = %+v", removed)
	}
	h.send("ada", http.MethodPost, "/api/admin/needs-attention/"+removable+"/remove", "", http.StatusNotFound)
	c := h.orphan(ghost)
	got = h.list()
	var adoptable string
	for _, it := range got.Items {
		if it.Kind == gen.OrphanResource && it.InstanceId == c {
			adoptable = it.Id
		}
	}
	var adopted gen.VM
	h.send("ada", http.MethodPost, "/api/admin/needs-attention/"+adoptable+"/adopt",
		`{"owner": "bob", "template": "go-dev", "name": "back", "region": "remote"}`, http.StatusCreated).JSON(t, &adopted)
	if adopted.Owner != "bob" || adopted.Region != "remote" || adopted.State != gen.VMStateBootstrapping {
		t.Fatalf("adopted = %+v", adopted)
	}
}

func TestWriteErr(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		err    error
		status int
	}{
		{vms.ErrNotFound, http.StatusNotFound},
		{reconcile.ErrBusy, http.StatusConflict},
		{vms.ErrState, http.StatusConflict},
		{reconcile.ErrNoInstance, http.StatusConflict},
		{reconcile.ErrRecorded, http.StatusConflict},
		{reconcile.ErrProviderGone, http.StatusConflict},
		{vms.ErrLabelled, http.StatusConflict},
		{errors.New("boom"), http.StatusInternalServerError},
	} {
		w := httptest.NewRecorder()
		writeErr(w, tc.err)
		if w.Code != tc.status {
			t.Errorf("writeErr(%v) = %d, want %d", tc.err, w.Code, tc.status)
		}
	}
}

func TestReadFailures(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.orphan(ghost)
	items := h.list()
	_, err := h.Store.DB().Exec(`ALTER TABLE needs_attention RENAME TO away`)
	check(t, err)
	h.send("ada", http.MethodGet, "/api/admin/needs-attention", "", http.StatusInternalServerError)
	h.send("ada", http.MethodPost, "/api/admin/needs-attention/"+items.Items[0].Id+"/destroy", "", http.StatusInternalServerError)
	h.send("ada", http.MethodPost, "/api/admin/needs-attention/x/remove", "", http.StatusInternalServerError)
	_, err = h.Store.DB().Exec(`ALTER TABLE jobs RENAME TO jobs_away`)
	check(t, err)
	h.send("ada", http.MethodPost, "/api/admin/needs-attention/check", "", http.StatusInternalServerError)
}

func TestNeedsAttentionHeldServers(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	v := h.running("held")
	since := h.Clock.Now().UTC()
	_, err := h.Store.DB().Exec(`UPDATE vms SET state = 'stopped', sync_held_at = ?, sync_held_reason = 'idle' WHERE id = ?`, since, v.ID)
	check(t, err)
	_, err = h.Store.DB().Exec(`INSERT INTO sync_homes (user_id, lease_vm_id, updated_at) VALUES (?, ?, ?)`, v.OwnerID, v.ID, since)
	check(t, err)
	got := h.list()
	if len(got.HeldServers) != 1 || got.HeldServers[0].Vm.Id != v.ID || got.HeldServers[0].Reason != gen.NeedsAttentionHeldServerReasonIdle ||
		!got.HeldServers[0].HeldSince.Equal(since) {
		t.Fatalf("held = %+v", got.HeldServers)
	}
	_, err = h.Store.DB().Exec(`DROP TABLE sync_homes`)
	check(t, err)
	h.send("ada", http.MethodGet, "/api/admin/needs-attention", "", http.StatusInternalServerError)
}

func TestNeedsAttentionFailingSecrets(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	v := h.running("stale")
	since := h.Clock.Now().UTC()
	_, err := h.Store.DB().Exec(`UPDATE vms SET secrets_failures = 2, secrets_failing_since = ?, secrets_error = 'HTTP 503' WHERE id = ?`, since, v.ID)
	check(t, err)
	if got := h.list(); len(got.FailingSecrets) != 0 {
		t.Fatalf("after 2 failures = %+v", got.FailingSecrets)
	}
	_, err = h.Store.DB().Exec(`UPDATE vms SET secrets_failures = 3 WHERE id = ?`, v.ID)
	check(t, err)
	got := h.list().FailingSecrets
	if len(got) != 1 || got[0].Vm.Id != v.ID || got[0].Refresh.Failures != 3 || *got[0].Refresh.Error != "HTTP 503" ||
		!got[0].Refresh.FailingSince.Equal(since) || got[0].Refresh.LastSuccessAt != nil {
		t.Fatalf("failing = %+v", got)
	}
}

// TestBreakGlassReviews checks that the open reviews of break-glass grants
// are listed.
func TestBreakGlassReviews(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	for _, q := range []string{
		`INSERT INTO access_grants (id, user_id, login, source, starts_at, expires_at) VALUES ('g1', '` + vmstest.Bob + `', 'root', 'breakglass', '2026-01-02 03:04:05+00:00', '2026-01-02 04:04:05+00:00')`,
		`INSERT INTO breakglass_reviews (grant_id, reason) VALUES ('g1', 'INC-412')`,
	} {
		if _, err := h.Store.DB().Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	if out := h.list(); out.BreakglassReviewsTotal != 1 || len(out.BreakglassReviews) != 1 || out.BreakglassReviews[0].Reason != "INC-412" {
		t.Errorf("reviews = %+v", out.BreakglassReviews)
	}
	// A part that can't be read fails the list, rather than look empty.
	for name, q := range map[string][2]string{
		"reviews":         {`ALTER TABLE breakglass_reviews RENAME TO away`, `ALTER TABLE away RENAME TO breakglass_reviews`},
		"stuck jobs":      {`ALTER TABLE jobs RENAME TO away`, `ALTER TABLE away RENAME TO jobs`},
		"held servers":    {`ALTER TABLE vms RENAME COLUMN sync_held_at TO away`, `ALTER TABLE vms RENAME COLUMN away TO sync_held_at`},
		"failing secrets": {`ALTER TABLE vms RENAME COLUMN secrets_failures TO away`, `ALTER TABLE vms RENAME COLUMN away TO secrets_failures`},
	} {
		if _, err := h.Store.DB().Exec(q[0]); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		h.send("ada", http.MethodGet, "/api/admin/needs-attention", "", http.StatusInternalServerError)
		if _, err := h.Store.DB().Exec(q[1]); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
}
