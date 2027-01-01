package recordingapi_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/prometheus/client_golang/prometheus"
	"golang.org/x/crypto/ssh"

	"github.com/josegonzalez/tidepool/internal/activity"
	"github.com/josegonzalez/tidepool/internal/api/apitest"
	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/events"
	"github.com/josegonzalez/tidepool/internal/gateway"
	"github.com/josegonzalez/tidepool/internal/jobs"
	"github.com/josegonzalez/tidepool/internal/objstore/objstoretest"
	"github.com/josegonzalez/tidepool/internal/permissions"
	"github.com/josegonzalez/tidepool/internal/recording"
	"github.com/josegonzalez/tidepool/internal/recording/recordingapi"
	"github.com/josegonzalez/tidepool/internal/recording/search"
	"github.com/josegonzalez/tidepool/internal/server"
	"github.com/josegonzalez/tidepool/internal/store"
	"github.com/josegonzalez/tidepool/internal/store/storetest"
)

var start = time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)

// Users: ada is an admin, bob and cat developers. bob owns server
// vm-b; cat owns vm-c.
const (
	ada = "u-ada"
	bob = "u-bob"
	cat = "u-cat"
)

type harness struct {
	t   *testing.T
	st  *store.Store
	dir string
	h   http.Handler
	v   *apitest.Validator
	idx *search.Index
	// searchAll are the users whose permission sets give
	// recordings.search all; permsErr fails reading them.
	searchAll map[string]bool
	permsErr  error
	svc       *recording.Service
	q         *jobs.Queue
	s3        *objstoretest.Fake
	clk       *clock.Fake
	// signer signs export bundles; exportAll are the users whose
	// permission sets give recordings.export all.
	signer    ssh.Signer
	exportAll map[string]bool
	rec       *audit.Recorder
	// shared is what users may do on the servers shared with them, by
	// user and server, and sharedErr fails reading it (sharing_test.go).
	shared    map[string]map[string]auth.ServerAccess
	sharedErr error
}

// newHarness serves the routes with the principal X-Test-User names.
// X-Test-Scope makes it an API token with that scope, and X-Test-Servers
// a token limited to those servers. opts change the search index's
// options.
func newHarness(t *testing.T, opts ...func(*search.Options)) *harness {
	t.Helper()
	clk := clock.NewFake(start)
	h := &harness{t: t, st: storetest.New(t), dir: t.TempDir(), v: apitest.New(t), searchAll: map[string]bool{}, clk: clk,
		exportAll: map[string]bool{}}
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	h.signer, _ = ssh.NewSignerFromSigner(key)
	rec := audit.New(audit.Options{Store: h.st, Clock: clk})
	h.rec = rec
	feed := activity.New(activity.Options{Store: h.st, Hub: events.New(events.Options{Clock: clk}), Clock: clk})
	h.q = jobs.New(h.st, jobs.Options{Clock: clk})
	h.s3 = objstoretest.New(t, clk.Now)
	cfg := config.Default()
	oc := h.s3.Config()
	cfg.Storage.ObjectStorage = config.ObjectStorage{Endpoint: oc.Endpoint, Bucket: oc.Bucket, Region: oc.Region,
		AccessKeyID: config.Secret(oc.AccessKeyID), SecretAccessKey: config.Secret(oc.SecretAccessKey)}
	svc, err := recording.New(recording.Options{Store: h.st, Recorder: rec, Feed: feed,
		Lookup: func(context.Context, gateway.TapInfo) (recording.TargetInfo, error) {
			return recording.TargetInfo{}, nil
		},
		DataDir: func() string { return h.dir }, Config: func() *config.Config { return cfg }, Queue: h.q, Clock: clk,
		HTTP: h.s3.HTTP(), FreeSpace: func(string) (int64, error) { return 1 << 40, nil }})
	if err != nil {
		t.Fatal(err)
	}
	h.svc = svc
	so := search.Options{Store: h.st, Sessions: svc, Queue: jobs.New(h.st, jobs.Options{Clock: clk}), Clock: clk}
	for _, o := range opts {
		o(&so)
	}
	h.idx, err = search.New(so)
	if err != nil {
		t.Fatal(err)
	}
	perms := func(_ context.Context, id string) (permissions.Permissions, error) {
		var p permissions.Permissions
		if h.searchAll[id] {
			p.Recordings.Search = permissions.RecordingsAll
		}
		if h.exportAll[id] {
			p.Recordings.Export = permissions.RecordingsAll
		}
		return p, h.permsErr
	}
	names := map[string]string{ada: "ada", bob: "bob", cat: "cat"}
	signIn := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			id := r.Header.Get("X-Test-User")
			p := &auth.Principal{User: auth.User{ID: id, Username: names[id]}, Role: auth.RoleDeveloper, Method: auth.MethodSession, Grants: h}
			if id == ada {
				p.Role = auth.RoleAdmin
			}
			if s := r.Header.Get("X-Test-Scope"); s != "" {
				p.Method, p.Scope = auth.MethodToken, s
			}
			if s := r.Header.Get("X-Test-Servers"); s != "" {
				p.Method, p.Scope, p.Servers = auth.MethodToken, auth.ScopeRead, strings.Split(s, ",")
				if scope := r.Header.Get("X-Test-Limited-Scope"); scope != "" {
					p.Scope = scope
				}
			}
			next.ServeHTTP(w, r.WithContext(auth.WithPrincipal(r.Context(), p)))
		})
	}
	srv := server.New(server.Options{Config: func() *config.Config { return cfg }, Logger: slog.New(slog.DiscardHandler), Clock: clk,
		Registry: prometheus.NewRegistry(), Middleware: []func(http.Handler) http.Handler{signIn},
		Mount: func(r chi.Router) {
			recordingapi.Mount(recordingapi.Options{Service: svc, Index: h.idx, Permissions: perms})(r)
		},
		MountStreams: func(r chi.Router) {
			recordingapi.MountStreams(recordingapi.StreamOptions{Service: svc, Signer: func() ssh.Signer { return h.signer },
				PublicURL: func() string { return "https://tidepool.example.com" }, Permissions: perms, Clock: clk,
				Logger: slog.New(slog.DiscardHandler)})(r)
		}})
	h.h = srv.Handler()
	for id, owner := range map[string]string{"vm-b": bob, "vm-c": cat} {
		h.exec(`INSERT INTO vms (id, seq, owner_id, name, template_id, template_version, provider_id, region, arch, state,
			created_at, updated_at) VALUES (?, (SELECT coalesce(max(seq), 0) + 1 FROM vms), ?, ?, 't', 1, 'p', 'r', 'amd64',
			'running', ?, ?)`, id, owner, id, start, start)
	}
	return h
}

func (h *harness) exec(q string, args ...any) {
	h.t.Helper()
	if _, err := h.st.DB().Exec(q, args...); err != nil {
		h.t.Fatal(err)
	}
}

// session adds a session of user on target, ended, with a recording in
// state when state isn't empty.
func (h *harness) session(id, user, target, state string) {
	h.t.Helper()
	h.sessionWith(id, user, target, state, id)
}

// sessionWith is session with output as the recording's output.
func (h *harness) sessionWith(id, user, target, state, output string) {
	h.t.Helper()
	h.exec(`INSERT INTO sessions (id, seq, target_kind, target_id, target_name, user_id, login, kind, path, command, started_at,
		ended_at, end_reason, exit_status, client_addr, bytes_in, bytes_out)
		VALUES (?, (SELECT coalesce(max(seq), 0) + 1 FROM sessions), 'vm', ?, ?, ?, 'login', 'exec', 'gateway', 'ls', ?, ?, 'exit', 0,
		'192.0.2.1', 1, 2)`, id, target, target, user, start, start.Add(time.Minute))
	if state == "" {
		return
	}
	body := "{\"version\":2,\"width\":80,\"height\":24}\n[0.5, \"o\", \"" + output + "\"]\n"
	rel := filepath.Join(recording.Dir, "r-"+id+".cast")
	_ = os.MkdirAll(filepath.Join(h.dir, recording.Dir), 0o700)
	if err := os.WriteFile(filepath.Join(h.dir, rel), []byte(body), 0o600); err != nil {
		h.t.Fatal(err)
	}
	h.exec(`INSERT INTO recordings (id, session_id, policy, state, local_path, size_bytes, sha256)
		VALUES (?, ?, 'output', ?, ?, ?, ?)`, "r-"+id, id, state, rel, len(body), strings.Repeat("a", 64))
}

func (h *harness) do(user, target string, headers ...string) apitest.Response {
	h.t.Helper()
	return h.send(http.MethodGet, user, target, headers...)
}

func (h *harness) send(method, user, target string, headers ...string) apitest.Response {
	h.t.Helper()
	req := httptest.NewRequest(method, target, http.NoBody)
	req.Header.Set("X-Test-User", user)
	for i := 0; i+1 < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	return h.v.Serve(h.t, h.h, req)
}

func (h *harness) ids(user, target string, headers ...string) (string, *string) {
	h.t.Helper()
	resp := h.do(user, target, headers...)
	if resp.StatusCode != http.StatusOK {
		h.t.Fatalf("%s = %d: %s", target, resp.StatusCode, resp.Body)
	}
	var page gen.SessionPage
	resp.JSON(h.t, &page)
	var out []string
	for _, s := range page.Items {
		out = append(out, s.Id)
	}
	return strings.Join(out, ","), page.NextCursor
}

func TestListFollowsServerAccess(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.session("s1", bob, "vm-b", "local")
	h.session("s2", cat, "vm-c", "")
	h.session("s3", cat, "vm-b", "recording") // cat on bob's server
	h.session("s4", bob, "vm-gone", "")       // a server whose row is gone

	for _, c := range []struct {
		user, target, want string
		headers            []string
	}{
		{ada, "/api/sessions", "s4,s3,s2,s1", nil},
		{bob, "/api/sessions", "s4,s3,s1", nil},
		{cat, "/api/sessions", "s3,s2", nil},
		{bob, "/api/sessions?server=vm-b", "s3,s1", nil},
		{bob, "/api/sessions?user=" + cat, "s3", nil},
		{ada, "/api/sessions?user=" + cat, "s3,s2", nil},
		// An admin's read token sees what the admin would as a developer.
		{ada, "/api/sessions", "", []string{"X-Test-Scope", auth.ScopeRead}},
		{ada, "/api/sessions", "s4,s3,s2,s1", []string{"X-Test-Scope", auth.ScopeAdmin}},
		{bob, "/api/sessions", "s3,s1", []string{"X-Test-Servers", "vm-b"}},
	} {
		if got, _ := h.ids(c.user, c.target, c.headers...); got != c.want {
			t.Errorf("%s %s %v = %q, want %q", c.user, c.target, c.headers, got, c.want)
		}
	}

	got, next := h.ids(ada, "/api/sessions?limit=3")
	if got != "s4,s3,s2" || next == nil {
		t.Fatalf("first page %q %v", got, next)
	}
	if got, next := h.ids(ada, "/api/sessions?limit=3&cursor="+*next); got != "s1" || next != nil {
		t.Errorf("second page %q %v", got, next)
	}
	for _, q := range []string{"limit=0", "limit=201", "limit=x", "cursor=!!", "cursor=MA"} {
		if resp := h.do(ada, "/api/sessions?"+q); resp.StatusCode != http.StatusBadRequest {
			t.Errorf("%s = %d", q, resp.StatusCode)
		}
	}
}

func TestGetAndDownload(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.session("s1", bob, "vm-b", "local")
	h.session("s2", cat, "vm-c", "recording")

	resp := h.do(bob, "/api/sessions/s1")
	var s gen.Session
	resp.JSON(t, &s)
	if resp.StatusCode != http.StatusOK || s.Kind != gen.Exec || s.EndReason == nil || *s.EndReason != gen.Exit ||
		s.Recording == nil || s.Recording.Url == nil || *s.Recording.Url != "/api/recordings/r-s1.cast" || *s.OwnerId != bob ||
		s.CommandBytes != nil {
		t.Fatalf("session %+v", s)
	}
	// A command that was cut says how long it was.
	h.exec(`UPDATE sessions SET command_bytes = 5000 WHERE id = 's1'`)
	var cut gen.Session
	if h.do(bob, "/api/sessions/s1").JSON(t, &cut); cut.CommandBytes == nil || *cut.CommandBytes != 5000 {
		t.Errorf("a cut command's length is %v", cut.CommandBytes)
	}
	for _, c := range []struct{ user, target string }{{cat, "/api/sessions/s1"}, {bob, "/api/sessions/s2"},
		{bob, "/api/sessions/nope"}, {cat, "/api/recordings/r-s1.cast"}, {bob, "/api/recordings/nope.cast"}} {
		if resp := h.do(c.user, c.target); resp.StatusCode != http.StatusNotFound {
			t.Errorf("%s %s = %d", c.user, c.target, resp.StatusCode)
		}
	}
	if resp := h.do(bob, "/api/sessions/s1", "X-Test-Servers", "vm-c"); resp.StatusCode != http.StatusNotFound {
		t.Errorf("a token for another server = %d", resp.StatusCode)
	}

	resp = h.do(bob, "/api/recordings/r-s1.cast")
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != "application/x-asciicast" ||
		resp.Header.Get("Content-Disposition") != `attachment; filename="r-s1.cast"` || resp.Header.Get("X-Content-Type-Options") != "nosniff" || !strings.Contains(string(resp.Body), `"s1"`) {
		t.Errorf("download = %d %v %q", resp.StatusCode, resp.Header, resp.Body)
	}
	var s2 gen.Session
	h.do(ada, "/api/sessions/s2").JSON(t, &s2)
	if s2.Recording.Url != nil || s2.Recording.SizeBytes != nil {
		t.Errorf("a recording still recording = %+v", s2.Recording)
	}
	if resp := h.do(ada, "/api/recordings/r-s2.cast"); resp.StatusCode != http.StatusConflict {
		t.Errorf("download while recording = %d", resp.StatusCode)
	}
	h.exec(`DROP TABLE recordings`)
	for _, target := range []string{"/api/sessions", "/api/sessions/s1", "/api/recordings/r-s1.cast"} {
		if resp := h.do(ada, target); resp.StatusCode != http.StatusInternalServerError {
			t.Errorf("%s with a broken store = %d", target, resp.StatusCode)
		}
	}
}

// TestRemoteForward: a request for a remote forward says what the host
// answered, and no other session has that.
func TestRemoteForward(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.session("s1", bob, "vm-b", "local")
	now := h.clk.Now()
	for i, x := range []struct {
		id, command string
		answer      any
		port        any
	}{{"fwd", "tcpip-forward localhost:0", "granted", 40123}, {"no", "tcpip-forward localhost:22", "refused", nil}, {"channel", "forwarded-tcpip localhost:40123", nil, nil}} {
		h.exec(`INSERT INTO sessions (id, seq, target_kind, target_id, target_name, user_id, login, kind, path, command, started_at, ended_at, end_reason, forward_answer, forward_port)
			VALUES (?, ?, 'vm', 'vm-b', 'b', ?, 'login', 'forward', 'gateway', ?, ?, ?, 'target_closed', ?, ?)`, x.id, 100+i, bob, x.command, now, now, x.answer, x.port)
	}
	port := 40123
	for id, want := range map[string]*gen.RemoteForward{"fwd": {Answer: gen.RemoteForwardGranted, Port: &port}, "no": {Answer: gen.RemoteForwardRefused}, "channel": nil, "s1": nil} {
		var s gen.Session
		h.do(bob, "/api/sessions/"+id).JSON(t, &s)
		if !reflect.DeepEqual(s.RemoteForward, want) || (s.Kind == gen.SessionKindForward) != (id != "s1") {
			t.Errorf("%s: a %s with %+v, want %+v", id, s.Kind, s.RemoteForward, want)
		}
	}
}

// A transfer's detail lists its files; the list has only its protocol and
// counts, and rsync lists none.
func TestTransferFiles(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	for id, proto := range map[string]string{"scp": "scp", "sftp": "sftp", "rsync": "rsync", "live": "sftp"} {
		h.session(id, bob, "vm-b", "")
		h.exec(`UPDATE sessions SET transfer = ? WHERE id = ?`, proto, id)
	}
	h.exec(`UPDATE sessions SET ended_at = NULL, end_reason = NULL, exit_status = NULL WHERE id = 'live'`)
	h.exec(`UPDATE sessions SET files_incomplete = 1, files_omitted = 7 WHERE id = 'scp'`)
	h.exec(`INSERT INTO session_files (session_id, seq, path, direction, size_bytes, transferred_bytes, outcome, error)
		VALUES ('scp', 1, '/up/a.txt', 'upload', 5, 5, 'complete', NULL),
		('scp', 2, '/up/b.txt', 'upload', 9, 0, 'failed', 'scp: /up/b.txt: Permission denied')`)

	var s gen.Session
	h.do(bob, "/api/sessions/scp").JSON(t, &s)
	tr := s.Transfer
	if tr == nil || tr.Protocol != gen.TransferSCP || tr.Incomplete == nil || !*tr.Incomplete || tr.FilesOmitted == nil ||
		*tr.FilesOmitted != 7 || tr.Files == nil || len(*tr.Files) != 2 {
		t.Fatalf("transfer %+v", tr)
	}
	f := (*tr.Files)[1]
	if f.Path != "/up/b.txt" || f.Direction != gen.TransferFileUpload || f.SizeBytes != 9 || f.TransferredBytes != 0 ||
		f.Outcome != gen.TransferFileFailed || f.Error == nil || *f.Error != "scp: /up/b.txt: Permission denied" ||
		(*tr.Files)[0].Error != nil {
		t.Errorf("file %+v", f)
	}
	var empty, rsync, live gen.Session
	h.do(bob, "/api/sessions/sftp").JSON(t, &empty)
	h.do(bob, "/api/sessions/rsync").JSON(t, &rsync)
	h.do(bob, "/api/sessions/live").JSON(t, &live)
	if empty.Transfer == nil || empty.Transfer.Files == nil || len(*empty.Transfer.Files) != 0 ||
		empty.Transfer.Incomplete == nil || *empty.Transfer.Incomplete {
		t.Errorf("sftp %+v", empty.Transfer)
	}
	// rsync lists no files, and a live session's are kept when it ends.
	for _, s := range []gen.Session{rsync, live} {
		if s.Transfer == nil || s.Transfer.Files != nil || s.Transfer.Incomplete != nil || s.Transfer.FilesOmitted != nil {
			t.Errorf("%s: %+v", s.Id, s.Transfer)
		}
	}
	var page gen.SessionPage
	h.do(bob, "/api/sessions").JSON(t, &page)
	for _, it := range page.Items {
		if it.Transfer == nil || it.Transfer.Files != nil {
			t.Errorf("listed %s: %+v", it.Id, it.Transfer)
		}
	}
	h.exec(`DROP TABLE session_files`)
	if resp := h.do(bob, "/api/sessions/scp"); resp.StatusCode != http.StatusInternalServerError {
		t.Errorf("files with a broken store = %d", resp.StatusCode)
	}
}

func TestSees(t *testing.T) {
	t.Parallel()
	if recordingapi.Sees(nil, recording.Session{}) {
		t.Error("nobody sees a session")
	}
	p := &auth.Principal{User: auth.User{ID: bob}}
	if recordingapi.Sees(p, recording.Session{UserID: cat}) {
		t.Error("bob sees cat's session on a server that's gone")
	}
}

// A token limited to servers reaches no registered host's session, its
// user's and an admin's included.
func TestServerTokensSeeNoHostSessions(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.indexed("s1", bob, "h1", "hello")
	h.exec(`UPDATE sessions SET target_kind = 'host' WHERE id = 's1'`)
	for _, target := range []string{"/api/sessions/s1", "/api/sessions/s1/matches?q=hello", "/api/recordings/r-s1.cast"} {
		for _, user := range []string{ada, bob} {
			if resp := h.do(user, target); resp.StatusCode != http.StatusOK {
				t.Errorf("%s as %s = %d: %s", target, user, resp.StatusCode, resp.Body)
			}
			for _, scope := range []string{auth.ScopeRead, auth.ScopeAdmin} {
				if resp := h.do(user, target, "X-Test-Servers", "vm-b", "X-Test-Limited-Scope", scope); resp.StatusCode != http.StatusNotFound {
					t.Errorf("%s as %s with a server's %s token = %d", target, user, scope, resp.StatusCode)
				}
			}
		}
	}
	if got, _ := h.ids(ada, "/api/sessions", "X-Test-Servers", "vm-b", "X-Test-Limited-Scope", auth.ScopeAdmin); got != "" {
		t.Errorf("listed %q", got)
	}
}

func TestArchiveAndRehydrate(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.session("s1", bob, "vm-b", "local")
	h.session("s2", bob, "vm-b", "recording")
	h.session("s3", bob, "vm-b", "deleted")
	// s1 is archived and its local copy gone.
	body, err := os.ReadFile(filepath.Join(h.dir, recording.Dir, "r-s1.cast"))
	if err != nil {
		t.Fatal(err)
	}
	ref := filepath.Join(recording.Dir, "r-s1.cast")
	h.s3.Put(ref, body)
	h.exec(`UPDATE recordings SET state = 'archived', archive_ref = ?, archived_at = ?, local_path = NULL, sha256 = NULL,
		archive_retention = ? WHERE id = 'r-s1'`, "s3:"+ref, start.Add(7*24*time.Hour), int64(365*24*3600))
	_ = os.Remove(filepath.Join(h.dir, ref))

	resp := h.do(bob, "/api/sessions/s1")
	var s gen.Session
	resp.JSON(t, &s)
	r := s.Recording
	if r == nil || r.State != gen.RecordingStateArchived || r.OnDisk || r.Url != nil || r.ArchivedAt == nil || r.DeleteAt == nil ||
		!r.DeleteAt.Equal(start.Add(time.Minute+365*24*time.Hour)) || r.Rehydrate != nil {
		t.Fatalf("archived recording %+v", r)
	}
	// Its own retention: the stored archive value.
	if rt := r.Retention; rt == nil || rt.Archive == nil || *rt.Archive != "1y" || rt.Local == nil || rt.ArchiveAfter == nil {
		t.Errorf("retention = %+v", rt)
	}
	if resp := h.do(bob, "/api/recordings/r-s1.cast"); resp.StatusCode != http.StatusConflict ||
		!strings.Contains(string(resp.Body), "recording_archived") {
		t.Errorf("download of an archived recording = %d %s", resp.StatusCode, resp.Body)
	}
	// Someone who can't see it gets 404.
	if resp := h.send(http.MethodPost, cat, "/api/recordings/r-s1/rehydrate"); resp.StatusCode != http.StatusNotFound {
		t.Errorf("cat's rehydrate = %d", resp.StatusCode)
	}
	resp = h.send(http.MethodPost, bob, "/api/recordings/r-s1/rehydrate")
	var rec gen.Recording
	resp.JSON(t, &rec)
	if resp.StatusCode != http.StatusAccepted || resp.Header.Get("Retry-After") != recordingapi.RetryAfter || rec.Rehydrate == nil ||
		rec.Rehydrate.State != gen.RehydrateStatusStateQueued {
		t.Fatalf("rehydrate = %d %s", resp.StatusCode, resp.Body)
	}
	// The detail shows the progress.
	resp = h.do(bob, "/api/sessions/s1")
	resp.JSON(t, &s)
	if s.Recording.Rehydrate == nil || s.Recording.Rehydrate.State != gen.RehydrateStatusStateQueued {
		t.Errorf("detail while queued %+v", s.Recording)
	}
	job, err := h.q.Get(t.Context(), h.pendingJob(recording.KindRehydrate))
	if err != nil {
		t.Fatal(err)
	}
	if err := h.svc.RunJob(t.Context(), job); err != nil {
		t.Fatal(err)
	}
	resp = h.send(http.MethodPost, bob, "/api/recordings/r-s1/rehydrate")
	resp.JSON(t, &rec)
	if resp.StatusCode != http.StatusOK || !rec.OnDisk || rec.Url == nil || rec.State != gen.RecordingStateRehydrated ||
		rec.LocalDeleteAt == nil || rec.Rehydrate == nil || rec.Rehydrate.State != gen.RehydrateStatusStateDone {
		t.Fatalf("rehydrate after the fetch = %d %s", resp.StatusCode, resp.Body)
	}
	if resp := h.do(bob, "/api/recordings/r-s1.cast"); resp.StatusCode != http.StatusOK || string(resp.Body) != string(body) {
		t.Errorf("download after the fetch = %d %q", resp.StatusCode, resp.Body)
	}

	// Running and deleted recordings can't be fetched.
	if resp := h.send(http.MethodPost, bob, "/api/recordings/r-s2/rehydrate"); resp.StatusCode != http.StatusConflict {
		t.Errorf("rehydrate of a running recording = %d", resp.StatusCode)
	}
	if resp := h.send(http.MethodPost, bob, "/api/recordings/r-s3/rehydrate"); resp.StatusCode != http.StatusConflict ||
		!strings.Contains(string(resp.Body), "recording_deleted") {
		t.Errorf("rehydrate of a deleted recording = %d %s", resp.StatusCode, resp.Body)
	}
	if resp := h.do(bob, "/api/recordings/r-s3.cast"); resp.StatusCode != http.StatusConflict ||
		!strings.Contains(string(resp.Body), "recording_deleted") {
		t.Errorf("download of a deleted recording = %d %s", resp.StatusCode, resp.Body)
	}
	if resp := h.send(http.MethodPost, bob, "/api/recordings/nope/rehydrate"); resp.StatusCode != http.StatusNotFound {
		t.Errorf("rehydrate of a missing recording = %d", resp.StatusCode)
	}
}

func (h *harness) pendingJob(kind string) string {
	h.t.Helper()
	var id string
	if err := h.st.ReadDB().QueryRow(`SELECT id FROM jobs WHERE kind = ? AND state = 'pending'`, kind).Scan(&id); err != nil {
		h.t.Fatal(err)
	}
	return id
}

func TestRehydrateFailureAndStatus(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.session("s1", bob, "vm-b", "local")
	h.session("s2", bob, "vm-b", "local")
	ref := filepath.Join(recording.Dir, "r-s1.cast")
	// The archived copy doesn't match the recording.
	h.s3.Put(ref, []byte("tampered\n"))
	h.exec(`UPDATE recordings SET state = 'archived', archive_ref = ?, local_path = NULL WHERE id = 'r-s1'`, "s3:"+ref)
	_ = os.Remove(filepath.Join(h.dir, ref))

	// The status before anything was asked for has no rehydrate.
	resp := h.do(bob, "/api/recordings/r-s1/rehydrate")
	var rec gen.Recording
	resp.JSON(t, &rec)
	if resp.StatusCode != http.StatusOK || rec.Rehydrate != nil || resp.Header.Get("Retry-After") != "" {
		t.Fatalf("status before = %d %s", resp.StatusCode, resp.Body)
	}
	if resp := h.send(http.MethodPost, bob, "/api/recordings/r-s1/rehydrate"); resp.StatusCode != http.StatusAccepted {
		t.Fatalf("rehydrate = %d", resp.StatusCode)
	}
	resp = h.do(bob, "/api/recordings/r-s1/rehydrate")
	resp.JSON(t, &rec)
	if rec.Rehydrate == nil || rec.Rehydrate.State != gen.RehydrateStatusStateQueued || resp.Header.Get("Retry-After") == "" {
		t.Errorf("status while queued = %s %v", resp.Body, resp.Header)
	}
	job, err := h.q.Get(t.Context(), h.pendingJob(recording.KindRehydrate))
	if err != nil {
		t.Fatal(err)
	}
	if err := h.svc.RunJob(t.Context(), job); err == nil {
		t.Fatal("a mismatched fetch succeeded")
	}
	h.exec(`UPDATE jobs SET state = 'failed' WHERE id = ?`, job.ID)
	resp = h.do(bob, "/api/recordings/r-s1/rehydrate")
	resp.JSON(t, &rec)
	if rec.Rehydrate == nil || rec.Rehydrate.State != gen.RehydrateStatusStateFailed || resp.Header.Get("Retry-After") != "" {
		t.Errorf("status after the failure = %s", resp.Body)
	}
	// Posting again reports the failure without a new fetch...
	resp = h.send(http.MethodPost, bob, "/api/recordings/r-s1/rehydrate")
	resp.JSON(t, &rec)
	if resp.StatusCode != http.StatusAccepted || rec.Rehydrate.State != gen.RehydrateStatusStateFailed ||
		resp.Header.Get("Retry-After") != "" {
		t.Errorf("post after the failure = %d %s", resp.StatusCode, resp.Body)
	}
	var pending int
	if err := h.st.ReadDB().QueryRow(`SELECT count(*) FROM jobs WHERE state = 'pending'`).Scan(&pending); err != nil || pending != 0 {
		t.Errorf("%d pending jobs after a post that reports a failure", pending)
	}
	// ...unless it asks to retry.
	resp = h.send(http.MethodPost, bob, "/api/recordings/r-s1/rehydrate?retry=1")
	resp.JSON(t, &rec)
	if resp.StatusCode != http.StatusAccepted || rec.Rehydrate.State != gen.RehydrateStatusStateQueued {
		t.Errorf("post with retry = %d %s", resp.StatusCode, resp.Body)
	}

	// A recording in another backend can't be fetched back.
	h.exec(`UPDATE recordings SET state = 'archived', archive_ref = 'script:x/r-s2.cast', local_path = NULL WHERE id = 'r-s2'`)
	if resp := h.send(http.MethodPost, bob, "/api/recordings/r-s2/rehydrate"); resp.StatusCode != http.StatusConflict ||
		!strings.Contains(string(resp.Body), "archive_unavailable") {
		t.Errorf("rehydrate from another backend = %d %s", resp.StatusCode, resp.Body)
	}
	if resp := h.do(cat, "/api/recordings/r-s2/rehydrate"); resp.StatusCode != http.StatusNotFound {
		t.Errorf("cat's status = %d", resp.StatusCode)
	}
}
