package runsapi_test

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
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
	"github.com/josegonzalez/tidepool/internal/permissions"
	"github.com/josegonzalez/tidepool/internal/runs"
	"github.com/josegonzalez/tidepool/internal/runs/runsapi"
	"github.com/josegonzalez/tidepool/internal/runs/runstest"
	"github.com/josegonzalez/tidepool/internal/server"
	"github.com/josegonzalez/tidepool/internal/vms/vmstest"
)

const heartbeat = 20 * time.Second

type harness struct {
	*runstest.Env
	t *testing.T
	h http.Handler
	v *apitest.Validator
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	e := runstest.New(t)
	h := &harness{Env: e, t: t, v: apitest.New(t)}
	signIn := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			p := &auth.Principal{User: auth.User{ID: vmstest.Bob, Username: "bob"}, Role: auth.RoleDeveloper}
			switch r.Header.Get("X-Test-User") {
			case "ada":
				p = &auth.Principal{User: auth.User{ID: vmstest.Ada, Username: "ada"}, Role: auth.RoleAdmin}
			case "cat":
				p = &auth.Principal{User: auth.User{ID: "u9", Username: "cat"}, Role: auth.RoleDeveloper}
			case "limited":
				// Bob's token, limited to a server.
				p.Method, p.Servers = auth.MethodToken, []string{"vm1"}
			}
			next.ServeHTTP(w, r.WithContext(auth.WithPrincipal(r.Context(), p)))
		})
	}
	routes := runsapi.New(runsapi.Options{Service: e.Jobs, Clock: e.Clock, Heartbeat: heartbeat,
		ClientIP: func(*http.Request) string { return "203.0.113.9" },
		Permissions: func(_ context.Context, id string) (permissions.Permissions, error) {
			if id == "u9" {
				return permissions.Permissions{}, errors.New("no permissions")
			}
			return permissions.Permissions{Templates: []string{permissions.Any}}, nil
		}})
	srv := server.New(server.Options{Config: func() *config.Config { return e.Config }, Logger: slog.New(slog.DiscardHandler),
		Clock: e.Clock, Registry: prometheus.NewRegistry(), Middleware: []func(http.Handler) http.Handler{signIn},
		Mount: routes.Mount, MountStreams: routes.MountStreams})
	h.h = srv.Handler()
	return h
}

func (h *harness) request(user, method, target, body string) *http.Request {
	var r io.Reader = http.NoBody
	if body != "" {
		r = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, target, r)
	req.Header.Set("X-Test-User", user)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	return req
}

func (h *harness) send(user, method, target, body string, status int) apitest.Response {
	h.t.Helper()
	resp := h.v.Serve(h.t, h.h, h.request(user, method, target, body))
	if resp.StatusCode != status {
		h.t.Fatalf("%s %s = %d, want %d: %s", method, target, resp.StatusCode, status, resp.Body)
	}
	return resp
}

func (h *harness) job(user, method, target, body string, status int) gen.RunJob {
	h.t.Helper()
	var j gen.RunJob
	h.send(user, method, target, body, status).JSON(h.t, &j)
	return j
}

func TestStartGetAndList(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	j := h.job("bob", http.MethodPost, "/api/jobs", `{"command":"make test","artifact_path":"dist","keep_on_failure":true}`,
		http.StatusAccepted)
	if j.State != gen.RunJobStateStarting || j.Command != "make test" || j.Owner != "bob" || j.Template != "go-dev" ||
		j.ArtifactPath == nil || *j.ArtifactPath != "dist" || !j.KeepOnFailure || j.MaxRuntime != "2h" || j.VmName != "job-"+j.Id[:8] ||
		j.Artifacts.State != "none" || j.ExitCode != nil || j.KeepRefused != nil {
		t.Errorf("the started job = %+v", j)
	}
	// The answer to a start carries no file list or sessions: those are
	// read with the job.
	if j.Sessions != nil || j.Artifacts.List != nil {
		t.Errorf("the started job lists %v and %v", j.Sessions, j.Artifacts.List)
	}
	if got := h.job("bob", http.MethodGet, "/api/jobs/"+j.Id, "", http.StatusOK); got.Sessions == nil || got.Artifacts.List == nil {
		t.Errorf("the job read back = %+v", got)
	}
	if got, err := h.Jobs.Get(t.Context(), j.Id); err != nil || got.ClientIP != "203.0.113.9" {
		t.Errorf("the job's client address = %q, %v", got.ClientIP, err)
	}
	h.Finish(runs.Job{ID: j.Id, VMID: j.VmId, ArtifactPath: "dist"}, "hello\n", 3)
	j = h.job("bob", http.MethodGet, "/api/jobs/"+j.Id, "", http.StatusOK)
	if j.State != gen.RunJobStateFailed || j.ExitCode == nil || *j.ExitCode != 3 || !j.ServerKept || j.OutputBytes != 6 ||
		j.EndedAt == nil || j.KeepUntil == nil || j.Artifacts.State != "failed" || j.Artifacts.Error == nil {
		t.Errorf("the ended job = %+v", j)
	}

	// What a start refuses.
	for body, status := range map[string]int{
		`{"command":""}`:                       http.StatusBadRequest,
		`{"command":"true","template":"nope"}`: http.StatusBadRequest,
		`{"command":"true","region":"mars"}`:   http.StatusBadRequest,
		`{"command":"true","artifact_path":1}`: http.StatusBadRequest,
		`{"command":"true","unknown":"field"}`: http.StatusBadRequest,
	} {
		h.send("bob", http.MethodPost, "/api/jobs", body, status)
	}
	h.send("limited", http.MethodPost, "/api/jobs", `{"command":"true"}`, http.StatusForbidden)
	h.send("cat", http.MethodPost, "/api/jobs", `{"command":"true"}`, http.StatusInternalServerError)
	h.Config.Quotas.ConcurrentJobs = config.CountQuota{Limit: 1, Action: "block"}
	second := h.job("bob", http.MethodPost, "/api/jobs", `{"command":"sleep 1"}`, http.StatusAccepted)
	h.send("bob", http.MethodPost, "/api/jobs", `{"command":"true"}`, http.StatusConflict)

	// A user sees their own jobs and an admin everyone's; a job that
	// isn't the caller's is as one that doesn't exist.
	var page gen.RunJobPage
	h.send("bob", http.MethodGet, "/api/jobs", "", http.StatusOK).JSON(t, &page)
	if len(page.Items) != 2 || page.Items[0].Id != second.Id || page.NextCursor != nil || page.Items[0].Sessions != nil {
		t.Errorf("bob's jobs = %+v", page)
	}
	h.send("ada", http.MethodGet, "/api/jobs?owner=bob&limit=1", "", http.StatusOK).JSON(t, &page)
	if len(page.Items) != 1 || page.Items[0].Id != second.Id || page.NextCursor == nil {
		t.Fatalf("the first page = %+v", page)
	}
	var second2 gen.RunJobPage
	h.send("ada", http.MethodGet, "/api/jobs?limit=1&cursor="+*page.NextCursor, "", http.StatusOK).JSON(t, &second2)
	if len(second2.Items) != 1 || second2.Items[0].Id != j.Id || second2.NextCursor != nil {
		t.Errorf("the second page = %+v", second2)
	}
	h.send("bob", http.MethodGet, "/api/jobs?state=failed", "", http.StatusOK).JSON(t, &page)
	if len(page.Items) != 1 || page.Items[0].Id != j.Id {
		t.Errorf("the failed jobs = %+v", page)
	}
	for _, user := range []string{"cat", "limited"} {
		var none gen.RunJobPage
		h.send(user, http.MethodGet, "/api/jobs", "", http.StatusOK).JSON(t, &none)
		if len(none.Items) != 0 {
			t.Errorf("%s sees %+v", user, none)
		}
		h.send(user, http.MethodGet, "/api/jobs/"+j.Id, "", http.StatusNotFound)
		h.send(user, http.MethodPost, "/api/jobs/"+second.Id+"/cancel", "", http.StatusNotFound)
		h.send(user, http.MethodGet, "/api/jobs/"+j.Id+"/output", "", http.StatusNotFound)
		h.send(user, http.MethodGet, "/api/jobs/"+j.Id+"/artifacts", "", http.StatusNotFound)
	}
	h.send("ada", http.MethodGet, "/api/jobs/"+j.Id, "", http.StatusOK)
	h.send("bob", http.MethodGet, "/api/jobs/nope", "", http.StatusNotFound)
	for _, q := range []string{"state=nope", "limit=0", "limit=x", "limit=201", "cursor=!", "cursor=eA"} {
		h.send("bob", http.MethodGet, "/api/jobs?"+q, "", http.StatusBadRequest)
	}

	// Cancel, by the admin for the user.
	got := h.job("ada", http.MethodPost, "/api/jobs/"+second.Id+"/cancel", "", http.StatusAccepted)
	if !got.CancelRequested && got.State != gen.RunJobStateCanceled {
		t.Errorf("the canceled job = %+v", got)
	}
	h.Await(second.Id, func(j runs.Job) bool { return j.State == runs.StateCanceled })
	h.send("bob", http.MethodPost, "/api/jobs/"+second.Id+"/cancel", "", http.StatusConflict)
	// A job without artifacts has none to download.
	h.send("bob", http.MethodGet, "/api/jobs/"+second.Id+"/artifacts", "", http.StatusNotFound)
}

func TestArtifactsDownload(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	j := h.Start(runs.StartRequest{ArtifactPath: "dist"})
	h.Run(j).End(h.Result(j.ID, 0), 0)
	var bundle bytes.Buffer
	tw := tar.NewWriter(&bundle)
	_ = tw.WriteHeader(&tar.Header{Name: "./app", Typeflag: tar.TypeReg, Mode: 0o644, Size: 3})
	_, _ = tw.Write([]byte("bin"))
	_ = tw.Close()
	c := h.Next()
	c.Write(bundle.String())
	c.End("", 0)
	h.Await(j.ID, func(j runs.Job) bool { return j.State.Final() })

	got := h.job("bob", http.MethodGet, "/api/jobs/"+j.ID, "", http.StatusOK)
	if got.Artifacts.State != "collected" || got.Artifacts.Files != 1 || got.Artifacts.List == nil ||
		len(*got.Artifacts.List) != 1 || (*got.Artifacts.List)[0] != (gen.RunJobFile{Path: "app", Size: 3}) {
		t.Errorf("the job's artifacts = %+v", got.Artifacts)
	}
	resp := h.send("bob", http.MethodGet, "/api/jobs/"+j.ID+"/artifacts", "", http.StatusOK)
	if ct, cd := resp.Header.Get("Content-Type"), resp.Header.Get("Content-Disposition"); ct != "application/gzip" ||
		cd != `attachment; filename="job-`+j.ID+`-artifacts.tar.gz"` {
		t.Errorf("the download's headers: %q, %q", ct, cd)
	}
	zr, err := gzip.NewReader(bytes.NewReader(resp.Body))
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := io.ReadAll(zr); !bytes.Equal(b, bundle.Bytes()) {
		t.Errorf("the download holds %d bytes, want %d", len(b), bundle.Len())
	}
	var n int
	if err := h.Store.DB().QueryRow(`SELECT count(*) FROM audit_events WHERE action = 'job.artifacts_download'
		AND target_id = ?`, j.ID).Scan(&n); err != nil || n != 1 {
		t.Errorf("%d download audit entries, %v", n, err)
	}
}

// sseEvent is one event read from a stream.
type sseEvent struct {
	id, typ, data string
}

// stream is an open output stream on a real server.
type stream struct {
	h    *harness
	req  *http.Request
	resp *http.Response
	r    *bufio.Reader
	body strings.Builder
	// ev is the event being read.
	ev sseEvent
}

func (h *harness) open(target, last string) *stream {
	h.t.Helper()
	srv := httptest.NewServer(h.h)
	h.t.Cleanup(srv.Close)
	req, _ := http.NewRequestWithContext(h.t.Context(), http.MethodGet, srv.URL+target, nil)
	req.Header.Set("X-Test-User", "bob")
	if last != "" {
		req.Header.Set("Last-Event-ID", last)
	}
	resp, err := srv.Client().Do(req)
	if err != nil {
		h.t.Fatal(err)
	}
	h.t.Cleanup(func() { _ = resp.Body.Close() })
	if resp.StatusCode != http.StatusOK {
		h.t.Fatalf("GET %s = %d", target, resp.StatusCode)
	}
	return &stream{h: h, req: req, resp: resp, r: bufio.NewReader(resp.Body)}
}

// until reads the stream up to a line that starts with prefix, and
// returns the events read.
func (s *stream) until(prefix string) []sseEvent {
	s.h.t.Helper()
	var out []sseEvent
	ev := &s.ev
	for {
		line, err := s.r.ReadString('\n')
		if err != nil {
			s.h.t.Fatalf("reading the stream for %q after %q: %v", prefix, s.body.String(), err)
		}
		s.body.WriteString(line)
		switch {
		case strings.HasPrefix(line, "id: "):
			ev.id = strings.TrimSpace(strings.TrimPrefix(line, "id: "))
		case strings.HasPrefix(line, "event: "):
			ev.typ = strings.TrimSpace(strings.TrimPrefix(line, "event: "))
		case strings.HasPrefix(line, "data: "):
			ev.data = strings.TrimSpace(strings.TrimPrefix(line, "data: "))
			out = append(out, *ev)
			*ev = sseEvent{}
		}
		if strings.HasPrefix(line, prefix) {
			return out
		}
	}
}

// end reads the stream to its end and checks it against the spec.
func (s *stream) end() []sseEvent {
	s.h.t.Helper()
	out := s.until("event: end")
	out = append(out, s.until("data: ")...)
	rest, _ := io.ReadAll(s.r)
	s.body.Write(rest)
	s.h.v.Check(s.h.t, s.req, s.resp.StatusCode, s.resp.Header, []byte(s.body.String()))
	return out
}

func output(t *testing.T, ev sseEvent) (string, int64) {
	t.Helper()
	var o gen.RunJobOutput
	if err := json.Unmarshal([]byte(ev.data), &o); err != nil || ev.typ != "output" {
		t.Fatalf("event %+v: %v", ev, err)
	}
	return string(o.Data), o.Offset
}

func TestOutputStream(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	j := h.Start(runs.StartRequest{})
	c := h.Run(j)
	s := h.open("/api/jobs/"+j.ID+"/output", "")
	if evs := s.until("data: "); len(evs) != 1 || evs[0].typ != "state" || !strings.Contains(evs[0].data, `"state":"running"`) {
		t.Fatalf("the stream starts with %+v", evs)
	}
	// With nothing to send it sends a heartbeat: the job's own timer and
	// the stream's are on the clock.
	if err := h.Clock.BlockUntil(t.Context(), 2); err != nil {
		t.Fatal(err)
	}
	h.Clock.Advance(heartbeat)
	s.until(": heartbeat")
	c.Write("hello\n")
	evs := s.until("data: ")
	if data, offset := output(t, evs[0]); data != "hello\n" || offset != 6 || evs[0].id != "6" {
		t.Errorf("the output event = %+v", evs[0])
	}
	c.Write("bye\n")
	c.End(h.Result(j.ID, 0), 0)
	evs = s.end()
	last := evs[len(evs)-1]
	var ended gen.RunJob
	if err := json.Unmarshal([]byte(last.data), &ended); err != nil || last.typ != "end" || ended.State != gen.RunJobStatePassed ||
		ended.OutputBytes != 10 {
		t.Errorf("the stream ends with %+v, %v", last, err)
	}
	var all string
	for _, ev := range evs {
		if ev.typ == "output" {
			data, _ := output(t, ev)
			all += data
		}
	}
	if all != "bye\n" {
		t.Errorf("the rest of the output = %q", all)
	}

	// A stream that resumes gets what follows the offset, by the header
	// or the query, and the end.
	for _, resumed := range []*stream{h.open("/api/jobs/"+j.ID+"/output", "6"), h.open("/api/jobs/"+j.ID+"/output?offset=6", "")} {
		evs = resumed.end()
		if len(evs) != 3 || evs[0].typ != "state" || evs[2].typ != "end" {
			t.Fatalf("the resumed stream = %+v", evs)
		}
		if data, offset := output(t, evs[1]); data != "bye\n" || offset != 10 {
			t.Errorf("the resumed output = %q at %d", data, offset)
		}
	}
	h.send("bob", http.MethodGet, "/api/jobs/"+j.ID+"/output?offset=-1", "", http.StatusBadRequest)
	h.send("bob", http.MethodGet, "/api/jobs/"+j.ID+"/output?offset=x", "", http.StatusBadRequest)

	// A user's streams are capped.
	live := h.Start(runs.StartRequest{})
	var open []*stream
	for range runsapi.MaxStreams {
		st := h.open("/api/jobs/"+live.ID+"/output", "")
		st.until("data: ")
		open = append(open, st)
	}
	resp := h.send("bob", http.MethodGet, "/api/jobs/"+live.ID+"/output", "", http.StatusTooManyRequests)
	if resp.Header.Get("Retry-After") == "" {
		t.Error("a refused stream has no Retry-After")
	}
	// One that closes frees its place.
	_ = open[0].resp.Body.Close()
	if _, err := h.Jobs.Cancel(h.Ctx, live.ID); err != nil {
		t.Fatal(err)
	}
	for _, st := range open[1:] {
		st.end()
	}
	h.send("bob", http.MethodGet, "/api/jobs/"+live.ID+"/output", "", http.StatusOK)
}
