package search

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/activity"
	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/events"
	"github.com/josegonzalez/tidepool/internal/gateway"
	"github.com/josegonzalez/tidepool/internal/jobs"
	"github.com/josegonzalez/tidepool/internal/recording"
	"github.com/josegonzalez/tidepool/internal/store"
	"github.com/josegonzalez/tidepool/internal/store/storetest"
)

var start = time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)

type fixture struct {
	t   testing.TB
	st  *store.Store
	dir string
	svc *recording.Service
	q   *jobs.Queue
	x   *Index
}

func newFixture(t testing.TB) *fixture {
	t.Helper()
	clk := clock.NewFake(start)
	f := &fixture{t: t, st: storetest.New(t), dir: t.TempDir()}
	rec := audit.New(audit.Options{Store: f.st, Clock: clk})
	feed := activity.New(activity.Options{Store: f.st, Hub: events.New(events.Options{Clock: clk}), Clock: clk})
	svc, err := recording.New(recording.Options{Store: f.st, Recorder: rec, Feed: feed,
		Lookup: func(context.Context, gateway.TapInfo) (recording.TargetInfo, error) {
			return recording.TargetInfo{}, nil
		},
		DataDir: func() string { return f.dir }, Clock: clk})
	if err != nil {
		t.Fatal(err)
	}
	f.svc = svc
	f.q = jobs.New(f.st, jobs.Options{Clock: clk})
	f.x, err = New(Options{Store: f.st, Sessions: svc, Queue: f.q, Clock: clk})
	if err != nil {
		t.Fatal(err)
	}
	f.exec(`INSERT INTO users (id, username, role, source, must_change_password, uid, gid, created_at)
		VALUES ('u-bob', 'bob', 'developer', 'builtin', 0, 10000, 10000, ?)`, start)
	f.exec(`INSERT INTO templates (id, name, source, current_version, created_at, updated_at)
		VALUES ('t-go', 'go-dev', 'database', 1, ?, ?)`, start, start)
	f.exec(`INSERT INTO vms (id, seq, owner_id, name, template_id, template_version, provider_id, region, arch, state,
		created_at, updated_at) VALUES ('vm-b', 1, 'u-bob', 'brave-otter', 't-go', 1, 'p', 'r', 'amd64', 'running', ?, ?)`,
		start, start)
	return f
}

func (f *fixture) exec(q string, args ...any) {
	f.t.Helper()
	if _, err := f.st.DB().Exec(q, args...); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fixture) count(q string, args ...any) int {
	f.t.Helper()
	var n int
	if err := f.st.DB().QueryRow(q, args...).Scan(&n); err != nil {
		f.t.Fatal(err)
	}
	return n
}

// session adds an ended session with a local recording holding body,
// under policy, lasting dur.
func (f *fixture) session(id, policy, body string, dur time.Duration) string {
	f.t.Helper()
	f.exec(`INSERT INTO sessions (id, seq, target_kind, target_id, target_name, user_id, kind, path, command, pty, started_at,
		ended_at, end_reason, exit_status) VALUES (?, (SELECT coalesce(max(seq), 0) + 1 FROM sessions), 'vm', 'vm-b',
		'brave-otter', 'u-bob', 'ssh', 'gateway', NULL, 1, ?, ?, 'exit', 0)`, id, start, start.Add(dur))
	rel := filepath.Join(recording.Dir, "r-"+id+".cast")
	_ = os.MkdirAll(filepath.Join(f.dir, recording.Dir), 0o700)
	if err := os.WriteFile(filepath.Join(f.dir, rel), []byte(body), 0o600); err != nil {
		f.t.Fatal(err)
	}
	f.exec(`INSERT INTO recordings (id, session_id, policy, state, local_path, size_bytes, sha256)
		VALUES (?, ?, ?, 'local', ?, ?, ?)`, "r-"+id, id, policy, rel, len(body), strings.Repeat("a", 64))
	return "r-" + id
}

// search lists the sessions q matches, as the API does.
func (f *fixture) search(q string) string {
	f.t.Helper()
	c, err := Schema.Compile(q)
	if err != nil {
		f.t.Fatalf("%q: %v", q, err)
	}
	list, err := f.svc.List(context.Background(), recording.Filter{Where: c.Where, Args: c.Args})
	if err != nil {
		f.t.Fatalf("%q: %v", q, err)
	}
	var ids []string
	for _, s := range list {
		ids = append(ids, s.ID)
	}
	return strings.Join(ids, ",")
}

func TestIndexAndSearch(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx := context.Background()
	r1 := f.session("s1", recording.PolicyOutputInput, cast(
		[3]any{0.5, "i", "kubectl apply -f deploy.yaml\r"},
		[3]any{1.0, "o", "\x1b[32mdeployment.apps/api configured\x1b[0m\r\n"},
		[3]any{2.0, "o", "$ go test ./...\r\nok   example.com/api   1.2s\r\n"},
	), 3*time.Minute)
	r2 := f.session("s2", recording.PolicyOutput, cast(
		[3]any{1.0, "i", "never indexed\r"},
		[3]any{4.0, "o", "panic: runtime error: index out of range\r\n"},
	), 30*time.Second)
	f.session("s3", recording.PolicyOutput, cast(), time.Second)
	for _, id := range []string{r1, r2, "r-s3", "r-nope"} {
		if err := f.x.Index(ctx, id); err != nil {
			t.Fatalf("index %s: %v", id, err)
		}
	}
	if n := f.count(`SELECT count(*) FROM recordings WHERE indexed_at IS NOT NULL`); n != 3 {
		t.Errorf("%d recordings indexed", n)
	}

	for _, c := range []struct{ q, want string }{
		{"", "s3,s2,s1"},
		{"kubectl", "s1"},
		{`"deploy.yaml"`, "s1"},
		{"deploy*", "s1"},
		{"configured", "s1"},
		{"panic", "s2"},
		{"never", ""},
		{"output:kubectl", ""},
		{"output:configured", "s1"},
		{"cmd:kubectl", "s1"},
		{"commands:configured", ""},
		{"panic OR kubectl", "s2,s1"},
		{"-panic", "s3,s1"},
		{"kubectl panic", ""},
		{`"go test" example`, "s1"},
		{`"test go"`, ""},
		{"user:bob server:brave-otter template:go-dev kind:ssh", "s3,s2,s1"},
		{"duration:>=60", "s1"},
		{"duration:[10 TO 59]", "s2"},
		{"policy:output+input", "s1"},
		{"exit:0 path:gateway reason:exit", "s3,s2,s1"},
		{"RUNTIME", "s2"},
		{`"--"`, ""},
	} {
		if got := f.search(c.q); got != c.want {
			t.Errorf("search %q = %q, want %q", c.q, got, c.want)
		}
	}

	res, err := f.x.Snippets(ctx, []string{r1, r2, "r-s3", "r-nope"}, `{output commands} : "api" OR {output commands} : "kubectl"`, 3)
	if err != nil {
		t.Fatal(err)
	}
	if len(res) != 3 || len(res["r-s3"].Matches) != 0 || len(res[r2].Matches) != 0 {
		t.Fatalf("results %+v", res)
	}
	ms := res[r1].Matches
	// In time order: the command typed, then its output.
	if len(ms) != 2 || ms[0].Source != "commands" || ms[0].At != 0.5 || ms[1].Source != "output" || ms[1].At != 1.0 {
		t.Fatalf("matches %+v", ms)
	}
	var hits []string
	for _, p := range ms[1].Parts {
		if p.Hit {
			hits = append(hits, p.Text)
		}
	}
	if strings.Join(hits, ",") != "api,api" || ms[1].Parts[0].Text != "deployment.apps/" {
		t.Errorf("parts %+v", ms[1].Parts)
	}
	// The cap is per recording.
	res, err = f.x.Snippets(ctx, []string{r1, r2}, `"api" OR "kubectl" OR "runtime"`, 1)
	if err != nil {
		t.Fatal(err)
	}
	if len(res[r1].Matches) != 1 || res[r1].Matches[0].At != 0.5 || len(res[r2].Matches) != 1 {
		t.Errorf("capped %+v", res)
	}
	if res, err := f.x.Snippets(ctx, []string{"r-nope"}, "x", 3); err != nil || len(res) != 0 {
		t.Errorf("none indexed %v %v", res, err)
	}
	if res, err := f.x.Snippets(ctx, nil, "x", 3); err != nil || len(res) != 0 {
		t.Errorf("no ids %v %v", res, err)
	}

	// Indexing again replaces the text.
	if err := f.x.Index(ctx, r1); err != nil {
		t.Fatal(err)
	}
	if n := f.count(`SELECT count(*) FROM recording_docs`); n != 3 {
		t.Errorf("%d docs after reindexing", n)
	}
	if n := f.count(`SELECT count(*) FROM recording_text`); n != 3 {
		t.Errorf("%d chunks after reindexing", n)
	}

	// Of a command line that was cut only the start is searched.
	f.exec(`UPDATE sessions SET command = 'true', command_bytes = 5000 WHERE id = (SELECT session_id FROM recordings WHERE id = ?)`, r1)
	if err := f.x.Index(ctx, r1); err != nil {
		t.Fatal(err)
	}
	if n := f.count(`SELECT truncated FROM recording_docs WHERE recording_id = ?`, r1); n != 1 {
		t.Error("a recording whose command was cut doesn't say that only its start is searched")
	}
}

func TestTextGoesWithTheRecording(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx := context.Background()
	body := cast([3]any{1.0, "o", "secret words\r\n"})
	r1, r2 := f.session("s1", recording.PolicyOutput, body, time.Minute), f.session("s2", recording.PolicyOutput, body, time.Minute)
	for _, id := range []string{r1, r2} {
		if err := f.x.Index(ctx, id); err != nil {
			t.Fatal(err)
		}
	}
	f.exec(`UPDATE recordings SET state = 'deleted', local_path = NULL WHERE id = ?`, r1)
	f.exec(`DELETE FROM recordings WHERE id = ?`, r2)
	if n := f.count(`SELECT count(*) FROM recording_docs`) + f.count(`SELECT count(*) FROM recording_text`); n != 0 {
		t.Errorf("%d rows of text left", n)
	}
	if got := f.search("secret"); got != "" {
		t.Errorf("search found %q", got)
	}
	// A recording deleted while it was read isn't written.
	if err := f.x.write(ctx, r2, Text{Output: []Chunk{{Text: "x"}}}); err != nil {
		t.Fatal(err)
	}
	if err := f.x.write(ctx, r1, Text{Output: []Chunk{{Text: "x"}}}); err != nil {
		t.Fatal(err)
	}
	if n := f.count(`SELECT count(*) FROM recording_docs`); n != 0 {
		t.Errorf("%d docs for deleted recordings", n)
	}
}

func TestNotOnDisk(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx := context.Background()
	r1 := f.session("s1", recording.PolicyOutput, cast([3]any{1.0, "o", "archived words\r\n"}), time.Minute)
	f.exec(`UPDATE recordings SET state = 'archived', local_path = NULL WHERE id = ?`, r1)
	if err := f.x.Index(ctx, r1); err != nil {
		t.Fatal(err)
	}
	if n := f.count(`SELECT count(*) FROM recording_docs`); n != 0 {
		t.Errorf("an archived recording indexed from disk")
	}
	// Reindex reads it from where the archive put it.
	if err := f.x.Reindex(ctx, r1, strings.NewReader(cast([3]any{1.0, "o", "archived words\r\n"}))); err != nil {
		t.Fatal(err)
	}
	if got := f.search("archived"); got != "s1" {
		t.Errorf("search after reindex %q", got)
	}
	if err := f.x.Reindex(ctx, "r-nope", strings.NewReader("")); err != nil {
		t.Errorf("reindexing a recording that's gone: %v", err)
	}
	if err := f.x.Reindex(ctx, r1, errReader{}); err == nil {
		t.Error("a read error was dropped")
	}
	// A recording whose file isn't there is skipped.
	r2 := f.session("s2", recording.PolicyOutput, "", time.Minute)
	_ = os.Remove(filepath.Join(f.dir, recording.Dir, r2+".cast"))
	if err := f.x.Index(ctx, r2); err != nil {
		t.Errorf("a missing file: %v", err)
	}
}

type errReader struct{}

func (errReader) Read([]byte) (int, error) { return 0, errors.New("boom") }

func TestJobs(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx := context.Background()
	r1 := f.session("s1", recording.PolicyOutput, cast([3]any{1.0, "o", "queued\r\n"}), time.Minute)
	r2 := f.session("s2", recording.PolicyOutput, cast([3]any{1.0, "o", "queued too\r\n"}), time.Minute)
	if err := f.st.Tx(ctx, func(tx *sql.Tx) error { return f.x.EnqueueTx(ctx, tx, r1) }); err != nil {
		t.Fatal(err)
	}
	n, err := f.x.Backfill(ctx)
	if err != nil || n != 2 {
		t.Fatalf("backfill %d %v", n, err)
	}
	// r1's job was pending, so the backfill added only r2's.
	if n := f.count(`SELECT count(*) FROM jobs WHERE kind = ?`, JobKind); n != 2 {
		t.Errorf("%d jobs", n)
	}
	if err := f.x.handle(ctx, jobs.Job{Payload: []byte(`{"recording_id":"` + r2 + `"}`)}); err != nil {
		t.Fatal(err)
	}
	if got := f.search("too"); got != "s2" {
		t.Errorf("search %q", got)
	}
	if err := f.x.handle(ctx, jobs.Job{Payload: []byte(`nope`)}); err == nil {
		t.Error("a bad payload was accepted")
	}
	if n, err := f.x.Backfill(ctx); err != nil || n != 1 {
		t.Errorf("second backfill %d %v", n, err)
	}

	f.exec(`DROP TABLE recording_text`)
	if err := f.x.Index(ctx, r1); err == nil {
		t.Error("a broken store indexed")
	}
	if _, err := f.x.Snippets(ctx, []string{r2}, `"x"`, 1); err == nil {
		t.Error("snippets from a broken store")
	}
	f.exec(`DROP TABLE recording_docs`)
	if _, err := f.x.Snippets(ctx, []string{r2}, `"x"`, 1); err == nil {
		t.Error("snippets from a broken store")
	}
	f.exec(`DROP TABLE jobs`)
	if _, err := f.x.Backfill(ctx); err == nil {
		t.Error("backfill into a broken queue")
	}
	f.exec(`DROP TABLE recordings`)
	if _, err := f.x.Backfill(ctx); err == nil {
		t.Error("backfill from a broken store")
	}
	for _, fn := range []func() error{
		func() error { return f.x.Index(ctx, r1) },
		func() error { return f.x.Reindex(ctx, r1, strings.NewReader("")) },
	} {
		if err := fn(); err == nil {
			t.Error("a broken store read")
		}
	}
}

func TestNewNeedsItsParts(t *testing.T) {
	t.Parallel()
	if _, err := New(Options{}); err == nil {
		t.Error("New took no options")
	}
	f := newFixture(t)
	x, err := New(Options{Store: f.st, Sessions: f.svc, Queue: jobs.New(f.st, jobs.Options{})})
	if err != nil || x.clk == nil || x.log == nil {
		t.Errorf("defaults %v %v", x, err)
	}
}

func TestBound(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx, cancel := f.x.Bound(context.Background())
	defer cancel()
	if d, ok := ctx.Deadline(); !ok || time.Until(d) > Timeout {
		t.Errorf("deadline %v %v", d, ok)
	}
	var none *Index
	ctx, cancel = none.Bound(context.Background())
	if _, ok := ctx.Deadline(); ok {
		t.Error("a nil index set a deadline")
	}
	cancel()

	boom := errors.New("boom")
	expired, stop := context.WithTimeout(context.Background(), -time.Second)
	defer stop()
	if err := TimedOut(expired, boom); !errors.Is(err, ErrTimeout) {
		t.Errorf("timed out = %v", err)
	}
	if err := TimedOut(expired, nil); err != nil {
		t.Errorf("no error = %v", err)
	}
	if err := TimedOut(context.Background(), boom); !errors.Is(err, boom) {
		t.Errorf("other error = %v", err)
	}
}

func TestParts(t *testing.T) {
	t.Parallel()
	got := parts("a" + markStart + "b" + markEnd + "c" + markStart + "d")
	want := []Part{{"a", false}, {"b", true}, {"c", false}, {"d", true}}
	if len(got) != len(want) {
		t.Fatalf("%+v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("%d: %+v", i, got[i])
		}
	}
	if parts("") != nil {
		t.Error("parts of nothing")
	}
}
