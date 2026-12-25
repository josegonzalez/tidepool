package commands

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mitchellh/cli"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/jobrun"
)

// streams is an API whose output stream answers each request with the
// next of its answers, and the last one from then on.
type streams struct {
	mu      sync.Mutex
	answers []func(w http.ResponseWriter)
	paths   []string
}

func (s *streams) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	answer := s.answers[0]
	if len(s.answers) > 1 {
		s.answers = s.answers[1:]
	}
	s.paths = append(s.paths, r.URL.RequestURI())
	s.mu.Unlock()
	answer(w)
}

func (s *streams) asked() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.paths...)
}

func busy(w http.ResponseWriter) { w.WriteHeader(http.StatusServiceUnavailable) }

// sse answers with an event stream of the lines, and ends it.
func sse(lines ...string) func(http.ResponseWriter) {
	return func(w http.ResponseWriter) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, strings.Join(lines, ""))
	}
}

func outputEvent(data string, offset string) string {
	return "id: " + offset + "\nevent: output\ndata: {\"offset\":" + offset + ",\"data\":\"" +
		base64.StdEncoding.EncodeToString([]byte(data)) + "\"}\n\n"
}

// follower returns a follower of job j1 on an API that gives the
// answers, with the clock its waits are on.
func newFollower(t *testing.T, answers ...func(http.ResponseWriter)) (*jobFollower, *streams, *clock.Fake, *bytes.Buffer) {
	t.Helper()
	api := &streams{answers: answers}
	srv := httptest.NewServer(api)
	t.Cleanup(srv.Close)
	clk := clock.NewFake(time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC))
	out := &bytes.Buffer{}
	return &jobFollower{c: &apiCommand{server: srv.URL, token: "bob", httpClient: srv.Client()}, clk: clk, out: out, until: -1,
		job: gen.RunJob{Id: "j1"}}, api, clk, out
}

// A stream that is refused as busy, or ends before the job does, is
// opened again from the output read, after a wait that doubles until a
// stream sends something.
func TestJobFollowRetries(t *testing.T) {
	t.Parallel()
	f, api, clk, out := newFollower(t,
		busy, busy,
		// Output the CLI can't read is passed over; the stream then ends
		// without the job's end.
		sse("event: state\ndata: {\"id\":\"j1\",\"state\":\"running\"}\n\n", "event: output\ndata: {not json\n\n", outputEvent("ab", "2")),
		busy,
		sse(outputEvent("cd", "4"), "event: end\ndata: {\"id\":\"j1\",\"state\":\"passed\",\"exit_code\":0}\n\n"))
	done := make(chan error, 1)
	go func() {
		_, err := f.follow(t.Context())
		done <- err
	}()
	for _, wait := range []time.Duration{firstRetry, 2 * firstRetry, firstRetry, 2 * firstRetry} {
		if err := clk.BlockUntil(t.Context(), 1); err != nil {
			t.Fatal(err)
		}
		// One less than the wait isn't enough.
		clk.Advance(wait - time.Nanosecond)
		select {
		case err := <-done:
			t.Fatalf("the follow ended before a wait of %s: %v", wait, err)
		default:
		}
		clk.Advance(time.Nanosecond)
	}
	if err := <-done; err != nil {
		t.Fatalf("follow() = %v", err)
	}
	if out.String() != "abcd" || f.job.State != gen.RunJobStatePassed || jobExit(f.job) != 0 {
		t.Errorf("the follow read %q and ended with %+v", out.String(), f.job)
	}
	asked := api.asked()
	if len(asked) != 5 || !strings.HasSuffix(asked[2], "offset=0") || !strings.HasSuffix(asked[4], "offset=2") {
		t.Errorf("the streams asked for: %v", asked)
	}
}

func TestJobFollowEnds(t *testing.T) {
	t.Parallel()
	t.Run("up to an offset", func(t *testing.T) {
		t.Parallel()
		f, api, _, out := newFollower(t, sse(outputEvent("ab", "2"), outputEvent("cd", "4")))
		f.until = 2
		if _, err := f.follow(t.Context()); err != nil || out.String() != "ab" {
			t.Errorf("follow() = %v, read %q", err, out.String())
		}
		// With that much read there is nothing to ask for.
		if _, err := f.follow(t.Context()); err != nil || len(api.asked()) != 1 {
			t.Errorf("a second follow = %v, after %v", err, api.asked())
		}
	})
	t.Run("not an event stream", func(t *testing.T) {
		t.Parallel()
		f, _, _, _ := newFollower(t, func(w http.ResponseWriter) { _, _ = io.WriteString(w, "<html>") })
		if _, err := f.follow(t.Context()); err == nil || !strings.Contains(err.Error(), "rather than an event stream") {
			t.Errorf("follow() = %v", err)
		}
	})
	t.Run("refused", func(t *testing.T) {
		t.Parallel()
		f, api, _, _ := newFollower(t, func(w http.ResponseWriter) { w.WriteHeader(http.StatusNotFound) })
		if _, err := f.follow(t.Context()); err == nil || len(api.asked()) != 1 {
			t.Errorf("follow() = %v, after %v", err, api.asked())
		}
	})
	t.Run("output not written", func(t *testing.T) {
		t.Parallel()
		f, _, _, _ := newFollower(t, sse(outputEvent("ab", "2")))
		f.out = failingWriter{}
		if _, err := f.follow(t.Context()); err == nil || !strings.Contains(err.Error(), "can't write the output: closed") {
			t.Errorf("follow() = %v", err)
		}
	})
	t.Run("output dropped", func(t *testing.T) {
		t.Parallel()
		f, _, _, _ := newFollower(t, sse(outputEvent("ab", "2"), "event: end\ndata: {\"id\":\"j1\",\"state\":\"canceled\",\"exit_code\":0}\n\n"))
		f.out, f.clk = nil, nil
		if j, err := f.follow(t.Context()); err != nil || jobExit(j) != exitJobCanceled || f.offset != 2 {
			t.Errorf("follow() = %+v, %v", j, err)
		}
	})
	t.Run("interrupted", func(t *testing.T) {
		t.Parallel()
		f, _, clk, _ := newFollower(t, busy)
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan error, 1)
		go func() {
			_, err := f.follow(ctx)
			done <- err
		}()
		if err := clk.BlockUntil(t.Context(), 1); err != nil {
			t.Fatal(err)
		}
		cancel()
		if err := <-done; err == nil || !strings.Contains(err.Error(), "interrupted; job j1 goes on") {
			t.Errorf("follow() = %v", err)
		}
	})
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("closed") }

// job-run takes the command and the artifacts folder as base64, so the
// account's shell, whichever it is, has nothing to read in them.
func TestJobRunEncodedFlags(t *testing.T) {
	t.Parallel()
	encode := base64.RawURLEncoding.EncodeToString
	command := `printf '%s\n' "it's" \\ $HOME; echo (date) | cat`
	var mode string
	var got jobrun.Options
	run := func(args ...string) (int, string) {
		ui := cli.NewMockUi()
		c := &JobRunCommand{}
		c.Context, c.Ui = t.Context(), ui
		c.run = func(m string, o jobrun.Options) int {
			mode, got = m, o
			return 7
		}
		code := c.Run(args)
		return code, ui.ErrorWriter.String()
	}
	if code, errs := run("--id", "j1", "--offset", "3", "--start", "--max-runtime", "90s", "--command-b64", encode([]byte(command))); code != 7 ||
		mode != jobrun.ModeRun || got.Command != command || !got.Start || got.Offset != 3 || got.MaxRuntime != 90*time.Second || got.ID != "j1" {
		t.Errorf("job-run = %d %q: %s %+v", code, errs, mode, got)
	}
	if code, errs := run("--id", "j1", "--offset", "3"); code != 7 || got.Start || got.Command != "" {
		t.Errorf("job-run without --start = %d %q: %+v", code, errs, got)
	}
	path := `my 'dist' \(x)`
	if code, errs := run("--mode", "tar", "--path-b64", encode([]byte(path))); code != 7 || mode != jobrun.ModeTar || got.Path != path {
		t.Errorf("job-run --mode tar = %d %q: %s %+v", code, errs, mode, got)
	}
	for _, flag := range []string{"--command-b64", "--path-b64"} {
		if code, errs := run(flag, "not base64!"); code != 1 || !strings.Contains(errs, flag+" isn't unpadded URL-safe base64") {
			t.Errorf("job-run %s with something else = %d %q", flag, code, errs)
		}
	}
}

// The modes reach the runner: a tar of a folder that isn't there fails
// as tar does, and a job that was never started is lost.
func TestJobRunModes(t *testing.T) {
	encode := base64.RawURLEncoding.EncodeToString
	r := runCLI(t, "job-run", "--mode", "tar", "--path-b64", encode([]byte(t.TempDir()+"/missing")))
	if r.code == 0 || r.stderr == "" {
		t.Errorf("job-run --mode tar of a missing folder = %d %q %q", r.code, r.stdout, r.stderr)
	}
	r = runCLI(t, "job-run", "--id", "n4zbomimwwo5juq5htuhobc3ax", "--base", t.TempDir()+"/jobs", "--offset", "0")
	if res, ok := jobrun.ParseResult(r.stderr); r.code != 0 || !ok || res.State != jobrun.StateLost {
		t.Errorf("job-run of a job that was never started = %d %q %q", r.code, r.stdout, r.stderr)
	}
}
