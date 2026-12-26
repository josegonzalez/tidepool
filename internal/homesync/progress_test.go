package homesync_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"path"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/homesync"
)

// TestWorkerSaysItGetsOn: a worker that is asked to says that it gets on
// while it reads and sends a file, but only every now and then, and one
// that isn't asked to says nothing of it.
func TestWorkerSaysItGetsOn(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		asked bool
		// step is how much time passes between two looks at the clock.
		step time.Duration
		// said is whether the worker says that it gets on.
		said bool
	}{
		"slow":      {true, 10 * time.Second, true},
		"fast":      {true, time.Microsecond, false},
		"not asked": {false, 10 * time.Second, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s, src := newStore(t), t.TempDir()
			write(t, src, "big", strings.Repeat("x", 1<<20), 0o644)
			var mu sync.Mutex
			at := time.Now()
			toWorker, fromAgent := io.Pipe()
			toAgent, fromWorker := io.Pipe()
			go func() {
				homesync.Serve(context.Background(), toWorker, fromWorker, func(j homesync.Job, b homesync.Broker) *homesync.Engine {
					e := s.engine(j, b)
					e.Now = func() time.Time {
						mu.Lock()
						defer mu.Unlock()
						at = at.Add(tc.step)
						return at
					}
					return e
				})
				_ = fromWorker.Close()
			}()
			var lines bytes.Buffer
			calls := 0
			job := homesync.Job{Op: homesync.OpPush, Root: src}
			if tc.asked {
				job.OnProgress = func() { calls++ }
			}
			res, err := homesync.Drive(context.Background(), job, fromAgent, io.TeeReader(toAgent, &lines), s)
			if err != nil || res.Files != 1 {
				t.Fatalf("Drive = %+v, %v", res, err)
			}
			// Each question and its answer count too.
			said := strings.Count(lines.String(), `"progress":true`)
			if (said > 2) != tc.said || tc.asked && calls <= said || !tc.asked && calls != 0 {
				t.Errorf("the worker said %d times that it gets on, for %d calls", said, calls)
			}
		})
	}
}

// slowBody gives a body 512 bytes at a time and says when it was read.
type slowBody struct {
	io.ReadCloser
	read func()
}

func (b slowBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p[:min(len(p), 512)])
	b.read()
	return n, err
}

// slowManifests is a client's transport over which manifests go in small
// pieces.
type slowManifests struct {
	http.RoundTripper
	read func(method string)
}

func (s slowManifests) RoundTrip(r *http.Request) (*http.Response, error) {
	if path.Base(r.URL.Path) != homesync.ManifestKey {
		return s.RoundTripper.RoundTrip(r)
	}
	r = r.Clone(r.Context())
	read := func() { s.read(r.Method) }
	if r.Body != nil {
		r.Body = slowBody{r.Body, read}
	}
	resp, err := s.RoundTripper.RoundTrip(r)
	if err == nil {
		resp.Body = slowBody{resp.Body, read}
	}
	return resp, err
}

// TestManifestIsProgress: a push gets on with each piece of the manifest
// it reads and stores, which can take longer than a push may get nowhere.
func TestManifestIsProgress(t *testing.T) {
	t.Parallel()
	s, src := newStore(t), t.TempDir()
	for i := range 40 {
		write(t, src, "f"+strconv.Itoa(i), "x", 0o644)
	}
	if _, err := run(t, s, homesync.OpPush, src, nil, 0); err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int64
	var mu sync.Mutex
	// first and last are how often the push had got on as the first and
	// the last piece of a manifest went.
	first, last := map[string]int64{}, map[string]int64{}
	e := s.engine(homesync.Job{Op: homesync.OpPush, Root: src, VMID: "vm1"}, s)
	e.Progress = func() { calls.Add(1) }
	base := s.http.Transport
	if base == nil {
		base = http.DefaultTransport
	}
	e.HTTP = &http.Client{Transport: slowManifests{base, func(method string) {
		mu.Lock()
		defer mu.Unlock()
		if _, ok := first[method]; !ok {
			first[method] = calls.Load()
		}
		last[method] = calls.Load()
	}}}
	if _, err := e.Run(t.Context()); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	for _, method := range []string{http.MethodGet, http.MethodPut} {
		if last[method]-first[method] < 5 {
			t.Errorf("%s of the manifest: %d calls before, %d after", method, first[method], last[method])
		}
	}
}

// drive runs the agent's side of a push against a worker that says lines.
func drive(job homesync.Job, lines string) error {
	job.Op = homesync.OpPush
	_, err := homesync.Drive(context.Background(), job, io.Discard, strings.NewReader(lines), nil)
	return err
}

// TestTooMuchProgressEndsAPush: a worker that floods the agent with
// progress ends its push, and one that says it as often as it may doesn't,
// also when much of it comes at once.
func TestTooMuchProgressEndsAPush(t *testing.T) {
	t.Parallel()
	const line, result = `{"progress":true}` + "\n", `{"result":{"files":1}}` + "\n"
	at := time.Now()
	stands := func() time.Time { return at }
	if err := drive(homesync.Job{Now: stands}, strings.Repeat(line, 101)+result); err == nil || !strings.Contains(err.Error(), "too often") {
		t.Errorf("a flood: %v", err)
	}
	if err := drive(homesync.Job{Now: stands}, strings.Repeat(line, 100)+result); err != nil {
		t.Errorf("many at once: %v", err)
	}
	goes := func() time.Time { at = at.Add(10 * time.Second); return at }
	if err := drive(homesync.Job{Now: goes}, strings.Repeat(line, 1000)+result); err != nil {
		t.Errorf("a long push: %v", err)
	}
}

// TestWorkerErrorIsCut: a worker can't fill the agent's log with its error.
func TestWorkerErrorIsCut(t *testing.T) {
	t.Parallel()
	b, _ := json.Marshal(map[string]string{"error": strings.Repeat("\u00e9", 1<<20)})
	if err := drive(homesync.Job{}, string(b)+"\n"); err == nil || len(err.Error()) != 2048 {
		t.Errorf("an error of %d bytes", len(err.Error()))
	}
	digits := `{"result":{"files":` + strings.Repeat("9", 3<<20) + "}}\n"
	if err := drive(homesync.Job{}, digits); err == nil || len(err.Error()) != 2048 || !strings.Contains(err.Error(), "answer isn't valid") {
		t.Errorf("a number of 3 MiB: an error of %d bytes", len(err.Error()))
	}
	if err := drive(homesync.Job{}, `{"error":"no room"}`+"\n"); err == nil || err.Error() != "no room" {
		t.Errorf("a short error: %v", err)
	}
}
