package commands

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/josegonzalez/tidepool/internal/api/gen"
)

// fakeRecordings serves the rehydrate and download endpoints for one
// recording, r1, whose fetch takes polls answers to finish. A recording
// named bad fails its fetch, and one named lost is forgotten after the
// first ask. It counts the POSTs and notes whether one asked to retry.
type fakeRecordings struct {
	mu     sync.Mutex
	polls  int
	posts  int
	retry  bool
	onDisk bool
}

func (f *fakeRecordings) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	writeErr := func(status int, code, msg string) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"code": code, "message": msg}})
	}
	if r.Method == http.MethodPost {
		f.posts++
		f.retry = f.retry || r.URL.Query().Get("retry") == "1"
	}
	switch r.Method + " " + r.URL.Path {
	case "POST /api/recordings/r1/rehydrate", "GET /api/recordings/r1/rehydrate":
		rec := gen.Recording{Id: "r1", State: gen.RecordingStateArchived}
		status := http.StatusAccepted
		if r.Method == http.MethodGet {
			status = http.StatusOK
		}
		switch f.polls {
		case 0, 2:
			rec.Rehydrate = &gen.RehydrateStatus{State: gen.RehydrateStatusStateQueued}
		case 1:
			rec.Rehydrate = &gen.RehydrateStatus{State: gen.RehydrateStatusStateRunning, FetchedBytes: 5, SizeBytes: 10}
		default:
			f.onDisk = true
			rec.State, rec.OnDisk, status = gen.RecordingStateRehydrated, true, http.StatusOK
		}
		f.polls++
		w.Header().Set("Content-Type", "application/json")
		if !rec.OnDisk {
			w.Header().Set("Retry-After", "0")
		}
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(rec)
	case "POST /api/recordings/lost/rehydrate", "GET /api/recordings/lost/rehydrate":
		rec := gen.Recording{Id: "lost", State: gen.RecordingStateArchived}
		if r.Method == http.MethodPost {
			rec.Rehydrate = &gen.RehydrateStatus{State: gen.RehydrateStatusStateQueued}
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Retry-After", "0")
		_ = json.NewEncoder(w).Encode(rec)
	case "POST /api/recordings/bad/rehydrate", "GET /api/recordings/bad/rehydrate":
		msg := "the copy doesn't match"
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusAccepted)
		_ = json.NewEncoder(w).Encode(gen.Recording{Id: "bad", Rehydrate: &gen.RehydrateStatus{State: gen.RehydrateStatusStateFailed, Error: &msg}})
	case "POST /api/recordings/junk/rehydrate":
		_, _ = w.Write([]byte("not json"))
	case "GET /api/recordings/r1.cast":
		if !f.onDisk {
			writeErr(http.StatusConflict, "recording_archived", "the recording is in the archive")
			return
		}
		_, _ = w.Write([]byte("cast\n"))
	case "GET /api/recordings/bad.cast":
		writeErr(http.StatusConflict, "recording_archived", "the recording is in the archive")
	default:
		writeErr(http.StatusNotFound, "not_found", "no recording")
	}
}

func (f *fakeRecordings) reset() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.polls, f.posts, f.retry, f.onDisk = 0, 0, false, false
}

// asked returns how many POSTs there were and whether one retried.
func (f *fakeRecordings) asked() (int, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.posts, f.retry
}

// TestRecordingsCLI rehydrates and downloads recordings. It sets the
// environment and swaps stdout, so it isn't parallel.
func TestRecordingsCLI(t *testing.T) {
	f := &fakeRecordings{}
	hs := httptest.NewServer(f)
	t.Cleanup(hs.Close)
	token := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(token, []byte("bob"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TIDEPOOL_SERVER", hs.URL)
	t.Setenv("TIDEPOOL_TOKEN_FILE", token)

	if out := ok(t, "recordings", "rehydrate", "r1"); !strings.Contains(out, "Fetching recording r1 from the archive") {
		t.Errorf("rehydrate = %q", out)
	}
	f.reset()
	r := runCLI(t, "recordings", "rehydrate", "r1", "--wait")
	if r.code != 0 || !strings.Contains(r.stdout, "r1 is on the control server's disk") ||
		!strings.Contains(r.stdout+r.stderr, "5 of 10 bytes") {
		t.Errorf("rehydrate --wait = %d %q %q", r.code, r.stdout, r.stderr)
	}
	// It posted once and then only asked how it was going.
	if posts, retry := f.asked(); posts != 1 || retry {
		t.Errorf("rehydrate --wait posted %d times, retry %v", posts, retry)
	}
	if out := ok(t, "recordings", "rehydrate", "r1", "--json"); !strings.Contains(out, `"on_disk": true`) {
		t.Errorf("rehydrate --json = %q", out)
	}
	f.reset()
	ok(t, "recordings", "rehydrate", "r1", "--retry")
	if _, retry := f.asked(); !retry {
		t.Error("--retry didn't ask to retry")
	}
	if out := fail(t, "recordings", "rehydrate", "lost", "--wait"); !strings.Contains(out, "stopped fetching") {
		t.Errorf("a forgotten fetch = %q", out)
	}
	if out := fail(t, "recordings", "rehydrate", "bad", "--wait"); !strings.Contains(out, "doesn't match") ||
		!strings.Contains(out, "--retry") {
		t.Errorf("a failed fetch = %q", out)
	}
	if out := fail(t, "recordings", "rehydrate", "junk"); !strings.Contains(out, "isn't valid") {
		t.Errorf("a broken answer = %q", out)
	}
	if out := fail(t, "recordings", "rehydrate", "nope"); !strings.Contains(out, "no recording") {
		t.Errorf("a missing recording = %q", out)
	}

	// A download of an archived recording fetches it back first.
	f.reset()
	dir := t.TempDir()
	file := filepath.Join(dir, "r1.cast")
	if out := ok(t, "recordings", "download", "r1", "-o", file); !strings.Contains(out, "(5 bytes)") {
		t.Errorf("download = %q", out)
	}
	if got, _ := os.ReadFile(file); string(got) != "cast\n" {
		t.Errorf("downloaded %q", got)
	}
	if out := ok(t, "recordings", "download", "r1", "-o", "-"); out != "cast\n" {
		t.Errorf("download to stdout = %q", out)
	}
	t.Chdir(dir)
	if out := ok(t, "recordings", "download", "r1"); !strings.Contains(out, "to r1.cast") {
		t.Errorf("download to the default name = %q", out)
	}
	if out := fail(t, "recordings", "download", "bad"); !strings.Contains(out, "doesn't match") {
		t.Errorf("a download whose fetch fails = %q", out)
	}
	if out := fail(t, "recordings", "download", "nope"); !strings.Contains(out, "no recording") {
		t.Errorf("a missing download = %q", out)
	}
	if out := fail(t, "recordings", "download", "r1", "-o", filepath.Join(dir, "missing", "x.cast")); !strings.Contains(out, "can't write") {
		t.Errorf("an unwritable file = %q", out)
	}
}

func TestProgressLine(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		r    gen.Recording
		want string
	}{
		{gen.Recording{}, "Fetching from the archive"},
		{gen.Recording{Rehydrate: &gen.RehydrateStatus{State: gen.RehydrateStatusStateQueued}}, "Waiting"},
		{gen.Recording{Rehydrate: &gen.RehydrateStatus{State: gen.RehydrateStatusStateDone}}, "done"},
	} {
		if got := progressLine(c.r); !strings.Contains(got, c.want) {
			t.Errorf("progressLine(%+v) = %q", c.r, got)
		}
	}
}
