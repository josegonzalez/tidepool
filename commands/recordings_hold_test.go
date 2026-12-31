package commands

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/api/gen"
)

// fakeHolds serves the hold routes, noting each request's method, path
// and body. r1 is held by PUT and released by DELETE; holds by search
// match matched recordings.
type fakeHolds struct {
	mu      sync.Mutex
	matched int
	calls   []string
}

func (f *fakeHolds) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	body, _ := io.ReadAll(r.Body)
	f.calls = append(f.calls, r.Method+" "+r.URL.Path+" "+strings.TrimSpace(string(body)))
	w.Header().Set("Content-Type", "application/json")
	switch r.Method + " " + r.URL.Path {
	case "PUT /api/recordings/r1/hold":
		var in gen.RecordingHoldRequest
		_ = json.Unmarshal(body, &in)
		_ = json.NewEncoder(w).Encode(gen.Recording{Id: "r1", LegalHold: &gen.RecordingHold{Reason: in.Reason, At: time.Now()}})
	case "DELETE /api/recordings/r1/hold":
		_ = json.NewEncoder(w).Encode(gen.Recording{Id: "r1"})
	case "POST /api/recordings/holds":
		var in gen.RecordingHoldsRequest
		_ = json.Unmarshal(body, &in)
		res := gen.RecordingHoldsResult{Matched: f.matched, DryRun: in.DryRun != nil && *in.DryRun}
		if !res.DryRun {
			res.Changed = f.matched
		}
		_ = json.NewEncoder(w).Encode(res)
	default:
		w.WriteHeader(http.StatusNotFound)
		_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"code": "not_found", "message": "no recording"}})
	}
}

func (f *fakeHolds) take() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := f.calls
	f.calls = nil
	return out
}

// TestRecordingsHoldCLI places and lifts holds. It sets the environment
// and swaps stdout, so it isn't parallel.
func TestRecordingsHoldCLI(t *testing.T) {
	f := &fakeHolds{matched: 3}
	hs := httptest.NewServer(f)
	t.Cleanup(hs.Close)
	token := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(token, []byte("ada"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TIDEPOOL_SERVER", hs.URL)
	t.Setenv("TIDEPOOL_TOKEN_FILE", token)

	if out := ok(t, "recordings", "hold", "r1", "--reason", "case 4411"); !strings.Contains(out, "r1 is under legal hold: \"case 4411\"") {
		t.Errorf("hold = %q", out)
	}
	if out := ok(t, "recordings", "hold", "r1", "--reason", "case 4411", "--json"); !strings.Contains(out, `"legal_hold"`) {
		t.Errorf("hold --json = %q", out)
	}
	f.take()
	if out := ok(t, "recordings", "release", "r1", "--reason", "settled"); !strings.Contains(out, "r1 isn't under legal hold") {
		t.Errorf("release = %q", out)
	}
	if calls := f.take(); len(calls) != 1 || calls[0] != `DELETE /api/recordings/r1/hold {"reason":"settled"}` {
		t.Errorf("release sent %q", calls)
	}
	if out := fail(t, "recordings", "release", "r1"); !strings.Contains(out, "no reason given") || !strings.Contains(out, "lifted") {
		t.Errorf("release without a reason = %q", out)
	}
	if out := fail(t, "recordings", "hold", "r1"); !strings.Contains(out, "no reason given") {
		t.Errorf("hold without a reason = %q", out)
	}
	if out := fail(t, "recordings", "hold", "--reason", "x"); !strings.Contains(out, "give a recording's id") {
		t.Errorf("hold without a recording = %q", out)
	}
	if out := fail(t, "recordings", "hold", "r1", "--query", "user:vera", "--reason", "x"); !strings.Contains(out, "not both") {
		t.Errorf("hold with both = %q", out)
	}
	if out := fail(t, "recordings", "hold", "nope", "--reason", "x"); !strings.Contains(out, "no recording") {
		t.Errorf("hold of a missing recording = %q", out)
	}
	if out := fail(t, "recordings", "release", "nope", "--reason", "x"); !strings.Contains(out, "no recording") {
		t.Errorf("release of a missing recording = %q", out)
	}

	// By search: a dry run, then the count.
	f.take()
	if out := fail(t, "recordings", "hold", "--query", "user:vera", "--reason", "case"); !strings.Contains(out, "--force") {
		t.Errorf("hold by search without --force = %q", out)
	}
	if calls := f.take(); len(calls) != 1 || !strings.Contains(calls[0], `"dry_run":true`) {
		t.Errorf("hold by search without --force sent %q", calls)
	}
	out := ok(t, "recordings", "hold", "--query", "user:vera", "--from", "2026-12-01T00:00:00Z", "--to", "2027-01-01T00:00:00Z",
		"--reason", "case", "--force")
	if !strings.Contains(out, "Placed 3 recordings under legal hold") {
		t.Errorf("hold by search = %q", out)
	}
	calls := f.take()
	if len(calls) != 2 || !strings.Contains(calls[1], `"expected_count":3`) || strings.Contains(calls[1], "dry_run") ||
		!strings.Contains(calls[1], `"from":"2026-12-01T00:00:00Z"`) || !strings.Contains(calls[1], `"q":"user:vera"`) {
		t.Errorf("hold by search sent %q", calls)
	}
	if out := ok(t, "recordings", "release", "--to", "2027-01-01T00:00:00Z", "--reason", "x", "--force"); !strings.Contains(out, "Lifted the legal hold of 3") {
		t.Errorf("release by search = %q", out)
	}
	if out := ok(t, "recordings", "release", "--query", "held:true", "--reason", "x", "--force", "--json"); !strings.Contains(out, `"changed": 3`) {
		t.Errorf("release by search --json = %q", out)
	}
	if out := fail(t, "recordings", "release", "--from", "yesterday", "--reason", "x"); !strings.Contains(out, "not an RFC 3339 time") {
		t.Errorf("a bad --from = %q", out)
	}
	f.mu.Lock()
	f.matched = 0
	f.mu.Unlock()
	if out := ok(t, "recordings", "hold", "--query", "user:nobody", "--reason", "x"); !strings.Contains(out, "No recordings to change") {
		t.Errorf("hold by search of nothing = %q", out)
	}
	if out := ok(t, "recordings", "hold", "--query", "user:nobody", "--reason", "x", "--json"); !strings.Contains(out, `"matched": 0`) {
		t.Errorf("hold by search of nothing --json = %q", out)
	}
	f.take()
	f.mu.Lock()
	f.matched = 1
	f.mu.Unlock()
	if out := fail(t, "recordings", "hold", "--query", "server:x", "--reason", "x", "--server", hs.URL+"/nope"); out == "" {
		t.Error("a failing dry run printed nothing")
	}
}
