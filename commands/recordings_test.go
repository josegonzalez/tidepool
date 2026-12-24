package commands

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/josegonzalez/tidepool/internal/api/gen"
)

// TestRecordingsListCLI lists and searches sessions against a fake API.
// It sets the environment and swaps stdout, so it isn't parallel.
func TestRecordingsListCLI(t *testing.T) {
	ended := `{"id":"s1","target_kind":"vm","target_id":"vm-b","target":"brave-otter","user_id":"u-bob","user":"bob",
		"kind":"ssh","path":"gateway","pty":true,"started_at":"2026-12-18T12:00:00Z","ended_at":"2026-12-18T12:04:12Z",
		"bytes_in":1,"bytes_out":2,"search":{"indexed":true,"truncated":false,"matches":[{"source":"output","at":75.5,
		"parts":[{"text":"$ kubectl "},{"text":"apply","hit":true},{"text":" -f\ndeploy.yaml \u001b[8m` + strings.Repeat("x", 80) + `"}]}]}}`
	const running = `{"id":"s2","target_kind":"vm","target_id":"vm-b","target":"brave-otter","user_id":"u-bob","user":"bob",
		"kind":"exec","path":"gateway","pty":false,"started_at":"2026-12-18T13:00:00Z","bytes_in":0,"bytes_out":0,
		"search":{"indexed":false,"truncated":false,"matches":[]}}`
	const plain = `{"id":"s3","target_kind":"vm","target_id":"vm-b","target":"brave\u001b]0;pwned\u0007-otter","user_id":"u-bob","user":"bo\u009bb",
		"kind":"exec","path":"gateway","pty":false,"started_at":"2026-12-18T13:00:00Z","ended_at":"2026-12-18T13:00:01Z",
		"bytes_in":0,"bytes_out":0}`
	const empty = `{"id":"s4","target_kind":"vm","target_id":"vm-b","target":"brave-otter","user_id":"u-bob","user":"bob",
		"kind":"exec","path":"gateway","pty":false,"started_at":"2026-12-18T13:00:00Z","ended_at":"2026-12-18T13:00:01Z",
		"bytes_in":0,"bytes_out":0,"search":{"indexed":true,"truncated":false,"matches":[]}}`
	var mu sync.Mutex
	var queries []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		queries = append(queries, r.URL.RawQuery)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path != "/api/sessions" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if r.URL.Query().Get("q") == "bad" {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, `{"error":{"code":"bad_request","message":"The q is not valid: column 1: nope."}}`)
			return
		}
		_, _ = io.WriteString(w, `{"items":[`+ended+`,`+running+`,`+plain+`,`+empty+`],"next_cursor":"Mg"}`)
	}))
	defer srv.Close()
	file := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(file, []byte("t"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TIDEPOOL_SERVER", srv.URL)
	t.Setenv("TIDEPOOL_TOKEN_FILE", file)

	r := runCLI(t, "recordings", "list", "kubectl user:bob", "--from", "2026-12-01T00:00:00Z", "--limit", "10")
	if r.code != 0 {
		t.Fatalf("recordings list = %d %s", r.code, r.stderr)
	}
	for _, want := range []string{"s1", "bob", "brave-otter", "4m12s", "1m15s $ kubectl [apply] -f deploy.yaml", "…", "running",
		"(not indexed yet)"} {
		if !strings.Contains(r.stdout, want) {
			t.Errorf("missing %q in %q", want, r.stdout)
		}
	}
	if strings.ContainsAny(r.stdout, "\x1b\x07\u009b") {
		t.Errorf("control characters printed: %+q", r.stdout)
	}
	if !strings.Contains(r.stderr, "More sessions match") {
		t.Errorf("stderr %q", r.stderr)
	}
	mu.Lock()
	got := queries[len(queries)-1]
	mu.Unlock()
	if got != "from=2026-12-01T00%3A00%3A00Z&limit=10&q=kubectl+user%3Abob" {
		t.Errorf("query %q", got)
	}
	if out := ok(t, "recordings", "list", "--json"); !strings.Contains(out, `"matches"`) {
		t.Errorf("--json = %q", out)
	}
	if out := fail(t, "recordings", "list", "bad"); !strings.Contains(out, "column 1") {
		t.Errorf("a bad query = %q", out)
	}
	if out := fail(t, "recordings", "list", "--limit", "0"); !strings.Contains(out, "--limit") {
		t.Errorf("--limit 0 = %q", out)
	}
}

func TestFirstMatchDropsControlCharacters(t *testing.T) {
	t.Parallel()
	hit := true
	s := &gen.SessionSearch{Indexed: true, Matches: []gen.SearchMatch{{At: 2, Parts: []gen.SearchPart{
		{Text: "deploy\x1b[1m", Hit: &hit}, {Text: " \x1b]52;c;cm0K\x07\tnow\r\nhidden\u009b"}}}}}
	if got := firstMatch(s); got != "2s [deploy[1m] ]52;c;cm0K now hidden" {
		t.Errorf("firstMatch = %+q", got)
	}
}
