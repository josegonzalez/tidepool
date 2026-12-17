package commands

import (
	"bufio"
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
)

// The event streams are mounted, carry the activity feed, and end when
// the server shuts down instead of holding it open; the browser tests'
// publishing route isn't in a build without the uitest tag.
func TestServerEventStreams(t *testing.T) {
	t.Parallel()
	st := newServerTest(t, "server:\n  http_listen: \":8181\"\n  metrics_listen: \"off\"\n")
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- st.cmd.run(ctx) }()
	st.nextListen(done)
	base := "http://" + st.addr(":8181")

	if uiTest == nil {
		resp, err := http.Post(base+"/test/activity", "application/x-www-form-urlencoded", strings.NewReader("summary=x"))
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Errorf("POST /test/activity = %d without the uitest tag", resp.StatusCode)
		}
	}

	var streams []*http.Response
	for _, path := range []string{"/api/events", "/ui/activity/stream"} {
		req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, base+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != "text/event-stream" {
			t.Fatalf("GET %s = %d %s", path, resp.StatusCode, resp.Header.Get("Content-Type"))
		}
		r := bufio.NewReader(resp.Body)
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				t.Fatalf("GET %s: %v", path, err)
			}
			if line == ": open\n" {
				break
			}
		}
		streams = append(streams, resp)
	}

	cancel()
	for _, resp := range streams {
		// The stream ends: the body reaches EOF.
		if _, err := io.ReadAll(resp.Body); err != nil {
			t.Errorf("reading to the end of a stream: %v", err)
		}
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if strings.Contains(st.logs.String(), "shutdown deadline passed") {
		t.Error("the streams held the shutdown to its deadline")
	}
}
