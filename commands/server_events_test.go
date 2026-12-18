package commands

import (
	"bufio"
	"context"
	"io"
	"net/http"
	"net/http/cookiejar"
	"strings"
	"testing"
)

// The event streams are mounted, carry the activity feed, and end when
// the server shuts down instead of holding it open; the browser tests'
// publishing route isn't in a build without the uitest tag. Signed out,
// every feed route refuses without showing entries.
func TestServerEventStreams(t *testing.T) {
	t.Parallel()
	st := newServerTest(t, "server:\n  http_listen: \":8181\"\n  metrics_listen: \"off\"\nauth:\n  bootstrap_admin: \"admin:a temporary password\"\n")
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- st.cmd.run(ctx) }()
	st.nextListen(done)
	base := "http://" + st.addr(":8181")

	// Signed out, the feed's routes refuse: pages redirect to sign-in,
	// the rest answer 401, and none of them carries the feed.
	noRedirect := &http.Client{Transport: newClient(nil).Transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	for path, want := range map[string]int{
		"/":                   http.StatusSeeOther,
		"/ui/activity":        http.StatusSeeOther,
		"/ui/activity/stream": http.StatusUnauthorized,
		"/api/events":         http.StatusUnauthorized,
	} {
		req, err := http.NewRequest(http.MethodGet, base+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		if strings.HasSuffix(path, "stream") || strings.HasPrefix(path, "/api/") {
			// What EventSource sends.
			req.Header.Set("Accept", "text/event-stream")
		}
		resp, err := noRedirect.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != want || strings.Contains(string(body), "activity-list") || resp.Header.Get("Content-Type") == "text/event-stream" {
			t.Errorf("signed-out GET %s = %d %s", path, resp.StatusCode, resp.Header.Get("Content-Type"))
		}
	}

	client := signInAdmin(t, base)

	if uiTest == nil {
		resp, err := client.Post(base+"/test/activity", "application/x-www-form-urlencoded", strings.NewReader("summary=x"))
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Errorf("POST /test/activity = %d without the uitest tag", resp.StatusCode)
		}
	}

	open := func(c *http.Client) []*http.Response {
		var streams []*http.Response
		for _, path := range []string{"/api/events", "/ui/activity/stream"} {
			req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, base+path, nil)
			if err != nil {
				t.Fatal(err)
			}
			resp, err := c.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = resp.Body.Close() })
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
		return streams
	}
	streams := open(client)

	// Signing out ends the session's open streams, and only those.
	other := signIn(t, base, "admin", "the admin's own password")
	signedOut := open(other)
	req, err := http.NewRequest(http.MethodDelete, base+"/api/session", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := other.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("DELETE /api/session = %d", resp.StatusCode)
	}
	for _, resp := range signedOut {
		if _, err := io.ReadAll(resp.Body); err != nil {
			t.Errorf("reading to the end of a signed-out stream: %v", err)
		}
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

// signInAdmin signs in as the bootstrap admin and changes the temporary
// password, returning a client that carries the session.
func signInAdmin(t *testing.T, base string) *http.Client {
	t.Helper()
	client := signIn(t, base, "admin", "a temporary password")
	resp, err := client.Post(base+"/api/me/password", "application/json", strings.NewReader(`{"new_password":"the admin's own password"}`))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode >= 300 {
		t.Fatalf("POST /api/me/password = %d", resp.StatusCode)
	}
	return client
}

// signIn returns a client with a new session for the user.
func signIn(t *testing.T, base, name, password string) *http.Client {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Transport: newClient(nil).Transport, Jar: jar}
	body := `{"username":"` + name + `","password":"` + password + `"}`
	resp, err := client.Post(base+"/api/session", "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode >= 300 {
		t.Fatalf("POST /api/session = %d", resp.StatusCode)
	}
	return client
}
