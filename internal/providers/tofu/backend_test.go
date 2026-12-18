package tofu

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"

	"github.com/josegonzalez/tidepool/internal/store/storetest"
)

// do sends a request with the session's credentials to url.
func do(t *testing.T, s Session, method, url, body string) (int, string) {
	t.Helper()
	return doAs(t, s.Username, s.Password, method, url, body)
}

func doAs(t *testing.T, user, password, method, url, body string) (int, string) {
	t.Helper()
	req, err := http.NewRequest(method, url, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if user != "" {
		req.SetBasicAuth(user, password)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func TestBackend(t *testing.T) {
	t.Parallel()
	st := storetest.New(t)
	b := NewBackend(BackendOptions{Store: st})
	t.Cleanup(func() { _ = b.Close() })
	s, end, err := b.Open("p/vm:1", false)
	if err != nil {
		t.Fatal(err)
	}
	other, endOther, err := b.Open("p/vm:2", false)
	if err != nil {
		t.Fatal(err)
	}
	defer endOther()
	if !strings.HasPrefix(s.URL, "http://127.0.0.1:") || !strings.HasSuffix(s.URL, "/tofu/state/p%2Fvm:1") {
		t.Errorf("url = %s", s.URL)
	}
	if env := s.Env(); env["TF_HTTP_PASSWORD"] != s.Password || env["TF_HTTP_LOCK_ADDRESS"] != s.URL {
		t.Errorf("env = %v", env)
	}
	check := func(name string, code int, body string, wantCode int, wantBody string) {
		t.Helper()
		if code != wantCode || !strings.Contains(body, wantBody) {
			t.Errorf("%s = %d %q, want %d %q", name, code, body, wantCode, wantBody)
		}
	}
	code, body := do(t, s, http.MethodGet, s.URL, "")
	check("get before", code, body, http.StatusNoContent, "")

	// Credentials reach only their own state, and nothing without them.
	code, _ = do(t, other, http.MethodGet, s.URL, "")
	check("another run's state", code, "", http.StatusNotFound, "")
	code, _ = doAs(t, s.Username, other.Password, http.MethodGet, s.URL, "")
	check("wrong password", code, "", http.StatusUnauthorized, "")
	code, _ = doAs(t, "nobody", s.Password, http.MethodGet, s.URL, "")
	check("unknown user", code, "", http.StatusUnauthorized, "")
	code, _ = doAs(t, "", "", http.MethodGet, s.URL, "")
	check("no credentials", code, "", http.StatusUnauthorized, "")
	code, _ = do(t, s, http.MethodGet, strings.Replace(s.URL, "/tofu/state/", "/other/", 1), "")
	check("another path", code, "", http.StatusNotFound, "")
	code, _ = do(t, s, http.MethodPut, s.URL, "{}")
	check("put", code, "", http.StatusMethodNotAllowed, "")

	code, body = do(t, s, http.MethodPost, s.URL, `{"version":4}`)
	check("post", code, body, http.StatusOK, "")
	code, body = do(t, s, http.MethodPost, s.URL, `not json`)
	check("post not json", code, body, http.StatusBadRequest, "")
	code, body = do(t, s, http.MethodGet, s.URL, "")
	check("get", code, body, http.StatusOK, `{"version":4}`)

	code, body = do(t, s, "LOCK", s.URL, `{"ID":"a","Who":"run-a"}`)
	check("lock", code, body, http.StatusOK, "")
	code, body = do(t, s, "LOCK", s.URL, `{"ID":"a","Who":"run-a"}`)
	check("lock again", code, body, http.StatusOK, "")
	code, body = do(t, s, "LOCK", s.URL, `{"ID":"b"}`)
	check("lock held", code, body, http.StatusLocked, `"Who":"run-a"`)
	code, body = do(t, s, "LOCK", s.URL, `{}`)
	check("lock without an id", code, body, http.StatusBadRequest, "")
	code, body = do(t, s, http.MethodPost, s.URL+"?ID=b", `{"version":5}`)
	check("post by another lock", code, body, http.StatusConflict, "run-a")
	code, body = do(t, s, http.MethodPost, s.URL, `{"version":5}`)
	check("post without the lock", code, body, http.StatusConflict, "run-a")
	code, body = do(t, s, http.MethodPost, s.URL+"?ID=a", `{"version":6}`)
	check("post by the lock", code, body, http.StatusOK, "")
	code, body = do(t, s, http.MethodDelete, s.URL+"?ID=b", "")
	check("delete by another lock", code, body, http.StatusConflict, "")
	code, body = do(t, s, "UNLOCK", s.URL, `{"ID":"b"}`)
	check("unlock by another", code, body, http.StatusConflict, "run-a")
	code, body = do(t, s, "UNLOCK", s.URL, `nope`)
	check("unlock without an id", code, body, http.StatusBadRequest, "")
	code, body = do(t, s, "UNLOCK", s.URL, `{"ID":"a"}`)
	check("unlock", code, body, http.StatusOK, "")
	code, body = do(t, s, http.MethodGet, s.URL, "")
	check("get after", code, body, http.StatusOK, `{"version":6}`)
	code, body = do(t, s, http.MethodDelete, s.URL, "")
	check("delete", code, body, http.StatusOK, "")
	code, _ = do(t, s, http.MethodGet, s.URL, "")
	check("get deleted", code, "", http.StatusNoContent, "")

	// A lock a run leaves is released when it ends, and its
	// credentials stop working.
	code, _ = do(t, s, "LOCK", s.URL, `{"ID":"left"}`)
	check("lock left", code, "", http.StatusOK, "")
	end()
	code, _ = do(t, s, http.MethodGet, s.URL, "")
	check("after the run", code, "", http.StatusUnauthorized, "")
	var n int
	_ = st.DB().QueryRow(`SELECT count(*) FROM provider_state WHERE resource_key = 'p/vm:1'`).Scan(&n)
	if n != 0 {
		t.Errorf("%d rows left for a state that holds nothing", n)
	}

	// Locks left by a crash are cleared at startup.
	code, _ = do(t, other, http.MethodPost, other.URL, `{"v":1}`)
	check("post other", code, "", http.StatusOK, "")
	code, _ = do(t, other, "LOCK", other.URL, `{"ID":"crash"}`)
	check("lock other", code, "", http.StatusOK, "")
	if err := ClearLocks(context.Background(), st); err != nil {
		t.Fatal(err)
	}
	code, _ = do(t, other, "LOCK", other.URL, `{"ID":"next"}`)
	check("lock after clearing", code, "", http.StatusOK, "")

	// The database failing is a 500, without details.
	_ = st.Close()
	code, body = do(t, other, http.MethodGet, other.URL, "")
	check("get failed", code, body, http.StatusInternalServerError, "failed")
	code, _ = do(t, other, http.MethodPost, other.URL, `{}`)
	check("post failed", code, "", http.StatusInternalServerError, "")
	if err := ReleaseLock(context.Background(), st, "x"); err == nil {
		t.Error("ReleaseLock on a closed store: no error")
	}

	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
	if _, _, err := b.Open("p/vm:3", false); err == nil {
		t.Error("opened after Close")
	}
}

func TestBackendCloseUnused(t *testing.T) {
	t.Parallel()
	b := NewBackend(BackendOptions{Store: storetest.New(t)})
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestBackendTooLarge(t *testing.T) {
	t.Parallel()
	b := NewBackend(BackendOptions{Store: storetest.New(t)})
	t.Cleanup(func() { _ = b.Close() })
	s, end, err := b.Open("k", false)
	if err != nil {
		t.Fatal(err)
	}
	defer end()
	code, _ := do(t, s, http.MethodPost, s.URL, `"`+strings.Repeat("x", MaxState)+`"`)
	if code != http.StatusRequestEntityTooLarge {
		t.Errorf("code = %d", code)
	}
}

func TestBackendEncryptedOnly(t *testing.T) {
	t.Parallel()
	b := NewBackend(BackendOptions{Store: storetest.New(t)})
	t.Cleanup(func() { _ = b.Close() })
	s, end, err := b.Open("k", true)
	if err != nil {
		t.Fatal(err)
	}
	defer end()
	// A binary that ignores TF_ENCRYPTION can't store a plain state.
	if code, body := do(t, s, http.MethodPost, s.URL, `{"version":4}`); code != http.StatusBadRequest ||
		!strings.Contains(body, "must be encrypted") {
		t.Errorf("plain = %d %q", code, body)
	}
	if code, _ := do(t, s, http.MethodPost, s.URL, `[]`); code != http.StatusBadRequest {
		t.Errorf("not an object = %d", code)
	}
	if code, body := do(t, s, http.MethodPost, s.URL, `{"encrypted_data":"x"}`); code != http.StatusOK {
		t.Errorf("encrypted = %d %q", code, body)
	}
}

// The listener only exists while a run is open, refused requests close
// their connection, and the connections it holds are capped.
func TestBackendListener(t *testing.T) {
	t.Parallel()
	b := NewBackend(BackendOptions{Store: storetest.New(t)})
	t.Cleanup(func() { _ = b.Close() })
	s, end, err := b.Open("k", false)
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequest(http.MethodGet, s.URL, nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized || !resp.Close {
		t.Errorf("unauthorized = %d, close %v", resp.StatusCode, resp.Close)
	}
	req.SetBasicAuth(s.Username, s.Password)
	req.URL.Path = "/tofu/state/other"
	if resp, err = http.DefaultClient.Do(req); err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound || !resp.Close {
		t.Errorf("another state = %d, close %v", resp.StatusCode, resp.Close)
	}
	end()
	if _, err := http.Get(s.URL); err == nil {
		t.Error("the listener is open with no run")
	}
	// The next run listens again.
	s2, end2, err := b.Open("k", false)
	if err != nil {
		t.Fatal(err)
	}
	defer end2()
	if code, _ := do(t, s2, http.MethodGet, s2.URL, ""); code != http.StatusNoContent {
		t.Errorf("after reopening = %d", code)
	}
}

func TestLimitListener(t *testing.T) {
	t.Parallel()
	inner, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	l := newLimitListener(inner, 1)
	defer func() { _ = l.Close() }()
	dial := func() net.Conn {
		t.Helper()
		c, err := net.Dial("tcp", inner.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Close() })
		return c
	}
	dial()
	first, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	dial()
	accepted := make(chan net.Conn)
	go func() {
		c, err := l.Accept()
		if err == nil {
			accepted <- c
		}
		close(accepted)
	}()
	select {
	case <-accepted:
		t.Fatal("a second connection was accepted while the first was open")
	default:
	}
	_ = first.Close()
	_ = first.Close()
	second, ok := <-accepted
	if !ok {
		t.Fatal("the second connection wasn't accepted")
	}
	_ = second.Close()
	// A failed Accept gives its slot back.
	_ = inner.Close()
	if _, err := l.Accept(); err == nil {
		t.Error("accepted on a closed listener")
	}
	if len(l.slots) != 0 {
		t.Errorf("slots held = %d", len(l.slots))
	}
}

// TestLimitListenerCloseAtCap checks Close ends an Accept that waits for
// a slot, so shutting down at the cap doesn't hang.
func TestLimitListenerCloseAtCap(t *testing.T) {
	t.Parallel()
	inner, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	l := newLimitListener(inner, 1)
	c, err := net.Dial("tcp", inner.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	held, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = held.Close() }()
	errc := make(chan error, 1)
	go func() {
		_, err := l.Accept()
		errc <- err
	}()
	_ = l.Close()
	_ = l.Close() // a second Close is harmless
	if err := <-errc; !errors.Is(err, net.ErrClosed) {
		t.Errorf("Accept at the cap after Close = %v", err)
	}
}
