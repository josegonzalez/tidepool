package previews_test

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/previews"
)

// share sets whether the server is shared with the user.
func (e *env) share(userID, vmID string, on bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.shared == nil {
		e.shared = map[string]bool{}
	}
	e.shared[userID+"/"+vmID] = on
}

// A server's private previews open for the users it is shared with
// (§7.17.1), and their open requests end when it no longer is.
func TestSharedPrivatePreview(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	v := e.running("brave-otter")
	const guest, other = "u3", "u4"
	private := e.add(v, previews.AddRequest{Port: 4000})
	for user, want := range map[string]bool{v.OwnerID: true, guest: false, "": false} {
		if ok, err := e.svc.CanView(e.Ctx, user, false, v); err != nil || ok != want {
			t.Errorf("CanView(%q) = %v, %v", user, ok, err)
		}
	}
	if ok, err := e.svc.CanView(e.Ctx, guest, true, v); err != nil || !ok {
		t.Errorf("an admin's view = %v, %v", ok, err)
	}
	e.share(guest, v.ID, true)
	e.share(other, v.ID, true)
	if ok, err := e.svc.CanView(e.Ctx, guest, false, v); err != nil || !ok {
		t.Errorf("a shared server's view = %v, %v", ok, err)
	}

	// An event stream: a line at once, another when told to, then
	// nothing until it is ended.
	more := make(chan struct{})
	e.serve(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "data: one\n")
		_ = http.NewResponseController(w).Flush()
		select {
		case <-more:
			_, _ = io.WriteString(w, "data: two\n")
			_ = http.NewResponseController(w).Flush()
			<-r.Context().Done()
		case <-r.Context().Done():
		}
	})
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	stream := func(user string) *bufio.Reader {
		t.Helper()
		resp := e.open(ctx, http.MethodGet, host(private), "/events", nil, "Cookie", e.cookie(private, previews.Grant{UserID: user, Session: "s-" + user}))
		r := bufio.NewReader(resp.Body)
		if line, err := r.ReadString('\n'); err != nil || line != "data: one\n" {
			t.Fatalf("%s's stream's first line = %q, %v", user, line, err)
		}
		return r
	}
	ended := func(name string, r *bufio.Reader) {
		t.Helper()
		if _, err := io.Copy(io.Discard, r); ctx.Err() != nil {
			t.Fatalf("%s: the stream stayed open (%v)", name, err)
		}
	}
	theirs, kept := stream(guest), stream(other)
	// A change that keeps the server shared keeps the request, as does
	// one about other users, and a read that fails.
	e.svc.AccessChanged(ctx, []string{guest, "nobody"})
	e.share(guest, v.ID, false)
	e.svc.AccessChanged(ctx, []string{"nobody"})
	e.mu.Lock()
	e.sharedErr = errors.New("database is locked")
	e.mu.Unlock()
	e.svc.AccessChanged(ctx, []string{guest})
	e.mu.Lock()
	e.sharedErr = nil
	e.mu.Unlock()
	close(more)
	for name, r := range map[string]*bufio.Reader{"the guest's": theirs, "the other's": kept} {
		if line, err := r.ReadString('\n'); err != nil || line != "data: two\n" {
			t.Fatalf("%s stream's next line = %q, %v: it was ended", name, line, err)
		}
	}
	// The unshared guest's request ends; the other's goes on until the
	// preview is gone.
	e.svc.AccessChanged(ctx, []string{guest})
	ended("an unshared server's viewer", theirs)
	if _, err := e.Store.DB().Exec(`DELETE FROM previews WHERE id = ?`, private.ID); err != nil {
		t.Fatal(err)
	}
	e.svc.AccessChanged(ctx, []string{other})
	ended("a removed preview's viewer", kept)
	// No longer shared, the preview's host sends the guest to sign in
	// again, where the UI refuses them.
	resp, _ := e.do(http.MethodGet, host(private), "/")
	if resp.StatusCode == http.StatusOK {
		t.Errorf("without a cookie = %d", resp.StatusCode)
	}
}

// A server unshared as a request's viewer is checked, after what the
// check read, ends the request: it was noted before the check, so the
// change finds it.
func TestUnsharedDuringTheCheck(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	v := e.running("brave-otter")
	const guest = "u3"
	private := e.add(v, previews.AddRequest{Port: 4000})
	e.share(guest, v.ID, true)
	// An event stream that ends only when its client goes.
	e.serve(func(w http.ResponseWriter, r *http.Request) {
		_ = http.NewResponseController(w).Flush()
		<-r.Context().Done()
	})
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	e.mu.Lock()
	e.afterShared = func() {
		e.share(guest, v.ID, false)
		e.svc.AccessChanged(ctx, []string{guest})
	}
	e.mu.Unlock()
	resp := e.open(ctx, http.MethodGet, host(private), "/events", nil, "Cookie", e.cookie(private, previews.Grant{UserID: guest, Session: "s"}))
	if _, err := io.Copy(io.Discard, resp.Body); ctx.Err() != nil {
		t.Fatalf("the stream stayed open (%v)", err)
	}
	if resp.StatusCode == http.StatusOK {
		t.Error("the request was let through")
	}
}
