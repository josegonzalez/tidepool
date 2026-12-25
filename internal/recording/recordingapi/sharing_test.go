package recordingapi_test

import (
	"context"
	"errors"
	"maps"
	"net/http"
	"testing"

	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/permissions"
	"github.com/josegonzalez/tidepool/internal/recording"
	"github.com/josegonzalez/tidepool/internal/recording/recordingapi"
)

// ServerAccess implements auth.GrantReader from the harness's shared.
func (h *harness) ServerAccess(_ context.Context, userID, vmID string) (auth.ServerAccess, error) {
	return h.shared[userID][vmID], h.sharedErr
}

// SharedServers implements auth.GrantReader.
func (h *harness) SharedServers(_ context.Context, userID string) (map[string]auth.ServerAccess, error) {
	return maps.Clone(h.shared[userID]), h.sharedErr
}

// share shares the server with the user, with the server actions and
// recording levels.
func (h *harness) share(user, vm string, levels permissions.Recordings, actions ...string) {
	if h.shared == nil {
		h.shared = map[string]map[string]auth.ServerAccess{}
	}
	if h.shared[user] == nil {
		h.shared[user] = map[string]auth.ServerAccess{}
	}
	h.shared[user][vm] = auth.ServerAccess{Shared: true, Permissions: permissions.Permissions{Server: actions, Recordings: levels}}
}

// A user a server is shared with sees its sessions with view_sessions,
// and watches, searches and exports their recordings with the levels
// of the sets granted there (§7.17.1, §7.30.2).
func TestSharedServerSessions(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.indexed("s1", bob, "vm-b", "mine")
	h.indexed("s2", cat, "vm-c", "panic: index out of range")
	h.fixHash("s2")
	status := func(target string, headers ...string) int { return h.do(bob, target, headers...).StatusCode }
	all := []string{"/api/sessions/s2", "/api/recordings/r-s2.cast", "/api/sessions/s2/matches?q=panic", "/api/recordings/r-s2/export"}
	expect := func(name string, want ...int) {
		t.Helper()
		for i, target := range all {
			if got := status(target); got != want[i] {
				t.Errorf("%s: %s = %d, want %d", name, target, got, want[i])
			}
		}
	}
	const ok, no = http.StatusOK, http.StatusNotFound

	// A grant without view_sessions shows none of them.
	h.share(bob, "vm-c", permissions.Recordings{Watch: permissions.RecordingsShared}, permissions.ServerConnect)
	expect("without view_sessions", no, no, no, no)
	if got, _ := h.ids(bob, "/api/sessions"); got != "s1" {
		t.Errorf("the list without view_sessions = %q", got)
	}

	// With it they are seen, and each use of a recording takes its level.
	h.share(bob, "vm-c", permissions.Recordings{}, permissions.ServerViewSessions)
	expect("no levels", ok, no, no, no)
	if got, _ := h.ids(bob, "/api/sessions"); got != "s2,s1" {
		t.Errorf("the list = %q", got)
	}
	if got, _ := h.ids(bob, searchURL("panic")); got != "" {
		t.Errorf("a search without the level = %q", got)
	}
	h.share(bob, "vm-c", permissions.Recordings{Watch: permissions.RecordingsShared}, permissions.ServerViewSessions)
	expect("watch", ok, ok, no, no)
	h.share(bob, "vm-c", permissions.Recordings{Search: permissions.RecordingsShared}, permissions.ServerViewSessions)
	expect("search", ok, no, ok, no)
	if got, _ := h.ids(bob, searchURL("panic")); got != "s2" {
		t.Errorf("a search with the level = %q", got)
	}
	h.share(bob, "vm-c", permissions.Recordings{Export: permissions.RecordingsAll}, permissions.ServerViewSessions)
	expect("export", ok, no, no, ok)

	// A token limited to other servers reaches none of it.
	if got := status("/api/sessions/s2", "X-Test-Servers", "vm-b"); got != no {
		t.Errorf("a token for another server = %d", got)
	}
	if got, _ := h.ids(bob, "/api/sessions", "X-Test-Servers", "vm-b"); got != "s1" {
		t.Errorf("its list = %q", got)
	}

	// Grants that can't be read fail the reads of what isn't the
	// user's own.
	h.sharedErr = errors.New("database is locked")
	for _, target := range append(all, "/api/sessions") {
		if got := status(target); got != http.StatusInternalServerError {
			t.Errorf("%s with unreadable grants = %d", target, got)
		}
	}
	if got := status("/api/sessions/s1"); got != ok {
		t.Errorf("the user's own session with unreadable grants = %d", got)
	}
}

// The checks other packages use.
func TestSeesShared(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.share(bob, "vm-c", permissions.Recordings{Watch: permissions.RecordingsShared}, permissions.ServerViewSessions)
	p := &auth.Principal{User: auth.User{ID: bob}, Role: auth.RoleDeveloper, Grants: h}
	theirs := recording.Session{TargetKind: "vm", TargetID: "vm-c", UserID: cat, OwnerID: cat}
	for what, want := range map[string]bool{recordingapi.LevelSee: true, recordingapi.LevelWatch: true, recordingapi.LevelSearch: false,
		recordingapi.LevelExport: false} {
		if got, err := recordingapi.SeesShared(t.Context(), p, theirs, what); err != nil || got != want {
			t.Errorf("SeesShared(%q) = %v, %v", what, got, err)
		}
	}
	host := theirs
	host.TargetKind = "host"
	if got, err := recordingapi.SeesShared(t.Context(), p, host, recordingapi.LevelSee); err != nil || got {
		t.Errorf("a host's session = %v, %v", got, err)
	}
	if got, err := recordingapi.SeesShared(t.Context(), nil, theirs, recordingapi.LevelSee); err != nil || got {
		t.Errorf("no principal = %v, %v", got, err)
	}
	// An admin's list isn't narrowed, so nothing is added to it.
	var f recording.Filter
	admin := &auth.Principal{User: auth.User{ID: ada}, Role: auth.RoleAdmin, Grants: h}
	if err := recordingapi.NarrowShared(t.Context(), admin, false, recordingapi.LevelSee, &f); err != nil || f.VisibleTo != "" || f.SharedTargets != nil {
		t.Errorf("an admin's filter = %+v, %v", f, err)
	}
	if err := recordingapi.NarrowShared(t.Context(), p, false, recordingapi.LevelWatch, &f); err != nil || f.VisibleTo != bob ||
		len(f.SharedTargets) != 1 || f.SharedTargets[0] != "vm-c" {
		t.Errorf("a guest's filter = %+v, %v", f, err)
	}
}
