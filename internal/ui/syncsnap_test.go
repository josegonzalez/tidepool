package ui

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/homesync"
	"github.com/josegonzalez/tidepool/internal/objstore/objstoretest"
	"github.com/josegonzalez/tidepool/internal/permissions"
	"github.com/josegonzalez/tidepool/internal/vms"
	"github.com/josegonzalez/tidepool/internal/vms/vmstest"
)

// pushHome stores a home of one file for bob, as a push would, and
// marks it measured.
func (s *vmSite) pushHome(f *objstoretest.Fake) {
	s.t.Helper()
	body := []byte("hello")
	sum := sha256.Sum256(body)
	hash := hex.EncodeToString(sum[:])
	man, _ := json.Marshal(homesync.Manifest{Version: homesync.ManifestVersion, Entries: []homesync.Entry{
		{Path: "a.txt", Type: homesync.TypeFile, Mode: 0o644, Size: int64(len(body)), Hash: hash}}})
	f.Put(homesync.Prefix("", vmstest.Bob)+homesync.ManifestKey, man)
	f.Put(homesync.Prefix("", vmstest.Bob)+homesync.BlobKey(hash), body)
	if _, err := s.Store.DB().Exec(`INSERT INTO sync_homes (user_id, measured_bytes, measured_keys, updated_at) VALUES (?, 10, 2, ?)
		ON CONFLICT (user_id) DO UPDATE SET measured_bytes = 10, measured_keys = 2`, vmstest.Bob, s.Clock.Now()); err != nil {
		s.t.Fatal(err)
	}
}

func TestSyncHomeSnapshotPages(t *testing.T) {
	t.Parallel()
	s := newVMSite(t)
	f := objstoretest.New(t, s.Clock.Now)
	s.ObjectStorage(f.Config(), "")
	s.CreateTemplate("synced", `{"provider": "fake", "image": "img", "regions": ["local"], "home": {"mode": "sync", "size": "10M"}}`)
	// No home yet: no button.
	lacks(t, s.send(http.MethodGet, "/volumes", nil), "data-home-snapshot")
	first := s.syncServer("first")
	if _, err := s.Service.SyncLeaseOf(s.Ctx, first.ID, "", true); err != nil {
		t.Fatal(err)
	}
	lacks(t, s.send(http.MethodGet, "/vms/"+first.ID, nil), "data-home-snapshot")
	s.pushHome(f)
	page := "/vms/" + first.ID
	expectPage(t, s.send(http.MethodGet, page, nil), http.StatusOK, `data-home-snapshot`, `name="back" value="`+page+`"`)
	// Another user's server offers none.
	lacks(t, s.send(http.MethodGet, page, nil, "X-Test-User", "ada"), "data-home-snapshot")
	expectPage(t, s.send(http.MethodGet, "/volumes", nil), http.StatusOK, `data-home-snapshot`)

	// Take one from the server page: back to it.
	expectRedirect(t, s.send(http.MethodPost, "/home/snapshot", url.Values{"back": {page}}), page)
	s.RunAll()
	expectPage(t, s.send(http.MethodGet, page, nil), http.StatusOK, "of snapshots")
	snaps, err := s.Service.Snapshots(s.Ctx, vmstest.Bob)
	if err != nil || len(snaps) != 1 {
		t.Fatalf("snapshots = %+v, %v", snaps, err)
	}
	n := snaps[0]
	w := s.send(http.MethodGet, "/volumes", nil)
	expectPage(t, w, http.StatusOK, `data-snapshot="`+n.ID+`"`, ">sync home<", `action="/snapshots/`+n.ID+`/restore-home"`,
		"A snapshot of the home as it is now is taken first", "Delete this snapshot of your sync home")
	lacks(t, w, `action="/snapshots/`+n.ID+`/restore"`)

	// Restoring a held home is refused, saying why.
	expectPage(t, s.send(http.MethodPost, "/snapshots/"+n.ID+"/restore-home", url.Values{}), http.StatusConflict, `id="volumes-error"`, "write lease")
	if _, err := s.Store.DB().Exec(`UPDATE vms SET state = 'terminated' WHERE id = ?`, first.ID); err != nil {
		t.Fatal(err)
	}
	expectRedirect(t, s.send(http.MethodPost, "/snapshots/"+n.ID+"/restore-home", url.Values{}), "/volumes?done=home-restore")
	s.RunAll()
	expectPage(t, s.send(http.MethodGet, "/volumes?done=home-restore", nil), http.StatusOK, "Restoring your sync home from the snapshot",
		"data-snapshot-note>(before restore of "+n.ID+")")
	expectRedirect(t, s.send(http.MethodPost, "/home/snapshot", url.Values{}), "/volumes?done=home-snapshot")
	expectPage(t, s.send(http.MethodGet, "/volumes?done=home-snapshot", nil), http.StatusOK, "Taking the snapshot of your sync home")

	// The profile view offers it too.
	req := httptest.NewRequest(http.MethodGet, "/account", nil)
	req = req.WithContext(auth.WithPrincipal(req.Context(), &auth.Principal{User: auth.User{ID: vmstest.Bob, Username: "bob"},
		Role: auth.RoleDeveloper, Method: auth.MethodSession}))
	v := s.u.profileView(req)
	if !v.SyncHome {
		t.Error("the profile doesn't offer a sync home snapshot")
	}
	var buf bytes.Buffer
	if err := s.u.pages.render(&buf, "account", pageData{Page: v}); err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(buf.Bytes(), []byte(`data-sync-snapshots`)) {
		t.Error("the account page has no sync home snapshots card")
	}
}

func TestSyncHomeSnapshotRefusals(t *testing.T) {
	t.Parallel()
	s := newVMSite(t)
	// Without object storage, a snapshot of the sync home is refused.
	expectPage(t, s.send(http.MethodPost, "/home/snapshot", url.Values{}), http.StatusConflict, "need object storage")
	expectPage(t, s.send(http.MethodPost, "/snapshots/nope/restore-home", url.Values{}), http.StatusNotFound, "No such volume or snapshot")
	if code, _ := volumeRefusal(vms.ErrNoObjectStorage); code != http.StatusConflict {
		t.Errorf("no object storage = %d", code)
	}
}

func TestSyncCardCopy(t *testing.T) {
	t.Parallel()
	s := newVMSite(t)
	f := objstoretest.New(t, s.Clock.Now)
	s.ObjectStorage(f.Config(), "")
	s.CreateTemplate("copied", `{"provider": "fake", "image": "img", "regions": ["local"], "home": {"mode": "sync", "size": "10M", "second_server": "snapshot_copy"}}`)
	s.pushHome(f)
	c := vms.Creator{UserID: vmstest.Bob, Username: "bob", Perms: permissions.Permissions{Templates: []string{permissions.Any}}}
	first, _, err := s.Service.Create(s.Ctx, c, vms.CreateRequest{Name: "first", Template: "copied"})
	if err != nil {
		t.Fatal(err)
	}
	second, _, err := s.Service.Create(s.Ctx, c, vms.CreateRequest{Name: "second", Template: "copied"})
	if err != nil {
		t.Fatal(err)
	}
	s.RunAll()
	if _, err := s.Service.SyncLeaseOf(s.Ctx, first.ID, "", true); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Service.SyncLeaseOf(s.Ctx, second.ID, "", true); err != nil {
		t.Fatal(err)
	}
	expectPage(t, s.send(http.MethodGet, "/vms/"+second.ID, nil), http.StatusOK, "data-sync-copy>", "no snapshot yet")
}

func TestSyncSnapshotViewAndRefusals(t *testing.T) {
	t.Parallel()
	if code, msg := volumeRefusal(&vms.RateLimitedError{Problem: "at most 10 an hour", RetryAfter: time.Minute}); code != http.StatusTooManyRequests ||
		!strings.Contains(msg, "at most 10 an hour") {
		t.Errorf("rate limited = %d %q", code, msg)
	}
	n := vms.Snapshot{ID: "s", Source: vms.SnapshotSync, OwnerID: vmstest.Bob, OwnerName: "bob", State: vms.SnapshotAvailable}
	if v := viewSnapshot(n, false, vmstest.Bob); !v.Own || !v.Sync {
		t.Errorf("own view = %+v", v)
	}
	if v := viewSnapshot(n, false, vmstest.Ada); v.Own || v.Owner != "bob" {
		t.Errorf("another's view = %+v", v)
	}
}
