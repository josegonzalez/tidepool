package previewsapi_test

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/permissions"
	"github.com/josegonzalez/tidepool/internal/previews"
	"github.com/josegonzalez/tidepool/internal/previews/previewsapi"
	"github.com/josegonzalez/tidepool/internal/templates"
	"github.com/josegonzalez/tidepool/internal/vms"
	"github.com/josegonzalez/tidepool/internal/vms/vmstest"
)

// sharedPreviews is the auth service and the preview proxy on one
// store, wired as the server wires them: bob's server has a private
// preview, in front of an app whose responses stay open.
type sharedPreviews struct {
	*harness
	auth    *auth.Service
	proxy   *previews.Service
	site    *httptest.Server
	v       vms.VM
	srv     audit.Target
	preview previews.Preview
	ctx     context.Context
	// setID is the last set made.
	setID string
}

const guestID = "u3"

func newSharedPreviews(t *testing.T) *sharedPreviews {
	t.Helper()
	s := &sharedPreviews{harness: newHarness(t)}
	h := s.harness
	cfg := func() *config.Config { return h.Config }
	var err error
	if s.auth, err = auth.New(t.Context(), auth.Options{Store: h.Store, Recorder: h.Recorder, Config: cfg, Clock: h.Clock}); err != nil {
		t.Fatal(err)
	}
	s.auth.SetSharingFilter(h.Service.SharingAllowedIDs)
	if _, err := h.Store.DB().Exec(`INSERT INTO users (id, username, role, source, must_change_password, uid, gid, created_at)
		VALUES (?, 'gus', 'developer', 'builtin', 0, 10002, 10002, ?)`, guestID, vmstest.Start); err != nil {
		t.Fatal(err)
	}
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "data: one\n")
		_ = http.NewResponseController(w).Flush()
		<-r.Context().Done()
	}))
	t.Cleanup(app.Close)
	s.proxy = previews.New(previews.Options{Store: h.Store, Recorder: h.Recorder, Feed: h.Feed, Servers: h.Service.Get,
		Versions: h.Templates.Version, Config: cfg, Clock: h.Clock, Key: s.auth.PreviewKey, Sessions: previewsapi.Sessions{Auth: s.auth},
		Shared: func(ctx context.Context, userID, vmID string) (bool, error) {
			a, err := s.auth.ServerAccess(ctx, userID, vmID)
			return a.Shared, err
		},
		Dial: func(ctx context.Context, _ string, _ int, _ bool) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "tcp", app.Listener.Addr().String())
		}})
	s.auth.OnAccessChanged(func(ids []string) { s.proxy.AccessChanged(context.WithoutCancel(t.Context()), ids) })
	s.auth.OnUserDisabled(func(id string) { s.proxy.AccessChanged(context.WithoutCancel(t.Context()), []string{id}) })
	s.site = httptest.NewServer(s.proxy.Handler())
	t.Cleanup(s.site.Close)

	id := h.running()
	if s.v, err = h.Service.Get(h.Ctx, id); err != nil {
		t.Fatal(err)
	}
	s.srv = audit.Target{Type: "vm", ID: s.v.ID, Name: s.v.Name}
	if s.preview, err = s.proxy.Add(h.Ctx, s.v, previews.AddRequest{Port: 4000}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	t.Cleanup(cancel)
	s.ctx = ctx
	return s
}

func (s *sharedPreviews) set(name string, actions ...string) auth.PermissionSet {
	s.t.Helper()
	p := permissions.Permissions{Server: actions}
	ps, err := s.auth.CreatePermissionSet(s.Ctx, auth.PermissionSetInput{Name: &name, Permissions: &p})
	if err != nil {
		s.t.Fatal(err)
	}
	s.setID = ps.ID
	return ps
}

func (s *sharedPreviews) share(kind, subject, set string) {
	s.t.Helper()
	if _, err := s.auth.SetGrant(s.Ctx, auth.GrantRequest{Server: s.srv, OwnerID: s.v.OwnerID, Kind: kind, Subject: subject, Set: set,
		GranterID: vmstest.Ada, Any: true}); err != nil {
		s.t.Fatal(err)
	}
}

// get asks the preview's host for a path as the guest, with the cookie
// a ticket gives them, and returns the response as it comes.
func (s *sharedPreviews) get(path string, cookie string) *http.Response {
	s.t.Helper()
	req, err := http.NewRequestWithContext(s.ctx, http.MethodGet, s.site.URL+path, nil)
	if err != nil {
		s.t.Fatal(err)
	}
	req.Host = s.preview.Subdomain + "." + s.Config.Users.Preview.Domain
	if cookie != "" {
		req.Header.Set("Cookie", cookie)
	}
	client := *s.site.Client()
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := client.Do(req)
	if err != nil {
		s.t.Fatal(err)
	}
	s.t.Cleanup(func() { _ = resp.Body.Close() })
	return resp
}

// cookie signs the guest in to the preview's host.
func (s *sharedPreviews) cookie() string {
	s.t.Helper()
	ticket, err := url.Parse(s.proxy.Ticket(s.preview, previews.Grant{UserID: guestID}, "/"))
	if err != nil {
		s.t.Fatal(err)
	}
	resp := s.get(ticket.RequestURI(), "")
	for _, c := range resp.Cookies() {
		if c.Name == previews.CookiePlain {
			return c.Name + "=" + c.Value
		}
	}
	s.t.Fatalf("the ticket gave no cookie (%d)", resp.StatusCode)
	return ""
}

// stream opens a request of the guest's through the preview and
// returns it once its first line came.
func (s *sharedPreviews) stream() *bufio.Reader {
	s.t.Helper()
	resp := s.get("/events", s.cookie())
	r := bufio.NewReader(resp.Body)
	if line, err := r.ReadString('\n'); err != nil || line != "data: one\n" {
		s.t.Fatalf("the stream's first line = %q, %v (%d)", line, err, resp.StatusCode)
	}
	return r
}

// ended waits for the stream to end, and checks that the guest is no
// longer let through.
func (s *sharedPreviews) ended(r *bufio.Reader, cookie string) {
	s.t.Helper()
	if _, err := io.Copy(io.Discard, r); s.ctx.Err() != nil {
		s.t.Fatalf("the stream stayed open (%v)", err)
	}
	if ok, err := s.proxy.CanView(s.ctx, guestID, false, s.v); err != nil || ok {
		s.t.Errorf("the guest may still view it: %v, %v", ok, err)
	}
	if resp := s.get("/events", cookie); resp.StatusCode == http.StatusOK {
		s.t.Error("a new request was let through")
	}
}

// Every way a user loses a shared server ends their open requests to
// its private previews (§7.17.1, §7.18.2).
func TestLosingASharedServerEndsPreviewRequests(t *testing.T) {
	t.Parallel()
	for name, lose := range map[string]func(s *sharedPreviews){
		"the grant removed": func(s *sharedPreviews) {
			s.share(auth.SubjectUser, guestID, "watcher")
			cookie, open := s.cookie(), s.stream()
			if err := s.auth.RemoveGrant(s.Ctx, s.srv, auth.SubjectUser, guestID); err != nil {
				s.t.Fatal(err)
			}
			s.ended(open, cookie)
		},
		"the group left": func(s *sharedPreviews) {
			team, err := s.auth.CreateGroup(s.Ctx, auth.GroupInput{Name: new("team")})
			if err != nil {
				s.t.Fatal(err)
			}
			if err := s.auth.SetMember(s.Ctx, team.ID, guestID, true); err != nil {
				s.t.Fatal(err)
			}
			s.share(auth.SubjectGroup, team.ID, "watcher")
			cookie, open := s.cookie(), s.stream()
			if err := s.auth.SetMember(s.Ctx, team.ID, guestID, false); err != nil {
				s.t.Fatal(err)
			}
			s.ended(open, cookie)
		},
		"the group's grant removed": func(s *sharedPreviews) {
			team, err := s.auth.CreateGroup(s.Ctx, auth.GroupInput{Name: new("team")})
			if err != nil {
				s.t.Fatal(err)
			}
			if err := s.auth.SetMember(s.Ctx, team.ID, guestID, true); err != nil {
				s.t.Fatal(err)
			}
			s.share(auth.SubjectGroup, team.ID, "watcher")
			cookie, open := s.cookie(), s.stream()
			if err := s.auth.RemoveGrant(s.Ctx, s.srv, auth.SubjectGroup, team.ID); err != nil {
				s.t.Fatal(err)
			}
			s.ended(open, cookie)
		},
		"the set deleted": func(s *sharedPreviews) {
			s.share(auth.SubjectUser, guestID, "watcher")
			cookie, open := s.cookie(), s.stream()
			if err := s.auth.DeletePermissionSet(s.Ctx, s.setID); err != nil {
				s.t.Fatal(err)
			}
			s.ended(open, cookie)
		},
		"the user disabled": func(s *sharedPreviews) {
			s.share(auth.SubjectUser, guestID, "watcher")
			cookie, open := s.cookie(), s.stream()
			admin := &auth.Principal{User: auth.User{ID: vmstest.Ada, Username: "ada"}, Role: auth.RoleAdmin}
			if _, err := s.auth.SetDisabled(s.Ctx, admin, guestID, true); err != nil {
				s.t.Fatal(err)
			}
			s.ended(open, cookie)
		},
		"the template's sharing turned off": func(s *sharedPreviews) {
			s.share(auth.SubjectUser, guestID, "watcher")
			cookie, open := s.cookie(), s.stream()
			sp, err := config.ParseTemplateSpec([]byte(`{"provider": "fake", "image": "tidepool-go", "size": "small",
				"regions": ["local", "remote"], "agent_install": "cloud_init", "sharing": false}`))
			if err != nil {
				s.t.Fatal(err)
			}
			if _, err := s.Templates.Update(s.Ctx, vmstest.Ada, s.Template.ID, templates.Change{Spec: &sp}); err != nil {
				s.t.Fatal(err)
			}
			// The templates service tells the auth service, as the
			// server wires it.
			s.auth.SharingChanged(s.Ctx)
			s.ended(open, cookie)
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := newSharedPreviews(t)
			s.set("watcher", permissions.ServerViewSessions)
			if ok, err := s.proxy.CanView(s.ctx, guestID, false, s.v); err != nil || ok {
				t.Fatalf("before the grant: %v, %v", ok, err)
			}
			lose(s)
		})
	}
}

// An edit of the granted set ends what is open, as every change of a
// user's access does, and leaves the previews open to them: any grant
// opens a server's private previews.
func TestEditingTheSetKeepsPreviews(t *testing.T) {
	t.Parallel()
	s := newSharedPreviews(t)
	set := s.set("watcher", permissions.ServerViewSessions)
	s.share(auth.SubjectUser, guestID, "watcher")
	cookie, open := s.cookie(), s.stream()
	none := permissions.Permissions{}
	if _, err := s.auth.UpdatePermissionSet(s.Ctx, set.ID, auth.PermissionSetInput{Permissions: &none}); err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(io.Discard, open); s.ctx.Err() != nil {
		t.Fatalf("the stream stayed open (%v)", err)
	}
	if ok, err := s.proxy.CanView(s.ctx, guestID, false, s.v); err != nil || !ok {
		t.Errorf("the guest's view after the edit: %v, %v", ok, err)
	}
	resp := s.get("/events", cookie)
	if line, err := bufio.NewReader(resp.Body).ReadString('\n'); err != nil || line != "data: one\n" {
		t.Errorf("a new request = %d, %q, %v", resp.StatusCode, line, err)
	}
}
