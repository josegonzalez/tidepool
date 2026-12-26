package agent

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/devcontainer"
	"github.com/josegonzalez/tidepool/internal/directsession"
)

// socketFixture is a containerSockets whose container runs as process 42 of
// a /proc of its own, and what its helper was asked to make.
func socketFixture(t *testing.T, answers ...string) (*containerSockets, *[]string) {
	t.Helper()
	f := newContainerFixture(t, &devcontainer.Record{Container: dialContainerID, RemoteUser: "vscode", Workspace: "/w"}, answers...)
	s := newContainerSockets(f.c, "")
	s.proc = t.TempDir()
	for name, content := range map[string]string{"42/ns/mnt": "", "self/ns/mnt": "", "42/uid_map": "0 100000 65536\n", "42/gid_map": "0 200000 65536\n",
		"42/cgroup": "0::/docker/" + dialContainerID + "/init\n"} {
		file := filepath.Join(s.proc, name)
		_ = os.MkdirAll(filepath.Dir(file), 0o700)
		if err := os.WriteFile(file, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	made := &[]string{}
	s.help = func(_ *os.File, j socketJob) (*os.File, string, error) {
		*made = append(*made, strings.TrimSuffix(fmt.Sprint(j.uid, j.gid, " ", j.name, " ", j.remove), " false"))
		if j.remove {
			return nil, "", nil
		}
		ln, err := os.Open(os.DevNull)
		return ln, "/dev/shm", err
	}
	return s, made
}

const running42 = " true false false 42\n"

func TestContainerSocketIsOpened(t *testing.T) {
	t.Parallel()
	s, made := socketFixture(t, dialContainerID+running42)
	r := directsession.AgentRequest{Container: dialContainerID, UID: 1000, GID: 1001}
	acc, err := s.open(t.Context(), 1000, r)
	if err != nil {
		t.Fatal(err)
	}
	_ = acc.Listener.Close()
	if len(*made) != 1 || !strings.HasPrefix((*made)[0], "101000 201001 "+devcontainer.AgentSocketPrefix) {
		t.Fatalf("made %q", *made)
	}
	name := strings.Fields((*made)[0])[2]
	if len(name) != len(devcontainer.AgentSocketPrefix)+32 || acc.Path != "/dev/shm/"+name+"/agent.sock" || acc.PID != 42 ||
		len(acc.Cgroups) != 1 || acc.Cgroups[0] != "0::/docker/"+dialContainerID {
		t.Errorf("accepted %+v", acc.AgentAccepted)
	}
	// The next one has a name of its own.
	next, err := s.open(t.Context(), 1000, r)
	if err != nil || (*made)[0] == (*made)[1] {
		t.Fatalf("made %q, %v", *made, err)
	}
	_ = next.Listener.Close()
	// It is removed as the same user, though its session's context ended,
	// and not once the container is gone.
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	acc.Remove(ctx)
	if len(*made) != 3 || (*made)[2] != (*made)[0]+" true" {
		t.Errorf("removed %q", *made)
	}
	_ = os.Remove(filepath.Join(s.proc, "42/ns/mnt"))
	acc.Remove(t.Context())
	if len(*made) != 3 {
		t.Errorf("removed %q", *made)
	}
}

func TestContainerSocketIsRefused(t *testing.T) {
	t.Parallel()
	good := directsession.AgentRequest{Container: dialContainerID, UID: 1000, GID: 1001}
	run := dialContainerID + running42
	remove := func(name string) func(*containerSockets, *directsession.AgentRequest) {
		return func(s *containerSockets, _ *directsession.AgentRequest) { _ = os.Remove(filepath.Join(s.proc, name)) }
	}
	for name, tc := range map[string]struct {
		uid     int
		answers []string
		change  func(*containerSockets, *directsession.AgentRequest)
		want    string
	}{
		"another account": {uid: 1001, want: "only the server's owner"},
		"no plan yet": {change: func(s *containerSockets, _ *directsession.AgentRequest) {
			s.c.account = func() *gen.AgentAccount { return nil }
		}, want: "hasn't read its plan yet"},
		"stopped":             {answers: []string{"gone"}, want: "no devcontainer running"},
		"another container":   {change: func(_ *containerSockets, r *directsession.AgentRequest) { r.Container = strings.Repeat("e2", 32) }, want: "changed as the session started"},
		"another process":     {answers: []string{run, dialContainerID + " true false false 43\n"}, want: "changed as the session started"},
		"stopped meanwhile":   {answers: []string{run, "gone"}, want: "no devcontainer running"},
		"no process":          {change: remove("42/ns/mnt"), want: "its files can't be reached"},
		"no ids":              {change: remove("42/uid_map"), want: "its process can't be read"},
		"a uid it hasn't":     {change: func(_ *containerSockets, r *directsession.AgentRequest) { r.UID = 70000 }, want: "has no id 70000"},
		"a gid it hasn't":     {change: func(_ *containerSockets, r *directsession.AgentRequest) { r.GID = 70001 }, want: "has no id 70001"},
		"no namespace to see": {change: remove("self/ns/mnt"), want: "no such file"},
		"the server's own files": {change: func(s *containerSockets, _ *directsession.AgentRequest) {
			_ = os.Remove(filepath.Join(s.proc, "self/ns/mnt"))
			_ = os.Link(filepath.Join(s.proc, "42/ns/mnt"), filepath.Join(s.proc, "self/ns/mnt"))
		}, want: "has the server's own files"},
		"another's groups": {change: func(s *containerSockets, _ *directsession.AgentRequest) {
			_ = os.WriteFile(filepath.Join(s.proc, "42/cgroup"), []byte("0::/\n"), 0o600)
		}, want: "can't be told from the server's others"},
	} {
		if tc.uid == 0 {
			tc.uid = 1000
		}
		if tc.answers == nil {
			tc.answers = []string{run}
		}
		s, made := socketFixture(t, tc.answers...)
		r := good
		if tc.change != nil {
			tc.change(s, &r)
		}
		if acc, err := s.open(t.Context(), tc.uid, r); err == nil || acc != nil || !strings.Contains(err.Error(), tc.want) || len(*made) != 0 {
			t.Errorf("%s: %v, made %q", name, err, *made)
		}
	}
	s, _ := socketFixture(t, run)
	s.help = func(*os.File, socketJob) (*os.File, string, error) { return nil, "", errors.New("read-only") }
	if _, err := s.open(t.Context(), 1000, good); err == nil || err.Error() != "read-only" {
		t.Errorf("a failed helper = %v", err)
	}
}

// TestSocketHelpersAreBounded: helpers a filesystem holds up don't hold up
// the session. Once all there may be are, others fail at once, and what they
// made is removed, also when they were killed and don't say what.
func TestSocketHelpersAreBounded(t *testing.T) {
	t.Parallel()
	s, _ := socketFixture(t)
	held, started := make(chan struct{}), make(chan struct{}, maxSocketHelpers+1)
	s.help = func(_ *os.File, j socketJob) (*os.File, string, error) {
		started <- struct{}{}
		<-held
		if j.name == "killed" {
			return nil, "", errors.New("the helper gave no answer")
		}
		ln, err := os.Open(os.DevNull)
		return ln, "/tmp", err
	}
	ns, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ns.Close() }()
	took := make(chan struct{}, maxSocketHelpers)
	remove := func(context.Context) { took <- struct{}{} }
	for i := range maxSocketHelpers {
		ctx, cancel := context.WithCancel(t.Context())
		go func() { <-started; cancel() }()
		j := socketJob{}
		if i%2 == 0 {
			j.name = "killed"
		}
		if _, _, err := s.run(ctx, ns, j, remove); !errors.Is(err, errSocketTime) {
			t.Errorf("a held up helper = %v", err)
		}
		if i == 0 {
			// One that can't have a place in time.
			for range maxSocketHelpers - 1 {
				s.helpers <- struct{}{}
			}
			if _, _, err := s.run(ctx, ns, socketJob{}, remove); !errors.Is(err, errSocketTime) {
				t.Errorf("no place = %v", err)
			}
			for range maxSocketHelpers - 1 {
				<-s.helpers
			}
		}
	}
	if _, _, err := s.run(t.Context(), ns, socketJob{}, remove); !errors.Is(err, errSocketStuck) || len(started) != 0 {
		t.Errorf("one too many = %v", err)
	}
	// They end, and there is room again.
	close(held)
	for range maxSocketHelpers {
		<-took
	}
	ln, _, err := s.run(t.Context(), ns, socketJob{}, remove)
	if err != nil {
		t.Fatal(err)
	}
	_ = ln.Close()
}

// TestServeContainerSocketAlone: the helper does nothing for others.
func TestServeContainerSocketAlone(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"", "x", devcontainer.AgentSocketPrefix + "/../x"} {
		if err := ServeContainerSocket(1000, 1000, name, false); err == nil {
			t.Errorf("%q worked", name)
		}
	}
	if err := ServeContainerSocket(-1, 1000, devcontainer.AgentSocketPrefix+"x", false); err == nil {
		t.Error("no uid worked")
	}
}
