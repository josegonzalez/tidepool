package agent

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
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
	s.make = func(ns *os.File, uid, gid int, name string) (*os.File, string, error) {
		*made = append(*made, strconv.Itoa(uid)+" "+strconv.Itoa(gid)+" "+name)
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
	acc, ln, err := s.open(t.Context(), 1000, r)
	if err != nil {
		t.Fatal(err)
	}
	_ = ln.Close()
	if len(*made) != 1 || !strings.HasPrefix((*made)[0], "101000 201001 "+devcontainer.AgentSocketPrefix) {
		t.Fatalf("made %q", *made)
	}
	name := strings.Fields((*made)[0])[2]
	if len(name) != len(devcontainer.AgentSocketPrefix)+32 || acc.Path != "/dev/shm/"+name+"/agent.sock" || acc.PID != 42 ||
		len(acc.Cgroups) != 1 || acc.Cgroups[0] != "0::/docker/"+dialContainerID {
		t.Errorf("accepted %+v", acc)
	}
	// The next one has a name of its own.
	if _, ln, err = s.open(t.Context(), 1000, r); err != nil || (*made)[0] == (*made)[1] {
		t.Errorf("made %q, %v", *made, err)
	}
	_ = ln.Close()
	// Turned off, nothing is made.
	s.off = func() bool { return true }
	if acc, ln, err := s.open(t.Context(), 1000, r); err != nil || ln != nil || !acc.Off || len(*made) != 2 {
		t.Errorf("off = %+v, %v, %v", acc, ln, err)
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
		}, want: "only the server's owner"},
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
		if _, ln, err := s.open(t.Context(), tc.uid, r); err == nil || ln != nil || !strings.Contains(err.Error(), tc.want) || len(*made) != 0 {
			t.Errorf("%s: %v, made %q", name, err, *made)
		}
	}
	s, _ := socketFixture(t, run)
	s.make = func(*os.File, int, int, string) (*os.File, string, error) { return nil, "", errors.New("read-only") }
	if _, _, err := s.open(t.Context(), 1000, good); err == nil || err.Error() != "read-only" {
		t.Errorf("a failed helper = %v", err)
	}
}

// TestSocketHelpersAreBounded: helpers a filesystem holds up don't hold up
// the session, and no more than maxSocketHelpers are there.
func TestSocketHelpersAreBounded(t *testing.T) {
	t.Parallel()
	s, _ := socketFixture(t)
	held, started := make(chan struct{}), make(chan struct{}, maxSocketHelpers+1)
	late := make(chan *os.File, maxSocketHelpers)
	s.make = func(*os.File, int, int, string) (*os.File, string, error) {
		started <- struct{}{}
		<-held
		ln, err := os.Open(os.DevNull)
		late <- ln
		return ln, "/tmp", err
	}
	ns, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ns.Close() }()
	for range maxSocketHelpers {
		ctx, cancel := context.WithCancel(t.Context())
		go func() { <-started; cancel() }()
		if _, _, err := s.run(ctx, ns, 1, 1, "x"); !errors.Is(err, errSocketTime) {
			t.Errorf("a held up helper = %v", err)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, _, err := s.run(ctx, ns, 1, 1, "x"); !errors.Is(err, errSocketTime) || len(started) != 0 {
		t.Errorf("one too many = %v", err)
	}
	// They end, and there is room again.
	close(held)
	for range maxSocketHelpers {
		<-late
	}
	ln, _, err := s.run(t.Context(), ns, 1, 1, "x")
	if err != nil {
		t.Fatal(err)
	}
	_ = ln.Close()
}

// TestServeContainerSocketAlone: the helper does nothing for others.
func TestServeContainerSocketAlone(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"", "x", devcontainer.AgentSocketPrefix + "/../x"} {
		if err := ServeContainerSocket(1000, 1000, name); err == nil {
			t.Errorf("%q worked", name)
		}
	}
	if err := ServeContainerSocket(-1, 1000, devcontainer.AgentSocketPrefix+"x"); err == nil {
		t.Error("no uid worked")
	}
}
