package commands

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/josegonzalez/cli-skeleton/command"

	"github.com/josegonzalez/tidepool/internal/homeseed"
)

// TestHomeApplyCLI runs home apply against the servers API. It sets the
// environment and swaps stdout, so it isn't parallel.
func TestHomeApplyCLI(t *testing.T) {
	s := newServersAPI(t)
	s.useToken(t, "bob")
	ok(t, "create", "calm-heron", "--template", "go-dev", "--no-wait")
	var id string
	if err := s.Store.DB().QueryRow(`SELECT id FROM vms WHERE name = 'calm-heron'`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	_ = s.Drain()
	if err := s.Bootstrap(id); err != nil {
		t.Fatal(err)
	}
	var confirms []bool
	overwrite := true
	s.HomeApply = func(_ context.Context, _ string, prev *homeseed.Preview) (homeseed.Result, error) {
		confirms = append(confirms, prev != nil)
		var r homeseed.Result
		r.Wrote(".bashrc", overwrite)
		r.Wrote(".gitconfig", false)
		r.Skip("link", "a symbolic link")
		return r, nil
	}
	// It lists what would be overwritten and asks.
	r := runCLIInput(t, "y\n", "home", "apply", "calm-heron")
	if r.code != 0 || !strings.Contains(r.stderr+r.stdout, ".bashrc") || !strings.Contains(r.stdout+r.stderr, "Overwrite them?") ||
		!strings.Contains(r.stdout, "Wrote 2 files into your home on calm-heron (1 replaced, 1 skipped)") ||
		!strings.Contains(r.stderr+r.stdout, "skipped link: a symbolic link") {
		t.Errorf("apply = %+v", r)
	}
	if len(confirms) != 2 || confirms[0] || !confirms[1] {
		t.Errorf("confirms = %v", confirms)
	}
	// No is no.
	confirms = nil
	r = runCLIInput(t, "n\n", "home", "apply", "calm-heron")
	if r.code == 0 || !strings.Contains(r.stdout+r.stderr, "nothing was written") || len(confirms) != 1 {
		t.Errorf("no = %+v, %v", r, confirms)
	}
	// Without input it refuses, unless --yes.
	if out := fail(t, "home", "apply", "calm-heron", "--no-input"); !strings.Contains(out, "pass --yes") {
		t.Errorf("no input = %q", out)
	}
	// --yes doesn't ask, but its confirmation holds to a preview too.
	confirms = nil
	if out := ok(t, "home", "apply", "calm-heron", "--yes", "--json"); !strings.Contains(out, `"applied": true`) ||
		!slices.Equal(confirms, []bool{false, true}) {
		t.Errorf("--yes = %q, %v", out, confirms)
	}
	// Nothing to overwrite: no question.
	overwrite = false
	if out := ok(t, "home", "apply", "calm-heron", "--no-input"); !strings.Contains(out, "Wrote 2 files") {
		t.Errorf("nothing overwritten = %q", out)
	}
	// The agent's failure, and a server that isn't there.
	s.HomeApply = func(context.Context, string, *homeseed.Preview) (homeseed.Result, error) {
		return homeseed.Result{}, errors.New("the home isn't a directory")
	}
	if out := fail(t, "home", "apply", "calm-heron", "--yes"); !strings.Contains(out, "isn't a directory") {
		t.Errorf("failure = %q", out)
	}
	if out := fail(t, "home", "apply", "calm-heron"); !strings.Contains(out, "isn't a directory") {
		t.Errorf("preview failure = %q", out)
	}
	if out := fail(t, "home", "apply", "nobody"); !strings.Contains(out, `no server "nobody"`) {
		t.Errorf("nobody = %q", out)
	}
}

func TestHomeApplyLists(t *testing.T) {
	t.Parallel()
	c := &HomeApplyCommand{apiCommand: apiCommand{Meta: *command.NewMeta(t.Context(), "tidepool", "dev")}}
	if _, ok := c.AutocompleteFlags()["--yes"]; !ok {
		t.Error("--yes isn't completed")
	}
}

// TestHomeWriteAskedToEnd: a home-write that is asked to end while its
// seed still comes leaves no half written file, and says what it wrote.
func TestHomeWriteAskedToEnd(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	var seed bytes.Buffer
	st := homeseed.NewStream(&seed)
	if err := errors.Join(st.File(".profile", 0o644, []byte("x")), st.File(".npmrc", 0o600, bytes.Repeat([]byte("s"), 1024))); err != nil {
		t.Fatal(err)
	}
	in, feed := io.Pipe()
	defer func() { _ = feed.Close() }()
	ctx, ask := context.WithCancel(t.Context())
	defer ask()
	var out bytes.Buffer
	c := &HomeWriteCommand{Meta: *command.NewMeta(ctx, "tidepool", "dev"), stdin: in, stdout: &out}
	code := make(chan int, 1)
	go func() { code <- c.Run([]string{"--into", home}) }()
	// All but the end of the second file's content.
	if _, err := feed.Write(seed.Bytes()[:3*512+100]); err != nil {
		t.Fatal(err)
	}
	entries := func() []os.DirEntry { l, _ := os.ReadDir(home); return l }
	for end := time.Now().Add(30 * time.Second); len(entries()) < 2; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("the write didn't get to the second file")
		}
	}
	ask()
	select {
	case got := <-code:
		if got == 0 {
			t.Error("the write that was ended succeeded")
		}
	case <-time.After(30 * time.Second):
		t.Fatal("the write goes on")
	}
	var res homeseed.Result
	if json.Unmarshal(out.Bytes(), &res) != nil || !slices.Equal(res.Written, []string{".profile"}) {
		t.Errorf("it said %q", out.String())
	}
	if left := entries(); len(left) != 1 || left[0].Name() != ".profile" {
		t.Errorf("the home holds %v", left)
	}
}

func TestHomeWrite(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	var in bytes.Buffer
	st := homeseed.NewStream(&in)
	if err := st.File(".profile", 0o644, []byte("x")); err != nil {
		t.Fatal(err)
	}
	_ = st.Close()
	data := in.Bytes()
	run := func(args ...string) (int, string) {
		var out bytes.Buffer
		c := &HomeWriteCommand{Meta: *command.NewMeta(t.Context(), "tidepool", "dev"), stdin: bytes.NewReader(data), stdout: &out}
		return c.Run(args), out.String()
	}
	code, out := run("--into", home, "--dry-run")
	var res homeseed.Result
	if code != 0 || json.Unmarshal([]byte(out), &res) != nil || res.WrittenCount != 1 {
		t.Fatalf("dry run = %d %q", code, out)
	}
	if _, err := os.Stat(filepath.Join(home, ".profile")); err == nil {
		t.Error("the dry run wrote")
	}
	if code, _ := run("--into", home); code != 0 {
		t.Errorf("write = %d", code)
	}
	if b, _ := os.ReadFile(filepath.Join(home, ".profile")); string(b) != "x" {
		t.Errorf(".profile = %q", b)
	}
	// With --allow-fd it overwrites only the paths listed there.
	allowFD := func(body string) string {
		pr, pw, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		_, _ = pw.WriteString(body)
		_ = pw.Close()
		defer func() { _ = pr.Close() }()
		// home-write closes the descriptor it's given, so it gets a
		// copy of its own.
		fd, err := syscall.Dup(int(pr.Fd()))
		if err != nil {
			t.Fatal(err)
		}
		return strconv.Itoa(fd)
	}
	code, out = run("--into", home, "--allow-fd", allowFD("[]"))
	res = homeseed.Result{}
	if code != 0 || json.Unmarshal([]byte(out), &res) != nil || res.WrittenCount != 0 || res.SkippedCount != 1 {
		t.Errorf("allow none = %d %q", code, out)
	}
	if code, _ := run("--into", home, "--allow-fd", allowFD("nope")); code == 0 {
		t.Error("a bad allow list worked")
	}
	if code, _ := run(); code == 0 {
		t.Error("no --into worked")
	}
	if code, _ := run("--into", filepath.Join(home, "missing")); code == 0 {
		t.Error("a missing home worked")
	}
	// A seed that is cut says what it wrote before it fails.
	var cut bytes.Buffer
	st = homeseed.NewStream(&cut)
	if err := errors.Join(st.File(".profile", 0o644, []byte("x")), st.File(".other", 0o644, []byte("y"))); err != nil {
		t.Fatal(err)
	}
	_ = st.Close()
	// Inside the second file's header, after the first's header and
	// content.
	data = cut.Bytes()[:1024+100]
	code, out = run("--into", home)
	res = homeseed.Result{}
	if code == 0 || json.Unmarshal([]byte(out), &res) != nil || res.WrittenCount != 1 {
		t.Errorf("a cut seed = %d %q", code, out)
	}
	// With --remove it removes the files the request names that hold
	// what was written.
	key := []byte("k")
	data, _ = json.Marshal(homeseed.RemoveRequest{Key: key, Files: []homeseed.Owned{{Path: ".profile", Digest: homeseed.Digest(key, []byte("x"))}}})
	code, out = run("--into", home, "--remove")
	var gone []homeseed.Removal
	if code != 0 || json.Unmarshal([]byte(out), &gone) != nil || len(gone) != 1 || gone[0].Status != homeseed.Removed {
		t.Errorf("remove = %d %q", code, out)
	}
	if code, _ := run("--into", filepath.Join(home, "missing"), "--remove"); code == 0 {
		t.Error("removed from a missing home")
	}
	data = []byte("nope")
	if code, _ := run("--into", home, "--remove"); code == 0 {
		t.Error("a bad request worked")
	}
	c := &HomeWriteCommand{Meta: *command.NewMeta(t.Context(), "tidepool", "dev")}
	_ = c.AutocompleteArgs()
	if c.Synopsis() == "" || !strings.Contains(c.Help(), "--dry-run") || c.AutocompleteFlags()["--into"] == nil {
		t.Error("the command's text is incomplete")
	}
}
