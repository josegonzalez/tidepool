package agent

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/exectest"
	"github.com/josegonzalez/tidepool/internal/homeseed"
	"github.com/josegonzalez/tidepool/internal/server"
	"github.com/josegonzalez/tidepool/internal/tunnel"
)

// seedArchive is an archive the fake control server serves.
type seedArchive struct {
	gen.AgentHomeSeed
	data map[string][]byte
}

func zipOf(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, body := range files {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.WriteString(w, body)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// addArchive adds an archive to the seed, as the control server lists it.
func (s *seedArchive) addArchive(id, name string, data []byte) {
	sum := sha256.Sum256(data)
	s.Archives = append(s.Archives, struct {
		Id        string `json:"id"`
		Name      string `json:"name"`
		Sha256    string `json:"sha256"`
		SizeBytes int64  `json:"size_bytes"`
	}{Id: id, Name: name, Sha256: hex.EncodeToString(sum[:]), SizeBytes: int64(len(data))})
	if s.data == nil {
		s.data = map[string][]byte{}
	}
	s.data[id] = data
}

// testSeeder is a seeder reading s and writing into home, as the
// test's own user.
func testSeeder(t *testing.T, s *seedArchive, home string) *homeSeeder {
	t.Helper()
	return &homeSeeder{
		fetch: func(_ context.Context, path string, out any, _ int64) error {
			if path != "/agent/home-seed" {
				return errors.New("unexpected path " + path)
			}
			b, _ := json.Marshal(s.AgentHomeSeed)
			return json.Unmarshal(b, out)
		},
		download: func(_ context.Context, path string, w io.Writer, limit int64) error {
			data, ok := s.data[strings.TrimPrefix(path, "/agent/home-seed/archives/")]
			if !ok {
				return errors.New("no such archive")
			}
			_, err := io.Copy(w, io.LimitReader(bytes.NewReader(data), limit))
			return err
		},
		stateDir: t.TempDir(),
		write: func(_ context.Context, _ gen.AgentAccount, _ string, dryRun bool, allow map[string]bool, r io.Reader) (homeseed.Result, error) {
			return homeseed.ApplyDir(home, r, homeseed.Options{DryRun: dryRun, Allow: allow})
		},
	}
}

func homeFile(path, mode, content string) gen.AgentHomeSeedFile {
	return gen.AgentHomeSeedFile{Content: content, Mode: mode, Path: path}
}

func TestHomeSeederWritesFilesThenArchives(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	if err := os.WriteFile(filepath.Join(home, ".bashrc"), []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	s := &seedArchive{}
	s.Files = append(s.Files, homeFile(".bashrc", "0600", "export A=1\n"), homeFile(".gitconfig", "0644", "[user]\n"),
		homeFile("../escape", "0644", "no"), homeFile("bad-mode", "4755", "no"))
	s.addArchive("a1", "dots.zip", zipOf(t, map[string]string{".gitconfig": "[user]\n\tname = ada\n", "bin/tool": "#!/bin/sh\n"}))
	h := testSeeder(t, s, home)

	// A dry run writes nothing and says what would be overwritten.
	res, err := h.apply(t.Context(), ada(false), true, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(res.Overwritten, []string{".bashrc"}) || res.WrittenCount != 4 || res.SkippedCount != 2 {
		t.Errorf("dry run = %+v", res)
	}
	if b, _ := os.ReadFile(filepath.Join(home, ".bashrc")); string(b) != "old" {
		t.Errorf("a dry run wrote .bashrc: %q", b)
	}
	if got := seedSummary(res, true); !strings.Contains(got, "would write 4 files") || !strings.Contains(got, "skipped 2") {
		t.Errorf("summary = %q", got)
	}

	res, err = h.apply(t.Context(), ada(false), false, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.WrittenCount != 4 || res.OverwrittenCount != 1 {
		t.Errorf("apply = %+v", res)
	}
	// The archive came last, so its .gitconfig won.
	if b, _ := os.ReadFile(filepath.Join(home, ".gitconfig")); string(b) != "[user]\n\tname = ada\n" {
		t.Errorf(".gitconfig = %q", b)
	}
	if fi, err := os.Stat(filepath.Join(home, ".bashrc")); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf(".bashrc = %v, %v", fi, err)
	}
	if got := seedSummary(res, false); !strings.HasPrefix(got, "wrote 4 files into the home, 1 of them") {
		t.Errorf("summary = %q", got)
	}
	// The downloads are gone from the state directory.
	if ents, _ := os.ReadDir(h.stateDir); len(ents) != 0 {
		t.Errorf("state dir holds %v", ents)
	}
}

func TestHomeSeederRefuses(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	var nilSeeder *homeSeeder
	if _, err := nilSeeder.apply(t.Context(), ada(false), false, nil); err == nil {
		t.Error("a nil seeder applied")
	}
	s := &seedArchive{}
	h := testSeeder(t, s, home)
	if _, err := h.apply(t.Context(), gen.AgentAccount{Login: "ada"}, false, nil); err == nil || !strings.Contains(err.Error(), "no login, uid") {
		t.Errorf("no uid = %v", err)
	}
	// The seed can't be read.
	h.fetch = func(context.Context, string, any, int64) error { return errors.New("down") }
	if _, err := h.apply(t.Context(), ada(false), false, nil); err == nil || !strings.Contains(err.Error(), "reading the home seed: down") {
		t.Errorf("fetch = %v", err)
	}

	cases := map[string]func(s *seedArchive){
		"its SHA-256 doesn't match": func(s *seedArchive) { s.Archives[0].Sha256 = strings.Repeat("0", 64) },
		"not 9":                     func(s *seedArchive) { s.Archives[0].SizeBytes = 9 },
		"over the limit":            func(s *seedArchive) { s.Archives[0].SizeBytes = homeseed.MaxArchiveBytes + 1 },
		"no such archive":           func(s *seedArchive) { s.Archives[0].Id = "gone" },
	}
	for want, change := range cases {
		s := &seedArchive{}
		s.addArchive("a1", "x.zip", zipOf(t, map[string]string{"f": "x"}))
		change(s)
		h := testSeeder(t, s, home)
		if _, err := h.apply(t.Context(), ada(false), false, nil); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", want, err)
		}
	}
	// The state directory can't be made.
	s = &seedArchive{}
	s.addArchive("a1", "x.zip", zipOf(t, map[string]string{"f": "x"}))
	h = testSeeder(t, s, home)
	file := filepath.Join(t.TempDir(), "file")
	_ = os.WriteFile(file, nil, 0o600)
	h.stateDir = filepath.Join(file, "sub")
	if _, err := h.apply(t.Context(), ada(false), false, nil); err == nil {
		t.Error("an unmakeable state directory worked")
	}
	// An archive that isn't one is a content error, found before
	// anything is written.
	s = &seedArchive{}
	s.addArchive("a1", "x.zip", []byte("not an archive at all"))
	h = testSeeder(t, s, home)
	wrote := false
	h.write = func(context.Context, gen.AgentAccount, string, bool, map[string]bool, io.Reader) (homeseed.Result, error) {
		wrote = true
		return homeseed.Result{}, nil
	}
	_, err := h.apply(t.Context(), ada(false), false, nil)
	if _, ok := errors.AsType[*contentError](err); !ok || !strings.Contains(err.Error(), "x.zip") || wrote {
		t.Errorf("bad archive = %v (wrote %v)", err, wrote)
	}
	// The writer's error is the apply's.
	s = &seedArchive{}
	s.addArchive("a1", "x.zip", zipOf(t, map[string]string{"f": "x"}))
	h = testSeeder(t, s, home)
	h.write = func(context.Context, gen.AgentAccount, string, bool, map[string]bool, io.Reader) (homeseed.Result, error) {
		return homeseed.Result{}, errors.New("writer broke")
	}
	if _, err := h.apply(t.Context(), ada(false), false, nil); err == nil || err.Error() != "writer broke" {
		t.Errorf("writer = %v", err)
	}
}

func TestSeedSummaryListsSkips(t *testing.T) {
	t.Parallel()
	var res homeseed.Result
	for i := range 12 {
		res.Skip(strings.Repeat("a", i+1), "a link")
	}
	got := seedSummary(res, false)
	if strings.Count(got, "a link") != 10 || !strings.Contains(got, "skipped 12:") {
		t.Errorf("summary = %q", got)
	}
}

// writerScript is a stand-in for the agent's binary, as home-write: it
// records its arguments and stdin's size and prints out.
func writerScript(t *testing.T, out string, code int) (string, string) {
	t.Helper()
	dir := t.TempDir()
	log := filepath.Join(dir, "log")
	script := "#!/bin/sh\necho \"$@\" > " + log + "\nwc -c >> " + log +
		"\nif { true <&3; } 2>/dev/null; then cat <&3 >> " + log + "; fi\nprintf '%s' '" + out + "'\necho oops >&2\nexit " +
		string(rune('0'+code)) + "\n"
	p := filepath.Join(dir, "tidepool")
	exectest.Write(t, p, script)
	return p, log
}

func TestExecWriter(t *testing.T) {
	t.Parallel()
	me := gen.AgentAccount{Login: "ada", Uid: os.Geteuid(), Gid: os.Getegid()}
	if me.Uid == 0 {
		t.Skip("runs as root: the writer would change its uid")
	}
	self, log := writerScript(t, `{"written":["a"],"written_count":1}`, 0)
	res, err := execWriter(self)(t.Context(), me, "/home/ada", true, nil, strings.NewReader("12345"))
	if err != nil || res.WrittenCount != 1 {
		t.Fatalf("writer = %+v, %v", res, err)
	}
	b, _ := os.ReadFile(log)
	if lines := strings.Fields(string(b)); !slices.Equal(lines, []string{HomeWriteCommand, "--into", "/home/ada", "--dry-run", "5"}) {
		t.Errorf("log = %q", b)
	}
	// The paths it may overwrite go on its fd 3.
	if _, err := execWriter(self)(t.Context(), me, "/home/ada", false, map[string]bool{".bashrc": true},
		strings.NewReader("")); err != nil {
		t.Fatal(err)
	}
	b, _ = os.ReadFile(log)
	if got := string(b); !strings.Contains(got, "--allow-fd 3") || !strings.Contains(got, `[".bashrc"]`) {
		t.Errorf("log = %q", got)
	}
	// It fails with its stderr.
	self, _ = writerScript(t, "", 1)
	_, err = execWriter(self)(t.Context(), me, "/home/ada", false, nil, strings.NewReader(""))
	if err == nil || !strings.Contains(detail(err), "oops") {
		t.Errorf("failure = %v", err)
	}
	// Output that isn't a result.
	self, _ = writerScript(t, "nope", 0)
	if _, err = execWriter(self)(t.Context(), me, "/home/ada", false, nil, strings.NewReader("")); err == nil {
		t.Error("garbage output worked")
	}
	// Another uid's home can't be written by an agent that isn't root.
	other := me
	other.Uid++
	if _, err = execWriter(self)(t.Context(), other, "/home/ada", false, nil, strings.NewReader("")); err == nil ||
		!strings.Contains(err.Error(), "can't write uid") {
		t.Errorf("other uid = %v", err)
	}
}

func TestLimitBuffer(t *testing.T) {
	t.Parallel()
	b := &limitBuffer{max: 4}
	if n, err := b.Write([]byte("abc")); n != 3 || err != nil {
		t.Fatal(n, err)
	}
	if n, _ := b.Write([]byte("defg")); n != 4 || b.String() != "abcd" {
		t.Errorf("buffer = %q", b.String())
	}
	_, _ = b.Write([]byte("h"))
	if b.String() != "abcd" {
		t.Errorf("buffer = %q", b.String())
	}
}

func TestBooterSeedsTheHome(t *testing.T) {
	t.Parallel()
	b := newBooter(t)
	home := t.TempDir()
	s := &seedArchive{}
	s.Files = append(s.Files, homeFile(".profile", "0644", "x"))
	b.steps.seeder = testSeeder(t, s, home)
	no := false
	yes := true
	p := testPlan("r1", gen.HomeSeed)
	p.HomeSeed = &gen.AgentHomeSeedPlan{OnlyIfNew: &no}
	if msg, err := b.homeSeed(t.Context(), p); err != nil || !strings.HasPrefix(msg, "wrote 1 files") {
		t.Errorf("seed = %q, %v", msg, err)
	}
	// In sync mode, only a home the restore found new is seeded.
	p.HomeSeed.OnlyIfNew = &yes
	if msg, err := b.homeSeed(t.Context(), p); err != nil || !strings.Contains(msg, "isn't seeded") {
		t.Errorf("no restore = %q, %v", msg, err)
	}
	b.noteHomeNew(false)
	if msg, _ := b.homeSeed(t.Context(), p); !strings.Contains(msg, "isn't seeded") {
		t.Errorf("restored = %q", msg)
	}
	b.noteHomeNew(true)
	if msg, err := b.homeSeed(t.Context(), p); err != nil || !strings.HasPrefix(msg, "wrote 1 files") {
		t.Errorf("new = %q, %v", msg, err)
	}
	// A seed whose content can't be written leaves the home without it,
	// and the step says why rather than fail the server.
	bad := &seedArchive{}
	bad.addArchive("a1", "big.zip", []byte("not an archive"))
	b.steps.seeder = testSeeder(t, bad, home)
	if msg, err := b.homeSeed(t.Context(), p); err != nil || !strings.Contains(msg, "left without it") ||
		!strings.Contains(msg, "big.zip") {
		t.Errorf("bad content = %q, %v", msg, err)
	}
	// A failed seed fails the step.
	b.steps.seeder = testSeeder(t, s, home)
	b.steps.seeder.fetch = func(context.Context, string, any, int64) error { return errors.New("down") }
	if _, err := b.homeSeed(t.Context(), p); err == nil {
		t.Error("a failed seed succeeded")
	}
	// The run's step runs it.
	b.steps.seeder = testSeeder(t, s, home)
	b.plan(t.Context(), testPlan("r2", gen.HomeSeed))
	if r := result(t, b.wire.waitFor(t, tunnel.MessageBootstrap, 1)[0]); !r.Ok {
		t.Errorf("result = %+v", r)
	}
}

// TestAgentAppliesHome: the agent answers home_apply streams with the
// seed of its last plan's account.
func TestAgentAppliesHome(t *testing.T) {
	t.Parallel()
	e := newEnv(t, server.AgentLimits{})
	e.newToken(t)
	a := e.newAgent(t, t.TempDir())
	home := t.TempDir()
	s := &seedArchive{}
	s.Files = append(s.Files, homeFile(".profile", "0644", "x"))
	s.addArchive("a1", "bin.zip", zipOf(t, map[string]string{"bin/tool": "#!/bin/sh\n"}))
	// The seed is read from the control server; only the writer is the
	// test's.
	seeder := a.boot.steps.seeder
	seeder.write = testSeeder(t, s, home).write
	if err := a.seedFetch(t.Context(), "/agent/home-seed", &gen.AgentHomeSeed{}, maxHomeSeed); err == nil {
		t.Error("a fetch without an identity worked")
	}
	if err := a.seedDownload(t.Context(), "/agent/home-seed/archives/a1", io.Discard, 10); err == nil {
		t.Error("a download without an identity worked")
	}
	run(t, a)
	e.tunnelSerial(t, "")
	tn, _ := e.hub.Get(vm1)
	// Before a plan names the account, there is nothing to write.
	if _, err := tn.HomeApply(t.Context(), nil); err == nil || !strings.Contains(err.Error(), "no owner's account") {
		t.Errorf("no account = %v", err)
	}
	acct := ada(false)
	a.account.Store(&acct)
	// Without a seed, the control server refuses.
	if _, err := tn.HomeApply(t.Context(), nil); err == nil || !strings.Contains(err.Error(), "reading the home seed") {
		t.Errorf("no seed = %v", err)
	}
	e.mu.Lock()
	e.seed = s
	e.mu.Unlock()
	res, err := tn.HomeApply(t.Context(), nil)
	if err != nil {
		t.Fatalf("preview = %+v, %v", res, err)
	}
	if _, err := os.Stat(filepath.Join(home, ".profile")); err == nil {
		t.Error("the preview wrote")
	}
	if res.WrittenCount != 2 {
		t.Errorf("preview = %+v", res)
	}
	stale := &homeseed.Preview{OverwriteDigest: res.OverwriteDigest, Overwritten: res.Overwritten}
	if res, err = tn.HomeApply(t.Context(), stale); err != nil || res.WrittenCount != 2 {
		t.Fatalf("apply = %+v, %v", res, err)
	}
	if b, _ := os.ReadFile(filepath.Join(home, ".profile")); string(b) != "x" {
		t.Errorf(".profile = %q", b)
	}
	// The files are there now: a confirmation of the old preview, which
	// showed no overwrites, overwrites nothing, and says why.
	if res, err = tn.HomeApply(t.Context(), stale); err != nil || res.WrittenCount != 0 || res.SkippedCount != 2 ||
		!strings.Contains(res.Skipped[0].Reason, "preview") {
		t.Fatalf("a stale confirmation = %+v, %v", res, err)
	}
	// A fresh preview shows them, and its confirmation overwrites them.
	if res, err = tn.HomeApply(t.Context(), nil); err != nil || res.OverwrittenCount != 2 {
		t.Fatalf("second preview = %+v, %v", res, err)
	}
	fresh := &homeseed.Preview{OverwriteDigest: res.OverwriteDigest, Overwritten: res.Overwritten}
	if res, err = tn.HomeApply(t.Context(), fresh); err != nil || res.OverwrittenCount != 2 {
		t.Fatalf("fresh confirmation = %+v, %v", res, err)
	}
	// A download larger than its limit, or of an archive that isn't
	// there, fails.
	if err := a.seedDownload(t.Context(), "/agent/home-seed/archives/a1", io.Discard, 10); err == nil ||
		!strings.Contains(err.Error(), "larger than") {
		t.Errorf("too large = %v", err)
	}
	if err := a.seedDownload(t.Context(), "/agent/home-seed/archives/gone", io.Discard, 10); err == nil {
		t.Error("a missing archive downloaded")
	}
	// A failed apply answers its reason.
	seeder.fetch = func(context.Context, string, any, int64) error { return errors.New("down") }
	if _, err := tn.HomeApply(t.Context(), fresh); err == nil || !strings.Contains(err.Error(), "down") {
		t.Errorf("failure = %v", err)
	}
}

// TestApplyPreviewedDownloadsOnce: a confirmed apply downloads the seed's
// archives once, for its dry run and its write.
func TestApplyPreviewedDownloadsOnce(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	s := &seedArchive{}
	s.addArchive("a1", "x.zip", zipOf(t, map[string]string{"f": "x"}))
	h := testSeeder(t, s, home)
	download := h.download
	n := 0
	h.download = func(ctx context.Context, path string, w io.Writer, limit int64) error {
		n++
		return download(ctx, path, w, limit)
	}
	res, err := applyPreviewed(t.Context(), h, ada(false), &homeseed.Preview{})
	if err != nil || res.WrittenCount != 1 || n != 1 {
		t.Errorf("apply = %+v, %v, %d downloads", res, err, n)
	}
	if _, err := applyPreviewed(t.Context(), h, gen.AgentAccount{}, &homeseed.Preview{}); err == nil {
		t.Error("an account without a login was seeded")
	}
	h.write = func(context.Context, gen.AgentAccount, string, bool, map[string]bool, io.Reader) (homeseed.Result, error) {
		return homeseed.Result{}, errors.New("writer broke")
	}
	if _, err := applyPreviewed(t.Context(), h, ada(false), &homeseed.Preview{}); err == nil {
		t.Error("a broken dry run wrote")
	}
}

// TestWriteSeedErrors: an archive that changed after its check fails
// the stream as content, and one the agent can no longer read doesn't.
func TestWriteSeedErrors(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	s := &seedArchive{}
	s.addArchive("a1", "x.zip", zipOf(t, map[string]string{"f": "x"}))
	h := testSeeder(t, s, home)
	p, err := h.prepare(t.Context(), ada(false))
	if err != nil {
		t.Fatal(err)
	}
	defer p.close()
	if _, err := p.files[0].WriteAt([]byte("garbage!"), 0); err != nil {
		t.Fatal(err)
	}
	_, err = h.writeSeed(t.Context(), ada(false), p, true, nil)
	if _, ok := errors.AsType[*contentError](err); !ok {
		t.Errorf("changed archive = %v", err)
	}
	_ = p.files[0].Close()
	_, err = h.writeSeed(t.Context(), ada(false), p, true, nil)
	if _, ok := errors.AsType[*contentError](err); ok || err == nil {
		t.Errorf("unreadable archive = %v", err)
	}
	tr := &trackedReader{r: strings.NewReader("ab")}
	if _, err := tr.ReadAt(make([]byte, 4), 0); !errors.Is(err, io.EOF) || tr.err != nil {
		t.Errorf("EOF counted: %v %v", err, tr.err)
	}
}

// TestFailedSeedOwnsOnlyWhatItWrote: of a seed that fails, only the files
// the writer says it wrote are the seed's.
func TestFailedSeedOwnsOnlyWhatItWrote(t *testing.T) {
	t.Parallel()
	s := &seedArchive{}
	s.addArchive("a1", "x.zip", zipOf(t, map[string]string{"f": "x", "g": "y"}))
	h := testSeeder(t, s, t.TempDir())
	h.write = func(_ context.Context, _ gen.AgentAccount, _ string, _ bool, _ map[string]bool, r io.Reader) (homeseed.Result, error) {
		_, _ = io.Copy(io.Discard, r)
		return homeseed.Result{Written: []string{"f"}}, errors.New("no space")
	}
	var wrote map[string]bool
	h.wrote = func(_ gen.AgentAccount, paths map[string]bool) { wrote = paths }
	p, err := h.prepare(t.Context(), ada(false))
	if err != nil {
		t.Fatal(err)
	}
	defer p.close()
	if _, err := h.writeSeed(t.Context(), ada(false), p, false, nil); err == nil {
		t.Error("the seed succeeded")
	}
	if len(wrote) != 1 || !wrote["f"] {
		t.Errorf("the seed's files = %v", wrote)
	}
}
