package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/directsession"
	"github.com/josegonzalez/tidepool/internal/homeseed"
)

// setSecretFiles stands for a secrets step that wrote the files.
func (o *ownerSteps) setSecretFiles(a gen.AgentAccount, files map[string][]byte) {
	_ = o.keepSecretFiles(a, fromSecrets, files, nil)
}

// secretHome is a secrets step on a home of its own.
type secretHome struct {
	steps
	t    *testing.T
	home string
	v    *fakeVault
	p    gen.AgentBootstrap
}

func newSecretHome(t *testing.T) *secretHome {
	t.Helper()
	s, _, v, home := secretSteps(t)
	s.owner = &ownerSteps{sys: s.sys, stateDir: t.TempDir(), run: func(context.Context, gen.AgentAccount, OwnerCommand, io.Writer) error { return nil },
		secretEnv: func(uid int) []string {
			b, _ := s.sys.ReadFile(secretEnvFile(uid))
			return slices.DeleteFunc(strings.Split(string(b), "\x00"), func(kv string) bool { return kv == "" })
		},
		remove: func(_ context.Context, _ gen.AgentAccount, _ string, req homeseed.RemoveRequest) ([]homeseed.Removal, error) {
			return homeseed.RemoveDir(home, req)
		}}
	h := &secretHome{steps: s, t: t, home: home, v: v, p: testPlan("r1", gen.Secrets)}
	h.refs()
	return h
}

// refs are the plan's refs from now on.
func (h *secretHome) refs(refs ...gen.AgentSecretRef) {
	h.p.Secrets = &gen.AgentSecrets{Stores: h.v.stores(), Refs: refs}
}

// fileRef is a template's ref that sets the file to the fake's value.
func fileRef(p string) gen.AgentSecretRef {
	return gen.AgentSecretRef{Source: source("f"+p, "vault", "cert", "token", false), File: &p}
}

// refresh refreshes the secrets, and returns the detail.
func (h *secretHome) refresh() string {
	h.t.Helper()
	out, err := h.fetchSecrets(h.t.Context(), h.p, true)
	if err != nil {
		h.t.Fatal(err)
	}
	if strings.Contains(out, secretValue) {
		h.t.Errorf("the detail repeats a value: %s", out)
	}
	return out
}

func (h *secretHome) path(rel string) string { return filepath.Join(h.home, rel) }

func (h *secretHome) put(rel, content string) {
	h.t.Helper()
	if err := os.MkdirAll(filepath.Dir(h.path(rel)), 0o755); err != nil {
		h.t.Fatal(err)
	}
	if err := os.WriteFile(h.path(rel), []byte(content), 0o600); err != nil {
		h.t.Fatal(err)
	}
}

func (h *secretHome) read(rel string) string {
	b, _ := os.ReadFile(h.path(rel))
	return string(b)
}

// recorded fails the test unless the record has just these files.
func (h *secretHome) recorded(want ...string) {
	h.t.Helper()
	got := []string{}
	for _, f := range h.owner.secretFilesState(h.p.Account).Written {
		got = append(got, strings.TrimPrefix(f.Path, "/home/ada/"))
	}
	if !slices.Equal(got, want) {
		h.t.Errorf("the record has %q, want %q", got, want)
	}
}

// has fails the test unless the detail has each line.
func (h *secretHome) has(detail string, lines ...string) {
	h.t.Helper()
	for _, l := range lines {
		if !strings.Contains(detail+"\n", "\n"+l+"\n") {
			h.t.Errorf("the detail lacks %q:\n%s", l, detail)
		}
	}
}

// TestRemovedRefsFiles: once the new values are in place, a refresh
// removes the files the step wrote for refs the plan no longer has, and
// no file that isn't what it wrote. One that can't be told of stays on
// the record.
func TestRemovedRefsFiles(t *testing.T) {
	t.Parallel()
	h := newSecretHome(t)
	h.refs(fileRef(".a"), fileRef(".b"), fileRef(".c"), fileRef(".d"), fileRef(".e"), fileRef("shut/f"))
	h.refresh()
	h.recorded(".a", ".b", ".c", ".d", ".e", "shut/f")
	state, _ := os.ReadFile(filepath.Join(h.owner.stateDir, secretFilesName))
	if strings.Contains(string(state), secretValue) {
		t.Errorf("the state holds a value: %s", state)
	}
	// A refresh that can't fetch removes nothing and forgets nothing.
	h.refs(gen.AgentSecretRef{Source: source("deploy", "vault", "denied", "", false), File: new(".deploy")})
	if _, err := h.fetchSecrets(t.Context(), h.p, true); err == nil {
		t.Fatal("a refused template ref succeeded")
	}
	h.recorded(".a", ".b", ".c", ".d", ".e", "shut/f")
	// The owner edits one, replaces one with a link, and removes one.
	h.put(".c", "my own")
	if err := errors.Join(os.Remove(h.path(".d")), os.Symlink(".a", h.path(".d")), os.Remove(h.path(".e")), os.Chmod(h.path("shut"), 0)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(h.path("shut"), 0o700) })
	h.refs(fileRef(".a"))
	out := h.refresh()
	h.has(out, "not removed .c: it changed since Tidepool wrote it", "not removed .d: it is a symbolic link, which isn't followed")
	if h.read(".a") != secretValue || h.read(".b") != "" || h.read(".c") != "my own" || h.read(".d") != secretValue {
		t.Errorf("files = %q %q %q %q", h.read(".a"), h.read(".b"), h.read(".c"), h.read(".d"))
	}
	if os.Geteuid() != 0 {
		h.has(out, "removed 1 secret files of refs no longer set")
		if !strings.Contains(out, "\nnot removed shut/f: reading it: ") {
			t.Errorf("detail = %q", out)
		}
		h.recorded(".a", "shut/f")
		// Once its folder can be read, it goes too, with a plan
		// without secret refs.
		_ = os.Chmod(h.path("shut"), 0o700)
		h.p.Secrets = nil
		if out := h.refresh(); out != "the server has no secret refs\nremoved 2 secret files of refs no longer set" {
			t.Errorf("no refs = %q", out)
		}
		h.recorded()
	}
	if h.read("shut/f") != "" || h.read(".c") != "my own" {
		t.Errorf("files = %q %q", h.read("shut/f"), h.read(".c"))
	}
}

// TestOwnersFilesAreNeverRecorded: a file of the owner's that the
// writer skipped, or failed before it replaced, isn't the step's, even
// when it holds the same value.
func TestOwnersFilesAreNeverRecorded(t *testing.T) {
	t.Parallel()
	h := newSecretHome(t)
	// ~/.aws is a link to a folder of the owner's.
	h.put("dots/aws/creds", secretValue)
	if err := os.Symlink("dots/aws", h.path(".aws")); err != nil {
		t.Fatal(err)
	}
	h.refs(fileRef(".aws/creds"), fileRef(".b"))
	h.has(h.refresh(), "not written .aws/creds: .aws is a symbolic link, which isn't followed")
	h.recorded(".b")
	h.refs(fileRef(".b"))
	h.refresh()
	if h.read("dots/aws/creds") != secretValue {
		t.Error("the owner's file behind a link went")
	}
	// A writer that fails after .n says it wrote .n alone: .npmrc stays
	// the owner's.
	h.put(".npmrc", secretValue)
	write := h.seeder.write
	h.seeder.write = func(ctx context.Context, a gen.AgentAccount, home string, dry bool, allow map[string]bool, r io.Reader) (homeseed.Result, error) {
		// The seed is cut inside its second file's header.
		return write(ctx, a, home, dry, allow, io.LimitReader(r, 1024+100))
	}
	h.refs(fileRef(".n"), fileRef(".npmrc"))
	if _, err := h.fetchSecrets(t.Context(), h.p, true); err == nil || !strings.Contains(err.Error(), "writing the secret files: ") {
		t.Fatalf("a cut seed = %v", err)
	}
	// .b, whose ref is gone, was removed all the same.
	h.recorded(".n")
	// Both are masked: the agent can't be sure of what a writer that
	// failed left.
	if got := h.owner.secretFilesState(h.p.Account).Paths; !slices.Contains(got, "/home/ada/.npmrc") || !slices.Contains(got, "/home/ada/.n") {
		t.Errorf("masked paths = %q", got)
	}
	h.seeder.write = write
	h.refs(fileRef(".b"))
	h.has(h.refresh(), "removed 1 secret files of refs no longer set")
	if h.read(".npmrc") != secretValue || h.read(".n") != "" {
		t.Errorf(".npmrc = %q, .n = %q", h.read(".npmrc"), h.read(".n"))
	}
}

// TestSeedTakesASecretFile: a file the home seed writes over is the
// seed's, whatever it holds, until the step writes it again.
func TestSeedTakesASecretFile(t *testing.T) {
	t.Parallel()
	h := newSecretHome(t)
	h.refs(fileRef(".a"), fileRef(".b"), fileRef("d/c"))
	h.refresh()
	s := &seedArchive{}
	s.Files = append(s.Files, homeFile(".a", "0600", secretValue), homeFile("d/c", "0600", "the seed's"))
	sd := testSeeder(t, s, h.home)
	sd.wrote = h.owner.seedWrote
	if _, err := sd.apply(t.Context(), h.p.Account, true, nil); err != nil {
		t.Fatal(err)
	}
	h.recorded(".a", ".b", "d/c")
	// A file the seed's writer skipped is the step's still.
	if _, err := sd.apply(t.Context(), h.p.Account, false, map[string]bool{".a": true}); err != nil {
		t.Fatal(err)
	}
	h.recorded(".b", "d/c")
	h.owner.seedWrote(h.p.Account, map[string]bool{"other": true})
	h.p.Secrets = nil
	h.refresh()
	if h.read(".a") != secretValue || h.read("d/c") != "" {
		t.Errorf(".a = %q, d/c = %q", h.read(".a"), h.read("d/c"))
	}
	(*ownerSteps)(nil).seedWrote(h.p.Account, nil)
}

// TestSecretFileTurnsFolder: a file whose path becomes a folder of a
// new ref's is removed, and the new one written in the same refresh; a
// folder stays, and the file that would take its place is said not
// written.
func TestSecretFileTurnsFolder(t *testing.T) {
	t.Parallel()
	h := newSecretHome(t)
	h.refs(fileRef(".x"))
	h.refresh()
	h.refs(fileRef(".x/y"), fileRef(".z"))
	out := h.refresh()
	h.has(out, "removed 1 secret files of refs no longer set")
	if h.read(".x/y") != secretValue || strings.Contains(out, "not written") || !strings.HasPrefix(out, "fetched 2 secrets: 0 environment variables, 2 files written") {
		t.Errorf(".x/y = %q, detail %q", h.read(".x/y"), out)
	}
	h.recorded(".x/y", ".z")
	h.refs(fileRef(".x"))
	h.has(h.refresh(), "not written .x: it is a directory", "removed 2 secret files of refs no longer set")
	h.recorded()
	// The second write's failure is the refresh's.
	h.refs(fileRef("k"))
	h.refresh()
	write, n := h.seeder.write, 0
	h.seeder.write = func(ctx context.Context, a gen.AgentAccount, home string, dry bool, allow map[string]bool, r io.Reader) (homeseed.Result, error) {
		if n++; n == 2 {
			return homeseed.Result{}, errors.New("no space")
		}
		return write(ctx, a, home, dry, allow, r)
	}
	h.refs(fileRef("k/l"))
	if _, err := h.fetchSecrets(t.Context(), h.p, true); err == nil || !strings.Contains(err.Error(), "no space") {
		t.Errorf("a second write that fails = %v", err)
	}
}

// TestNetworkHomeKeepsSecretFiles: nothing is removed from a network
// home, as another server may write the same file, and the record keeps
// it.
func TestNetworkHomeKeepsSecretFiles(t *testing.T) {
	t.Parallel()
	h := newSecretHome(t)
	h.p.NetworkHome = testNetworkHome(gen.AgentNetworkHomeUnreachableFail)
	h.refs(fileRef(".a"))
	h.refresh()
	h.p.Secrets = nil
	if out := h.refresh(); out != "the server has no secret refs\nnot removed .a: the home is a network home, which other servers may use" {
		t.Errorf("detail = %q", out)
	}
	h.recorded(".a")
	if h.read(".a") != secretValue {
		t.Error("the file went")
	}
}

// TestSecretFilesRecordFaults: what can't be recorded or removed is
// said, and never taken for done.
func TestSecretFilesRecordFaults(t *testing.T) {
	t.Parallel()
	h := newSecretHome(t)
	o, a := h.owner, h.p.Account
	h.refs(fileRef(".a"))
	h.refresh()
	h.p.Secrets = nil
	remove := o.remove
	o.remove = nil
	unremoved := func() string {
		t.Helper()
		out, err := h.fetchSecrets(t.Context(), h.p, true)
		if err == nil {
			t.Error("a refresh that couldn't remove files succeeded")
		}
		return out
	}
	h.has(unremoved(), "not removed .a: the agent can't remove files from the home")
	h.recorded(".a")
	// The record can't be replaced.
	name := filepath.Join(o.stateDir, secretFilesName)
	if err := os.MkdirAll(filepath.Join(name+".new", "x"), 0o700); err != nil {
		t.Fatal(err)
	}
	o.remove, o.log = remove, newBooter(t).log
	h.refs(fileRef(".b"))
	if _, err := h.fetchSecrets(t.Context(), h.p, true); err == nil || !strings.Contains(err.Error(), "recording the secret files: ") {
		t.Errorf("a step whose files can't be recorded: %v", err)
	}
	o.seedWrote(a, map[string]bool{".a": true})
	o.setSeedSecretFiles(a, map[string][]byte{".s": []byte(secretValue)})
	h.recorded(".a")
	h.refs(gen.AgentSecretRef{Source: source("npm", "vault", "npm", "token", false), Env: new("NPM_TOKEN")})
	if out := h.refresh(); !strings.Contains(out, "\nthe record of the secret files couldn't be written: ") || h.read(".a") != "" {
		t.Errorf("a record that can't be written: %q", out)
	}
	h.recorded(".a")
	// The key can't be read, so nothing is removed.
	key := filepath.Join(o.stateDir, secretKeyName)
	h.put(".a", secretValue)
	if err := errors.Join(os.RemoveAll(name+".new"), os.Remove(key), os.Mkdir(key, 0o700)); err != nil {
		t.Fatal(err)
	}
	if out := unremoved(); !strings.Contains(out, "\nnot removed .a: ") || h.read(".a") != secretValue {
		t.Errorf("without a key: %q", out)
	}
	h.recorded(".a")
	// A key of another length is made anew, and matches nothing.
	if err := errors.Join(os.Remove(key), os.WriteFile(key, []byte("x"), 0o600)); err != nil {
		t.Fatal(err)
	}
	h.has(h.refresh(), "not removed .a: it changed since Tidepool wrote it")
	h.recorded()
	// A folder that can't be made, and one in the file's place.
	h.put("blocked", "")
	if err := replacePrivate(h.path("blocked/x"), nil); err == nil {
		t.Error("wrote under a file")
	}
	if err := os.MkdirAll(h.path("full/x"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := replacePrivate(h.path("full"), nil); err == nil {
		t.Error("replaced a folder")
	}
	if _, err := os.Stat(h.path("full.new")); !os.IsNotExist(err) {
		t.Errorf("a failed write left its file: %v", err)
	}
	if (*ownerSteps)(nil).noteSecretFiles(a, nil, nil, map[string][]byte{"x": nil}, nil, true) != nil {
		t.Error("no owner steps recorded files")
	}
}

// TestSecretVariablesReplacedWhole: the variables' file is its group's
// and has its mode before it takes the old one's place, and a refresh
// whose variables can't be written leaves the old ones, with the files
// written.
func TestSecretVariablesReplacedWhole(t *testing.T) {
	t.Parallel()
	h := newSecretHome(t)
	env := gen.AgentSecretRef{Source: source("npm", "vault", "npm", "token", false), Env: new("NPM_TOKEN")}
	envFile := secretEnvFile(h.p.Account.Uid)
	h.refs(env)
	h.refresh()
	old, _ := h.sys.ReadFile(envFile)
	sys := h.sys.(HostSystem)
	run := sys.Command
	fail := true
	sys.Command = func(ctx context.Context, out io.Writer, name string, args ...string) error {
		if now, err := h.sys.ReadFile(envFile); err != nil || string(now) != string(old) {
			t.Errorf("the variables changed before the new file was ready: %q, %v", now, err)
		}
		if fail {
			return errors.New("not permitted")
		}
		return run(ctx, out, name, args...)
	}
	h.sys = sys
	env.Env = new("OTHER")
	h.refs(env, fileRef(".a"))
	if _, err := h.fetchSecrets(t.Context(), h.p, true); err == nil || !strings.Contains(err.Error(), "chown failed") {
		t.Fatalf("a failed chown = %v", err)
	}
	if now, _ := h.sys.ReadFile(envFile); string(now) != string(old) || h.read(".a") != secretValue {
		t.Errorf("after a failure: the variables %q, .a %q", now, h.read(".a"))
	}
	h.recorded(".a")
	fail = false
	h.refresh()
	if fi, err := h.sys.Stat(envFile); err != nil || fi.Mode().Perm() != 0o440 {
		t.Errorf("the variables' file = %v, %v", fi, err)
	}
	if entries, _ := h.sys.ReadDir(directsession.SecretEnvDir); len(entries) != 1 {
		t.Errorf("left beside it: %v", entries)
	}
}

// TestRefreshKeepsWhatItCantFetch: one of the owner's refs a refresh
// can't fetch keeps its variable and its file, over a template's too,
// and is listed; a start's step doesn't keep it, and neither keeps a
// ref the plan no longer has.
func TestRefreshKeepsWhatItCantFetch(t *testing.T) {
	t.Parallel()
	h := newSecretHome(t)
	mine := func(path string) []gen.AgentSecretRef {
		return []gen.AgentSecretRef{
			{Source: source("mine", "vault", path, "token", true), Env: new("MINE")},
			{Source: source("mine-file", "vault", path, "token", true), File: new(".mine")}}
	}
	gone := gen.AgentSecretRef{Source: source("gone", "vault", "npm", "token", true), Env: new("GONE")}
	h.refs(append(mine("npm"), gone)...)
	h.refresh()
	h.refs(append(mine("denied"),
		gen.AgentSecretRef{Source: source("theirs", "vault", "netrc", "text", false), Env: new("MINE")},
		gen.AgentSecretRef{Source: source("theirs-file", "vault", "netrc", "text", false), File: new(".mine")},
		gen.AgentSecretRef{Source: source("new", "vault", "denied", "", true), Env: new("NEW")},
		gen.AgentSecretRef{Source: source("new-file", "vault", "denied", "", true), File: new(".new")})...)
	out := h.refresh()
	if !strings.HasPrefix(out, "fetched 0 secrets: 1 environment variables, 0 files written\nskipped mine (store vault): ") ||
		!strings.Contains(out, "\nskipped new-file (store vault): ") {
		t.Errorf("detail = %q", out)
	}
	if got := h.owner.secretVars(h.p.Account.Uid); !slices.Equal(got, []string{"MINE=" + secretValue}) || h.read(".mine") != secretValue {
		t.Errorf("variables = %q, .mine = %q", got, h.read(".mine"))
	}
	h.recorded(".mine")
	if _, err := h.secrets(t.Context(), h.p); err != nil {
		t.Fatal(err)
	}
	theirs := "machine x password " + secretValue
	if got := h.owner.secretVars(h.p.Account.Uid); !slices.Equal(got, []string{"MINE=" + theirs}) || h.read(".mine") != theirs {
		t.Errorf("after a start: variables = %q, .mine = %q", got, h.read(".mine"))
	}
	if _, ok := h.keptSecret(h.p.Account, gen.AgentSecretRef{}); ok {
		t.Error("a ref that sets nothing kept something")
	}
	if _, ok := (steps{}).keptSecret(h.p.Account, gone); ok || (*ownerSteps)(nil).wrote(h.p.Account, ".x") {
		t.Error("no owner steps kept something")
	}
}

// TestReplacedValuesAreMasked: a command that runs while a refresh
// replaces the values has both the old and the new masked, and so have
// later ones, up to a bound.
func TestReplacedValuesAreMasked(t *testing.T) {
	t.Parallel()
	o, _, f := newOwner(t, &gen.AgentDotfiles{Script: "true\n"})
	a := ada(false)
	vars := []string{"T=old-value"}
	o.secretEnv = func(int) []string { return vars }
	f.on = func(_ context.Context, _ string, _ OwnerCommand, out io.Writer) error {
		o.remember(a, append(o.secretValues(a), "new-value-longer"))
		vars = []string{"T=new-value-longer"}
		_, _ = io.WriteString(out, "old-value then new-value-longer")
		return nil
	}
	res, err := o.runDotfiles(t.Context(), a, nil)
	if err != nil || res.output != "*** then ***" {
		t.Errorf("a run across a refresh = %+v, %v", res, err)
	}
	if got := o.secretValues(a); !slices.Equal(got, []string{"new-value-longer", "old-value"}) {
		t.Errorf("values after = %q", got)
	}
	// The oldest go first, a value kept again is the newest, and
	// another account has none.
	big := strings.Repeat("b", maxSeen-len("old-value")-3)
	o.remember(a, []string{big, "old-value", "ab"})
	if got := o.seenValues(a.Uid); !slices.Equal(got, []string{big, "old-value"}) {
		t.Errorf("%d values kept", len(got))
	}
	if o.seenValues(a.Uid+1) != nil {
		t.Error("another account has values")
	}
	a.Uid++
	o.remember(a, []string{"theirs"})
	if got := o.seenValues(a.Uid); !slices.Equal(got, []string{"theirs"}) {
		t.Errorf("another account's = %q", got)
	}
}

// TestBootstrapRemovesSecretFilesOnceTheHomeIsThere: a run without
// secret refs removes the files after the steps that make the home, and
// before those that fill it.
func TestBootstrapRemovesSecretFilesOnceTheHomeIsThere(t *testing.T) {
	t.Parallel()
	for name, x := range map[string]struct {
		steps []gen.BootstrapStep
		after int
	}{"before the seed": {[]gen.BootstrapStep{gen.Account, gen.SyncRestore, gen.HomeSeed}, 2},
		"last": {[]gen.BootstrapStep{gen.Account}, 1}} {
		h := newSecretHome(t)
		b := newBooter(t)
		h.refs(fileRef(".a"))
		h.refresh()
		b.steps.owner = h.owner
		b.syncRestore = func(context.Context) (string, error) { return "restored", nil }
		done := -1
		remove := h.owner.remove
		h.owner.remove = func(ctx context.Context, a gen.AgentAccount, home string, req homeseed.RemoveRequest) ([]homeseed.Removal, error) {
			done = 0
			for _, m := range b.wire.stepMessages(t) {
				if m.Status == gen.BootstrapStatusSucceeded {
					done++
				}
			}
			return remove(ctx, a, home, req)
		}
		b.plan(t.Context(), testPlan("r1", x.steps...))
		b.wire.waitFor(t, "bootstrap", 1)
		if done != x.after || h.read(".a") != "" {
			t.Errorf("%s: removed after %d steps, .a = %q; steps %+v", name, done, h.read(".a"), b.wire.stepMessages(t))
		}
	}
}

// TestExecRemover: the remover runs home-write with the request on its
// input, and reads what became of each file.
func TestExecRemover(t *testing.T) {
	t.Parallel()
	me := gen.AgentAccount{Login: "ada", Uid: os.Geteuid(), Gid: os.Getegid()}
	if me.Uid == 0 {
		t.Skip("runs as root: the remover would change its uid")
	}
	self, log := writerScript(t, `[{"path":".a","status":"removed"}]`, 0)
	req := homeseed.RemoveRequest{Key: []byte("k"), Files: []homeseed.Owned{{Path: ".a", Digest: "d"}}}
	res, err := execRemover(self)(t.Context(), me, "/home/ada", req)
	if err != nil || len(res) != 1 || res[0].Status != homeseed.Removed {
		t.Errorf("remover = %+v, %v", res, err)
	}
	b, _ := os.ReadFile(log)
	sent, _ := json.Marshal(req)
	if got := strings.Fields(string(b)); !slices.Equal(got, []string{HomeWriteCommand, "--into", "/home/ada", "--remove", strconv.Itoa(len(sent))}) {
		t.Errorf("log = %q", b)
	}
	if _, err := execRemover("")(t.Context(), gen.AgentAccount{Uid: me.Uid + 1}, "/home/ada", req); err == nil {
		t.Error("removed from another uid's home")
	}
	// A writer killed before it says anything is told from one that
	// failed, and from one that never started.
	self, _ = writerScript(t, "", 1)
	if _, err := execWriter(self)(t.Context(), me, "/home/ada", false, nil, strings.NewReader("")); !errors.Is(err, errUnsaid) {
		t.Errorf("a silent writer = %v", err)
	}
	if _, err := execWriter(self+"-none")(t.Context(), me, "/home/ada", false, nil, strings.NewReader("")); err == nil || errors.Is(err, errUnsaid) {
		t.Errorf("a writer that didn't start = %v", err)
	}
	// A writer that failed says what it wrote until then.
	self, _ = writerScript(t, `{"written":["a"],"written_count":1}`, 1)
	if res, err := execWriter(self)(t.Context(), me, "/home/ada", false, nil, strings.NewReader("")); err == nil || !slices.Equal(res.Written, []string{"a"}) {
		t.Errorf("a writer that failed = %+v, %v", res, err)
	}
}

// TestRefreshTakesTheTemplatesNewValue: a variable and a file the
// template set get its new value when the owner's ref for the same
// fails, however often that is.
func TestRefreshTakesTheTemplatesNewValue(t *testing.T) {
	t.Parallel()
	h := newSecretHome(t)
	refs := func(mine, key string) {
		ref := func(name, path, key string, user bool, env, file *string) gen.AgentSecretRef {
			return gen.AgentSecretRef{Source: source(name, "vault", path, key, user), Env: env, File: file}
		}
		h.refs(ref("theirs", "npm", key, false, new("TOKEN"), nil), ref("theirs-file", "npm", key, false, nil, new(".token")),
			ref("mine", mine, "token", true, new("TOKEN"), nil), ref("mine-file", mine, "token", true, nil, new(".token")))
	}
	is := func(when, want string) {
		t.Helper()
		if got := h.owner.secretVars(h.p.Account.Uid); !slices.Equal(got, []string{"TOKEN=" + want}) || h.read(".token") != want {
			t.Errorf("%s: variables = %q, .token = %q", when, got, h.read(".token"))
		}
	}
	const old, rotated = secretValue, "machine x password " + secretValue
	refs("denied", "token")
	if _, err := h.secrets(t.Context(), h.p); err != nil {
		t.Fatal(err)
	}
	is("at a start", old)
	refs("denied", "text")
	if out := h.refresh(); !strings.Contains(out, "\nreplaced .token\n") && !strings.HasSuffix(out, "\nreplaced .token") {
		t.Errorf("the replaced file isn't named: %q", out)
	}
	is("the template's rotated", rotated)
	// The owner's ref works once, and then its value is what stays.
	refs("npm", "text")
	h.refresh()
	is("the owner's", old)
	refs("denied", "text")
	h.refresh()
	is("the owner's failing", old)
	// A start gives the template's, and a refresh after it keeps to it.
	if _, err := h.secrets(t.Context(), h.p); err != nil {
		t.Fatal(err)
	}
	is("at a start again", rotated)
	refs("denied", "token")
	h.refresh()
	is("the template's rotated again", old)
}

// TestRefreshDropsWhatIsNotAllowed: a ref whose store the plan no
// longer gives it, or the control server refuses, loses its variable
// and its file, unlike one whose store fails.
func TestRefreshDropsWhatIsNotAllowed(t *testing.T) {
	t.Parallel()
	for name, x := range map[string]struct {
		available bool
		err       error
		kept      bool
	}{"not in the plan": {available: false}, "refused": {available: true, err: &APIError{Status: http.StatusNotFound, Code: "unknown_store"}},
		"a failure": {available: true, err: &APIError{Status: http.StatusBadGateway, Code: "store_login_failed"}, kept: true}} {
		h := newSecretHome(t)
		env := gen.AgentSecretRef{Source: source("mine", "vault", "npm", "token", true), Env: new("MINE")}
		file := gen.AgentSecretRef{Source: source("mine-file", "vault", "npm", "token", true), File: new(".mine")}
		h.refs(env, file)
		h.refresh()
		env.Source.Available, file.Source.Available = x.available, x.available
		h.refs(env, file)
		if x.err != nil {
			h.fetcher.token = func(context.Context, string) (string, error) { return "", x.err }
		}
		if out := h.refresh(); !strings.Contains(out, "\nskipped mine (store vault): ") {
			t.Errorf("%s: detail = %q", name, out)
		}
		if got := len(h.owner.secretVars(h.p.Account.Uid)) == 1; got != x.kept || (h.read(".mine") != "") != x.kept {
			t.Errorf("%s: variable kept %v, .mine = %q, want kept %v", name, got, h.read(".mine"), x.kept)
		}
	}
}

// TestKilledWriterLeavesItsFilesOnTheRecord: a file replaced by a writer
// that was killed before it said so, or whose agent was, is removed once
// its ref is gone, while one it never reached, which the owner made, is
// left.
func TestKilledWriterLeavesItsFilesOnTheRecord(t *testing.T) {
	t.Parallel()
	h := newSecretHome(t)
	ref := func(key string, files ...string) {
		var refs []gen.AgentSecretRef
		for _, f := range files {
			refs = append(refs, gen.AgentSecretRef{Source: source("r"+f, "vault", "npm", key, false), File: &f})
		}
		h.refs(refs...)
	}
	ref("token", ".a", ".same")
	h.refresh()
	h.put(".b", "the owner's")
	write := h.seeder.write
	killed := fmt.Errorf("%w: signal: killed", errUnsaid)
	h.seeder.write = func(ctx context.Context, a gen.AgentAccount, home string, dry bool, allow map[string]bool, r io.Reader) (homeseed.Result, error) {
		if _, err := write(ctx, a, home, dry, allow, io.LimitReader(r, 1024+100)); err == nil {
			t.Error("the seed wasn't cut")
		}
		return homeseed.Result{}, killed
	}
	// .a gets its new value, and the writer dies before .same and .b.
	ref("text", ".a", ".same", ".b")
	for range 2 {
		if _, err := h.fetchSecrets(t.Context(), h.p, true); !errors.Is(err, errUnsaid) {
			t.Fatalf("a killed writer = %v", err)
		}
	}
	if h.read(".a") != "machine x password "+secretValue || h.read(".same") != secretValue {
		t.Fatalf(".a = %q, .same = %q", h.read(".a"), h.read(".same"))
	}
	if st := h.owner.secretFilesState(h.p.Account); len(st.Written) != 2 || len(st.Pending) != 3 {
		t.Errorf("state = %+v", st)
	}
	h.seeder.write = write
	h.p.Secrets = nil
	out := h.refresh()
	h.has(out, "removed 2 secret files of refs no longer set", "not removed .b: it changed since Tidepool wrote it")
	if h.read(".a") != "" || h.read(".same") != "" || h.read(".b") != "the owner's" {
		t.Errorf("files = %q %q %q", h.read(".a"), h.read(".same"), h.read(".b"))
	}
	if st := h.owner.secretFilesState(h.p.Account); len(st.owned())+len(st.Mine) != 0 {
		t.Errorf("state after = %+v", st)
	}
	// One that can't be recorded first isn't written.
	name := filepath.Join(h.owner.stateDir, secretFilesName) + ".new"
	if err := os.MkdirAll(filepath.Join(name, "x"), 0o700); err != nil {
		t.Fatal(err)
	}
	ref("token", ".c")
	if _, err := h.fetchSecrets(t.Context(), h.p, true); err == nil || h.read(".c") != "" {
		t.Errorf("an unrecorded write = %v, .c = %q", err, h.read(".c"))
	}
	h.refs(gen.AgentSecretRef{Source: source("mine", "vault", "npm", "token", true), Env: new("MINE")})
	if _, err := h.fetchSecrets(t.Context(), h.p, true); err == nil || !strings.Contains(err.Error(), "recording the secret variables") {
		t.Errorf("an unrecorded variable = %v", err)
	}
}

// secretFiles are the values of the files that could be read.
func (o *ownerSteps) secretFiles(a gen.AgentAccount) []string {
	values, _ := o.heldValues(context.Background(), readSecretsTimeout, a)
	return values
}
