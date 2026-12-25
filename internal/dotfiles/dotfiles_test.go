package dotfiles_test

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/dotfiles"
	"github.com/josegonzalez/tidepool/internal/store"
	"github.com/josegonzalez/tidepool/internal/store/storetest"
)

var start = time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)

func TestRepoProblem(t *testing.T) {
	t.Parallel()
	good := map[string]string{
		"https://github.com/ana/dotfiles.git":             "dotfiles",
		"https://github.com/ana/dotfiles":                 "dotfiles",
		"https://github.com/ana/dotfiles/":                "dotfiles",
		"https://git.example.com:8443/x/github":           "github",
		"ssh://git@git.example.com:2222/ana/api.git":      "api",
		"git@github.com:ana/my-dot_files.v2.git":          "my-dot_files.v2",
		"git@github.com:dotfiles.git":                     "dotfiles",
		"deploy@host.example:~/repos/work":                "work",
		"https://example.com/" + strings.Repeat("a", 100): strings.Repeat("a", 100),
	}
	for u, name := range good {
		if p := dotfiles.RepoProblem(u); p != "" {
			t.Errorf("RepoProblem(%q) = %q", u, p)
		}
		if got := dotfiles.RepoName(u); got != name {
			t.Errorf("RepoName(%q) = %q, want %q", u, got, name)
		}
	}
	bad := []string{
		"", "dotfiles", "/srv/git/dotfiles", "file:///srv/git/dotfiles", "http://example.com/x.git", "git://example.com/x.git",
		"ext::sh -c id", "ext::sh", "--upload-pack=id", "-oProxyCommand=id@host:x", "https://ana:hunter2@example.com/x.git",
		"https://example.com/x.git?a=b", "https://example.com/x.git?", "https://example.com/x.git#frag", "https://example.com/",
		"https://example.com", "https:///x.git", "https://example.com/..", "https://example.com/.", "https://example.com/-x",
		"https://example.com/a b", "https://example.com/a\x00b", "https://example.com/a\tb", "git@host:-x", "git@host:a/..",
		"ssh://git:pw@host/x.git", "https:example.com/x", "https://example.com/" + strings.Repeat("a", 101), "https://%zz/x",
		"https://example.com/" + strings.Repeat("a/", 1100) + "x", "https://example.com/x\xff",
		// No user part on https, whatever it is, and none that ssh reads
		// as an option.
		"https://ana@example.com/x.git", "https://ghp_token@example.com/x.git", "https://@example.com/x.git",
		"ssh://-oProxyCommand=id@host/x.git", "ssh://git@-host/x.git", "https://-host/x.git",
		// Never a hidden folder.
		"https://example.com/x/.github", "https://example.com/x/.ssh", "git@host:.config", "https://example.com/.git",
	}
	for _, u := range bad {
		if p := dotfiles.RepoProblem(u); p == "" {
			t.Errorf("RepoProblem(%q) = no problem", u)
		}
	}
}

func TestBranchProblem(t *testing.T) {
	t.Parallel()
	for _, b := range []string{"main", "feat/69-dotfiles", "v1.2.3", "release+1", "user@work", "fix#12"} {
		if p := dotfiles.BranchProblem(b); p != "" {
			t.Errorf("BranchProblem(%q) = %q", b, p)
		}
	}
	for _, b := range []string{"", "-main", "--upload-pack=id", "a..b", "/a", "a/", "a//b", "a b", "a@{1}", "a.lock", "a.", "a~1", "a:b",
		strings.Repeat("a", 256)} {
		if p := dotfiles.BranchProblem(b); p == "" {
			t.Errorf("BranchProblem(%q) = no problem", b)
		}
	}
}

func TestCheck(t *testing.T) {
	t.Parallel()
	repo := "https://example.com/ana/dotfiles.git"
	for _, s := range []dotfiles.Settings{{}, {Repo: repo}, {Repo: repo, Command: "make install\tall"}, {Script: "#!/bin/sh\necho hi\n\tdone\n"},
		{Repo: repo, Command: "./i", Script: strings.Repeat("a", dotfiles.MaxScript)}} {
		if err := dotfiles.Check(s); err != nil {
			t.Errorf("Check(%+v) = %v", s, err)
		}
	}
	for field, s := range map[string]dotfiles.Settings{
		"repo":    {Repo: "file:///x"},
		"command": {Command: "make"},
		"script":  {Script: strings.Repeat("a", dotfiles.MaxScript+1)},
	} {
		err := dotfiles.Check(s)
		ie, ok := errors.AsType[*dotfiles.InputError](err)
		if !ok || ie.Field != field || !strings.Contains(err.Error(), "the "+field) {
			t.Errorf("Check(%s) = %v", field, err)
		}
	}
	for _, s := range []dotfiles.Settings{{Repo: repo, Command: "a\nb"}, {Repo: repo, Command: " a"}, {Repo: repo, Command: "a\x1b"},
		{Repo: repo, Command: strings.Repeat("a", dotfiles.MaxCommand+1)}, {Script: "a\x00"}, {Script: "a\xff"},
		{Script: "#!/bin/sh\r\necho hi\n"}, {Script: "a\rb"}} {
		if err := dotfiles.Check(s); err == nil {
			t.Errorf("Check(%q, %q) = nil", s.Command, s.Script)
		}
	}
}

type env struct {
	st    *store.Store
	clock *clock.Fake
	svc   *dotfiles.Service
	ctx   context.Context
}

func newEnv(t *testing.T) *env {
	t.Helper()
	e := &env{st: storetest.New(t), clock: clock.NewFake(start)}
	rec := audit.New(audit.Options{Store: e.st, Clock: e.clock})
	e.svc = dotfiles.New(dotfiles.Options{Store: e.st, Recorder: rec, Clock: e.clock})
	e.ctx = audit.WithActor(t.Context(), audit.Actor{Kind: audit.KindUser, ID: "u1", Name: "ana"})
	return e
}

// audited returns the audit entries' actions with their before and
// after.
func (e *env) audited(t *testing.T) []string {
	t.Helper()
	rows, err := e.st.ReadDB().QueryContext(t.Context(), `SELECT action, coalesce(details, '') FROM audit_events ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var a, d string
		if err := rows.Scan(&a, &d); err != nil {
			t.Fatal(err)
		}
		out = append(out, a+" "+d)
	}
	return out
}

func TestSetAndGet(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	if got, err := e.svc.Get(e.ctx, "u1"); err != nil || got != (dotfiles.Settings{}) {
		t.Fatalf("Get of none = %+v, %v", got, err)
	}
	in := dotfiles.Settings{Repo: "git@github.com:ana/dotfiles.git", Command: "./install", Script: "echo script-text\n"}
	got, err := e.svc.Set(e.ctx, "u1", in)
	if err != nil {
		t.Fatal(err)
	}
	in.UpdatedAt = start
	if got != in {
		t.Errorf("Set = %+v", got)
	}
	if got, err := e.svc.Get(e.ctx, "u1"); err != nil || !got.UpdatedAt.Equal(start) || got.Repo != in.Repo || got.Script != in.Script {
		t.Errorf("Get = %+v, %v", got, err)
	}
	// The same settings again write nothing.
	e.clock.Advance(time.Hour)
	if got, err := e.svc.Set(e.ctx, "u1", dotfiles.Settings{Repo: in.Repo, Command: in.Command, Script: in.Script}); err != nil ||
		!got.UpdatedAt.Equal(start) {
		t.Errorf("Set again = %+v, %v", got, err)
	}
	// A change replaces them; another user has none.
	if got, err := e.svc.Set(e.ctx, "u1", dotfiles.Settings{Script: "echo two\n"}); err != nil || got.Repo != "" ||
		!got.UpdatedAt.Equal(start.Add(time.Hour)) {
		t.Errorf("Set changed = %+v, %v", got, err)
	}
	if got, _ := e.svc.Get(e.ctx, "u2"); !got.Empty() {
		t.Errorf("another user's = %+v", got)
	}
	// Empty settings remove the row.
	if got, err := e.svc.Set(e.ctx, "u1", dotfiles.Settings{}); err != nil || !got.Empty() || !got.UpdatedAt.IsZero() {
		t.Errorf("Set empty = %+v, %v", got, err)
	}
	var n int
	if err := e.st.ReadDB().QueryRow(`SELECT count(*) FROM user_dotfiles`).Scan(&n); err != nil || n != 0 {
		t.Errorf("rows = %d, %v", n, err)
	}
	if _, err := e.svc.Set(e.ctx, "u1", dotfiles.Settings{Repo: "nope"}); err == nil {
		t.Error("Set took a bad repo")
	}
	log := e.audited(t)
	if len(log) != 3 {
		t.Fatalf("audit = %q", log)
	}
	for _, l := range log {
		if !strings.HasPrefix(l, "dotfiles.update ") || strings.Contains(l, "script-text") || strings.Contains(l, "echo two") {
			t.Errorf("audit entry %q", l)
		}
	}
	if !strings.Contains(log[0], `"script_sha256"`) || !strings.Contains(log[0], `"script_bytes":17`) ||
		!strings.Contains(log[0], "git@github.com:ana/dotfiles.git") {
		t.Errorf("first entry = %q", log[0])
	}
}

func TestDeleteUserTx(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	if _, err := e.svc.Set(e.ctx, "u1", dotfiles.Settings{Script: "true\n"}); err != nil {
		t.Fatal(err)
	}
	del := func(user string) (had bool) {
		t.Helper()
		if err := e.st.Tx(e.ctx, func(tx *sql.Tx) error {
			var err error
			had, err = dotfiles.DeleteUserTx(e.ctx, tx, user)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return had
	}
	if !del("u1") || del("u1") || del("u2") {
		t.Error("DeleteUserTx reported the wrong rows")
	}
	if got, _ := e.svc.Get(e.ctx, "u1"); !got.Empty() {
		t.Errorf("after delete = %+v", got)
	}
}

// TestStoreFaults: what the store fails is an error.
func TestStoreFaults(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	if _, err := e.st.DB().Exec(`INSERT INTO user_dotfiles (user_id, repo, updated_at) VALUES ('u9', 'x', 'garbage')`); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Get(e.ctx, "u9"); err == nil {
		t.Error("Get read a row that can't be read")
	}
	if _, err := e.svc.Set(e.ctx, "u9", dotfiles.Settings{Script: "true\n"}); err == nil {
		t.Error("Set read a row that can't be read")
	}
	// Writes the store refuses.
	if _, err := e.st.DB().Exec(`CREATE TRIGGER no_write BEFORE INSERT ON user_dotfiles BEGIN SELECT RAISE(ABORT, 'no'); END;
		CREATE TRIGGER no_delete BEFORE DELETE ON user_dotfiles BEGIN SELECT RAISE(ABORT, 'no'); END`); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Set(e.ctx, "u1", dotfiles.Settings{Script: "true\n"}); err == nil {
		t.Error("Set wrote past a refused insert")
	}
	if _, err := e.st.DB().Exec(`DROP TRIGGER no_write`); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Set(e.ctx, "u1", dotfiles.Settings{Script: "true\n"}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Set(e.ctx, "u1", dotfiles.Settings{}); err == nil {
		t.Error("Set removed past a refused delete")
	}
	err := e.st.Tx(e.ctx, func(tx *sql.Tx) error {
		_, err := dotfiles.DeleteUserTx(e.ctx, tx, "u1")
		return err
	})
	if err == nil {
		t.Error("DeleteUserTx deleted past a refused delete")
	}
	// A service without a clock uses the system's.
	if dotfiles.New(dotfiles.Options{Store: e.st}) == nil {
		t.Error("New returned nil")
	}
}

func TestSameRepo(t *testing.T) {
	t.Parallel()
	same := [][2]string{
		{"https://github.com/ada/dotfiles.git", "https://github.com/ada/dotfiles"},
		{"https://github.com/ada/dotfiles.git", "git@github.com:ada/dotfiles.git"},
		{"ssh://git@GitHub.com:22/ada/dotfiles/", "https://github.com/ada/dotfiles"},
		{"git@example.com:/srv/git/dots.git", "ssh://example.com/srv/git/dots"},
		{" https://example.com/x/y.git\n", "https://example.com/x/y"},
	}
	for _, p := range same {
		if !dotfiles.SameRepo(p[0], p[1]) || !dotfiles.SameRepo(p[1], p[0]) {
			t.Errorf("%q and %q aren't the same", p[0], p[1])
		}
	}
	differ := [][2]string{
		{"https://github.com/ada/dotfiles", "https://github.com/bob/dotfiles"},
		{"https://github.com/ada/dotfiles", "https://gitlab.com/ada/dotfiles"},
		{"https://github.com/ada/dotfiles", "https://github.com/ada/Dotfiles"},
		{"https://github.com/ada/dotfiles", "https://github.com/ada/dotfiles.git.git"},
		{"", ""}, {"https://github.com/", "https://github.com/"}, {"/srv/git/dots", "/srv/git/dots"},
		{"https://exa mple.com/%zz", "https://exa mple.com/%zz"},
	}
	for _, p := range differ {
		if dotfiles.SameRepo(p[0], p[1]) {
			t.Errorf("%q and %q are the same", p[0], p[1])
		}
	}
}
