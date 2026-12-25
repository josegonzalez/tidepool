// Package dotfiles keeps each user's dotfiles settings (PRD §7.20.1): a
// dotfiles repository, the command that installs it and a setup script
// of their own, which the agent runs as the user in every new home of
// theirs. It also holds the rules for the repository URLs and branches
// Tidepool clones, the dotfiles' and the one a server is created with.
// Every change is audited, without the script's text.
package dotfiles

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/store"
)

// Limits on what a user may set.
const (
	// MaxRepo is the longest repository URL.
	MaxRepo = 2048
	// MaxCommand is the longest install command.
	MaxCommand = 1 << 10
	// MaxScript is the longest setup script, as a template's.
	MaxScript = 64 << 10
	// MaxBranch is the longest branch name.
	MaxBranch = 255
)

// InstallScripts are the files of a dotfiles repository Tidepool runs
// when the user set no command: the first one there is.
var InstallScripts = []string{"install.sh", "bootstrap.sh", "setup.sh"}

// Dir is the folder in the home a dotfiles repository is cloned into.
const Dir = ".dotfiles"

// InputError is a value the caller sent that isn't valid.
type InputError struct {
	Field string
	Msg   string
}

func (e *InputError) Error() string { return "dotfiles: the " + e.Field + " " + e.Msg }

// Settings are a user's dotfiles settings; the zero value is none.
type Settings struct {
	// Repo is the dotfiles repository's URL.
	Repo string
	// Command installs the repository once it is cloned, run with sh
	// from its folder; "" runs the first of InstallScripts it has.
	Command string
	// Script is the user's own setup script, run after the repository
	// is installed.
	Script string
	// UpdatedAt is when the settings last changed; zero for none.
	UpdatedAt time.Time
}

// Empty reports whether there is nothing to run.
func (s Settings) Empty() bool { return s.Repo == "" && s.Script == "" }

var (
	// scpRE is a repository in git's scp form, user@host:path.
	scpRE = regexp.MustCompile(`^[A-Za-z0-9._-]+@[A-Za-z0-9][A-Za-z0-9.-]*:[A-Za-z0-9._~/-]+$`)
	// nameRE is a repository's name, which names its folder.
	nameRE = regexp.MustCompile(`^[A-Za-z0-9._-]{1,100}$`)
	// branchRE is a branch's name.
	branchRE = regexp.MustCompile(`^[A-Za-z0-9._/+@#-]+$`)
)

// repoProblem is why the folder name of a repository can't be used, or
// "".
const repoForms = "must be an https:// or ssh:// URL, or git@host:path, that ends with the repository's name"

// RepoProblem says why git can't be given the repository URL, or "".
// Tidepool clones https and ssh URLs and git's scp form only, so a URL
// never names a local path or a helper to run, and never holds a
// credential, since it is stored, shown and audited: an https URL has
// no user part at all, and an ssh one a user without a password.
func RepoProblem(repo string) string {
	if len(repo) > MaxRepo {
		return fmt.Sprintf("must be at most %d bytes", MaxRepo)
	}
	if !utf8.ValidString(repo) || strings.ContainsFunc(repo, func(r rune) bool { return unicode.IsControl(r) || unicode.IsSpace(r) }) {
		return "must have no spaces or control characters"
	}
	if strings.HasPrefix(repo, "-") {
		return repoForms
	}
	if scpRE.MatchString(repo) {
		_, path, _ := strings.Cut(repo, ":")
		if strings.HasPrefix(path, "-") || RepoName(repo) == "" {
			return repoForms
		}
		return ""
	}
	u, err := url.Parse(repo)
	if err != nil || (u.Scheme != "https" && u.Scheme != "ssh") || u.Hostname() == "" || u.Opaque != "" {
		return repoForms
	}
	// An https URL names no user: what stands there is a credential,
	// a token as often as a name. An ssh URL keeps its user.
	if u.Scheme == "https" && u.User != nil {
		return "must not hold a user name, token or password; use a secret ref for the credential"
	}
	if _, has := u.User.Password(); has {
		return "must not hold a password; use a secret ref for the credential"
	}
	// Neither is ever read as an option of ssh's.
	if strings.HasPrefix(u.Hostname(), "-") || strings.HasPrefix(u.User.Username(), "-") {
		return repoForms
	}
	if u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return "must have no query or fragment"
	}
	if RepoName(repo) == "" {
		return repoForms
	}
	return ""
}

// RepoName is the name of the folder a repository is cloned into: the
// last part of its path without ".git", or "" when that isn't a name. A
// name that starts with a dot isn't one, so a clone never lands on a
// hidden folder such as ~/.ssh.
func RepoName(repo string) string {
	path := repo
	if scpRE.MatchString(repo) {
		_, path, _ = strings.Cut(repo, ":")
	} else if u, err := url.Parse(repo); err == nil {
		path = u.Path
	}
	path = strings.TrimRight(path, "/")
	name := strings.TrimSuffix(path[strings.LastIndexByte(path, '/')+1:], ".git")
	if !nameRE.MatchString(name) || strings.HasPrefix(name, ".") || strings.HasPrefix(name, "-") {
		return ""
	}
	return name
}

// SameRepo reports whether two repository URLs name one repository:
// the same host, without its case, and the same path, without a
// trailing ".git" or slash. The scheme, the user and the port aren't
// compared, so the https and ssh forms of a repository are the same
// one. A URL that names none is the same as nothing.
func SameRepo(a, b string) bool {
	ah, ap := repoPlace(a)
	bh, bp := repoPlace(b)
	return ah != "" && ap != "" && ah == bh && ap == bp
}

// repoPlace is the host and path a repository URL names.
func repoPlace(repo string) (host, path string) {
	repo = strings.TrimSpace(repo)
	if scpRE.MatchString(repo) {
		host, path, _ = strings.Cut(repo, ":")
		host = host[strings.LastIndexByte(host, '@')+1:]
	} else if u, err := url.Parse(repo); err == nil {
		host, path = u.Hostname(), u.Path
	}
	path = strings.TrimSuffix(strings.Trim(path, "/"), ".git")
	return strings.ToLower(host), strings.TrimRight(path, "/")
}

// BranchProblem says why git can't be given the branch name, or "".
func BranchProblem(branch string) string {
	switch {
	case len(branch) > MaxBranch:
		return fmt.Sprintf("must be at most %d bytes", MaxBranch)
	case !branchRE.MatchString(branch), strings.HasPrefix(branch, "-"), strings.HasPrefix(branch, "/"), strings.HasSuffix(branch, "/"),
		strings.Contains(branch, ".."), strings.Contains(branch, "//"), strings.Contains(branch, "@{"), strings.HasSuffix(branch, ".lock"),
		strings.HasSuffix(branch, "."):
		return "must be a branch or tag name of letters, digits and . _ / + @ # -, not starting with - and without .."
	}
	return ""
}

// scriptText reports whether s is UTF-8 text without control characters
// other than tab and, when lines is set, newlines. A carriage return is
// refused: sh reads it as part of the line's last word.
func scriptText(s string, lines bool) bool {
	return utf8.ValidString(s) && !strings.ContainsFunc(s, func(r rune) bool {
		if lines && r == '\n' {
			return false
		}
		return unicode.IsControl(r) && r != '\t'
	})
}

// Check validates settings, as an *InputError.
func Check(s Settings) error {
	if s.Repo != "" {
		if p := RepoProblem(s.Repo); p != "" {
			return &InputError{Field: "repo", Msg: p}
		}
	}
	if s.Command != "" {
		if s.Repo == "" {
			return &InputError{Field: "command", Msg: "needs a repo: it installs the dotfiles repository"}
		}
		if len(s.Command) > MaxCommand || !scriptText(s.Command, false) || strings.TrimSpace(s.Command) != s.Command {
			return &InputError{Field: "command", Msg: "must be one line of at most 1 KiB, without control characters or surrounding spaces"}
		}
	}
	if len(s.Script) > MaxScript || !scriptText(s.Script, true) {
		return &InputError{Field: "script", Msg: "must be UTF-8 text of at most 64 KiB, without control characters other than tab and newlines (no carriage returns)"}
	}
	return nil
}

// Options configures a Service.
type Options struct {
	Store    *store.Store
	Recorder *audit.Recorder
	// Clock is the system clock by default.
	Clock clock.Clock
}

// Service keeps users' dotfiles settings.
type Service struct {
	st    *store.Store
	rec   *audit.Recorder
	clock clock.Clock
}

// New returns a Service.
func New(o Options) *Service {
	s := &Service{st: o.Store, rec: o.Recorder, clock: o.Clock}
	if s.clock == nil {
		s.clock = clock.New()
	}
	return s
}

type rowQuerier interface {
	QueryRowContext(ctx context.Context, q string, args ...any) *sql.Row
}

func get(ctx context.Context, q rowQuerier, userID string) (Settings, error) {
	var s Settings
	err := q.QueryRowContext(ctx, `SELECT repo, command, script, updated_at FROM user_dotfiles WHERE user_id = ?`, userID).
		Scan(&s.Repo, &s.Command, &s.Script, &s.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return Settings{}, nil
	}
	if err != nil {
		return Settings{}, fmt.Errorf("dotfiles: reading a user's settings: %w", err)
	}
	return s, nil
}

// Get returns the user's settings, the zero value when they have none.
func (s *Service) Get(ctx context.Context, userID string) (Settings, error) {
	return get(ctx, s.st.ReadDB(), userID)
}

// view is settings as audit entries compare them: the script by its
// size and hash, never its text.
func view(s Settings) map[string]any {
	v := map[string]any{"repo": s.Repo, "command": s.Command, "script_bytes": len(s.Script)}
	if s.Script != "" {
		sum := sha256.Sum256([]byte(s.Script))
		v["script_sha256"] = hex.EncodeToString(sum[:])
	}
	return v
}

// Set replaces the user's settings; empty settings remove them. Audited
// as dotfiles.update; a change that changes nothing writes nothing.
func (s *Service) Set(ctx context.Context, userID string, in Settings) (Settings, error) {
	if err := Check(in); err != nil {
		return Settings{}, err
	}
	out := in
	err := s.st.Tx(ctx, func(tx *sql.Tx) error {
		before, err := get(ctx, tx, userID)
		if err != nil {
			return err
		}
		if before.Repo == in.Repo && before.Command == in.Command && before.Script == in.Script {
			out = before
			audit.Skip(ctx)
			return nil
		}
		out.UpdatedAt = s.clock.Now().UTC()
		if in.Empty() {
			out.UpdatedAt = time.Time{}
			if _, err := tx.ExecContext(ctx, `DELETE FROM user_dotfiles WHERE user_id = ?`, userID); err != nil {
				return fmt.Errorf("dotfiles: removing a user's settings: %w", err)
			}
		} else if _, err := tx.ExecContext(ctx, `INSERT INTO user_dotfiles (user_id, repo, command, script, updated_at) VALUES (?, ?, ?, ?, ?)
			ON CONFLICT (user_id) DO UPDATE SET repo = excluded.repo, command = excluded.command, script = excluded.script,
			updated_at = excluded.updated_at`, userID, in.Repo, in.Command, in.Script, out.UpdatedAt); err != nil {
			return fmt.Errorf("dotfiles: writing a user's settings: %w", err)
		}
		return s.rec.RecordTx(ctx, tx, audit.Entry{Action: "dotfiles.update", Target: audit.Target{Type: "user", ID: userID},
			Before: view(before), After: view(out)})
	})
	if err != nil {
		return Settings{}, err
	}
	return out, nil
}

// DeleteUserTx removes the user's settings, as offboarding does, and
// reports whether they had any.
func DeleteUserTx(ctx context.Context, tx *sql.Tx, userID string) (bool, error) {
	res, err := tx.ExecContext(ctx, `DELETE FROM user_dotfiles WHERE user_id = ?`, userID)
	if err != nil {
		return false, fmt.Errorf("dotfiles: deleting a user's settings: %w", err)
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}
