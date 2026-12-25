// Package homeseed holds what seeding a new home needs on both sides
// (PRD §7.9.2.1): the rules for home files (paths, modes and limits),
// the variables their text renders, reading uploaded archives (tar,
// gzip'd tar or zip) within limits, and writing a seed into a home
// without following links, escaping the home or keeping setuid bits.
// It imports nothing of Tidepool's, so the configuration, the control
// server and the agent all use it.
package homeseed

import (
	"errors"
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Limits on home files and archives.
const (
	// MaxFiles is the most home files a template version or a user has.
	MaxFiles = 100
	// MaxFileBytes is the most text one home file holds.
	MaxFileBytes = 64 << 10
	// MaxFilesBytes is the most text a template version's or a user's
	// home files hold in all.
	MaxFilesBytes = 256 << 10
	// MaxPathBytes is the longest path a home file or an archive entry
	// may have, and MaxNameBytes the longest part of one.
	MaxPathBytes = 1024
	MaxNameBytes = 255
	// MaxArchiveBytes is the largest archive a user may upload, and
	// MaxArchivesBytes the most a user's archives hold in all.
	MaxArchiveBytes  = 50 << 20
	MaxArchivesBytes = 200 << 20
	// MaxArchives is the most archives a user may keep.
	MaxArchives = 100
	// MaxArchiveName is the longest name an archive may have.
	MaxArchiveName = 255
	// MaxEntries is the most entries one archive may unpack, and
	// MaxUnpackedBytes the most bytes, so a small archive that unpacks
	// to a huge one (a zip bomb) stops early. Each archive of a seed has
	// its own budget.
	MaxEntries       = 50_000
	MaxUnpackedBytes = 2 << 30
	// MaxSeedEntries and MaxSeedBytes bound a whole seed: a user's
	// MaxArchives archives, each within its own limits, and the home
	// files.
	MaxSeedEntries = (MaxArchives + 1) * MaxEntries
	MaxSeedBytes   = (MaxArchives + 1) * MaxUnpackedBytes
	// MaxInflation bounds what a gzip'd tar may decompress to: this many
	// times its compressed size, plus 1 MiB, so a small archive whose
	// headers claim gigabytes stops early.
	MaxInflation = 100
	// DefaultMode is a home file's mode when it names none.
	DefaultMode fs.FileMode = 0o644
)

// File is a home file (§7.9.2.1): a path relative to the home, its
// mode in octal (DefaultMode when empty), and its content: text that
// may use the variables Render fills, or the name of a secret ref of
// the file's owner (§7.19.2), whose value the agent fetches as it
// writes, so the control server never holds it.
type File struct {
	Path    string `yaml:"path" json:"path"`
	Mode    string `yaml:"mode" json:"mode"`
	Content string `yaml:"content" json:"content"`
	Secret  string `yaml:"secret" json:"secret"`
}

// secretRE is a secret ref's name, as internal/secrets checks it.
var secretRE = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,63}$`)

// CheckPath reports why p isn't a home file's path, or nil: it must be
// clean and relative, without "..", control characters or parts over
// MaxNameBytes, and at most MaxPathBytes.
func CheckPath(p string) error {
	switch {
	case p == "":
		return errors.New("must be set")
	case len(p) > MaxPathBytes:
		return fmt.Errorf("must be at most %d bytes", MaxPathBytes)
	case !utf8.ValidString(p) || strings.ContainsFunc(p, unicode.IsControl):
		return errors.New("must be UTF-8 text without control characters")
	case strings.HasPrefix(p, "/"):
		return errors.New("must be relative to the home, without a leading /")
	case path.Clean(p) != p || p == ".":
		return errors.New("must be a clean path, without ./, // or a trailing /")
	}
	for part := range strings.SplitSeq(p, "/") {
		if part == ".." {
			return errors.New("must stay in the home, without .. parts")
		}
		if len(part) > MaxNameBytes {
			return fmt.Errorf("must have parts of at most %d bytes", MaxNameBytes)
		}
	}
	return nil
}

// modeRE is a mode in octal, with an optional leading 0 or 0o.
var modeRE = regexp.MustCompile(`^(0o?)?[0-7]{1,4}$`)

// ParseMode reads a home file's mode, octal such as 0644 or 600, and
// DefaultMode for "". A mode with setuid, setgid or the sticky bit is
// refused.
func ParseMode(s string) (fs.FileMode, error) {
	if s == "" {
		return DefaultMode, nil
	}
	if !modeRE.MatchString(s) {
		return 0, errors.New("must be an octal mode such as 0644")
	}
	n, _ := strconv.ParseUint(strings.TrimPrefix(strings.TrimPrefix(s, "0o"), "0"), 8, 32)
	if n > 0o777 {
		return 0, errors.New("must be at most 0777, without setuid, setgid or the sticky bit")
	}
	return fs.FileMode(n), nil
}

// FormatMode writes a mode as CheckFiles takes it, such as 0644.
func FormatMode(m fs.FileMode) string { return fmt.Sprintf("%04o", uint32(m.Perm())) }

// Problem is what's wrong with one home file of a list, or, with Index
// -1, with the list.
type Problem struct {
	Index int
	Field string
	Msg   string
}

// CheckFiles lists what's wrong with a list of home files: each path and
// mode, text that isn't UTF-8 or is over MaxFileBytes, a secret that
// isn't a ref's name or comes with text, a path listed twice, and more
// than MaxFiles files or MaxFilesBytes of text in all. Whether a secret
// names a ref its owner has is the caller's to check.
func CheckFiles(files []File) []Problem {
	var out []Problem
	if len(files) > MaxFiles {
		out = append(out, Problem{Index: -1, Msg: fmt.Sprintf("must have at most %d files", MaxFiles)})
	}
	total := 0
	seen := map[string]bool{}
	for i, f := range files {
		for _, p := range CheckFile(f) {
			p.Index = i
			out = append(out, p)
		}
		if seen[f.Path] && f.Path != "" {
			out = append(out, Problem{Index: i, Field: "path", Msg: fmt.Sprintf("%q is listed twice", f.Path)})
		}
		seen[f.Path] = true
		total += len(f.Content)
	}
	if total > MaxFilesBytes {
		out = append(out, Problem{Index: -1, Msg: fmt.Sprintf("must hold at most %d KiB of text in all", MaxFilesBytes>>10)})
	}
	return out
}

// CheckFile lists what's wrong with one home file, with Index 0.
func CheckFile(f File) []Problem {
	var out []Problem
	if err := CheckPath(f.Path); err != nil {
		out = append(out, Problem{Field: "path", Msg: err.Error()})
	}
	if _, err := ParseMode(f.Mode); err != nil {
		out = append(out, Problem{Field: "mode", Msg: err.Error()})
	}
	switch {
	case f.Secret != "" && !secretRE.MatchString(f.Secret):
		out = append(out, Problem{Field: "secret", Msg: "must be a secret ref's name"})
	case f.Secret != "" && f.Content != "":
		out = append(out, Problem{Field: "secret", Msg: "can't be set with content; a file holds text or a secret's value"})
	}
	if !utf8.ValidString(f.Content) || len(f.Content) > MaxFileBytes {
		out = append(out, Problem{Field: "content", Msg: fmt.Sprintf("must be UTF-8 text of at most %d KiB", MaxFileBytes>>10)})
	}
	return out
}

// Vars are the values a home file's text may use (§7.9.2.1); one
// that's empty renders as nothing.
type Vars struct {
	Username     string
	Name         string
	Email        string
	ServerName   string
	ServerRegion string
	TemplateName string
	URL          string
}

// varRE is a variable in a home file's text, with optional spaces
// inside the braces.
var varRE = regexp.MustCompile(`\{\{\s*(user\.username|user\.name|user\.email|server\.name|server\.region|template\.name|tidepool\.url)\s*\}\}`)

// Render fills the variables in text: {{user.username}}, {{user.name}}
// (the display name, or the username when it's empty), {{user.email}},
// {{server.name}}, {{server.region}}, {{template.name}} and
// {{tidepool.url}}. Anything else in braces is left as it is, so files
// with templates of their own keep them.
func Render(text string, v Vars) string {
	name := v.Name
	if name == "" {
		name = v.Username
	}
	values := map[string]string{"user.username": v.Username, "user.name": name, "user.email": v.Email,
		"server.name": v.ServerName, "server.region": v.ServerRegion, "template.name": v.TemplateName, "tidepool.url": v.URL}
	return varRE.ReplaceAllStringFunc(text, func(m string) string {
		return values[varRE.FindStringSubmatch(m)[1]]
	})
}

// CheckArchiveName reports why name isn't an archive's name: it must be
// 1 to MaxArchiveName characters of UTF-8 without control characters or
// slashes.
func CheckArchiveName(name string) error {
	if name == "" || len(name) > MaxArchiveName || !utf8.ValidString(name) ||
		strings.ContainsFunc(name, unicode.IsControl) || strings.ContainsAny(name, `/\`) {
		return fmt.Errorf("must be 1-%d characters without control characters or slashes", MaxArchiveName)
	}
	return nil
}
