package config

import (
	"errors"
	"fmt"
	"path"
	"strconv"
	"strings"
)

// HumanSize is n bytes rounded to one decimal of the largest unit that
// fits (K, M, G or T, powers of 1024), for messages: 1536 is "1.5K".
func HumanSize(n int64) string {
	units := []string{"K", "M", "G", "T"}
	if n < 1<<10 {
		return strconv.FormatInt(n, 10)
	}
	v, i := float64(n)/(1<<10), 0
	for v >= 1<<10 && i < len(units)-1 {
		v /= 1 << 10
		i++
	}
	return strings.TrimSuffix(strconv.FormatFloat(v, 'f', 1, 64), ".0") + units[i]
}

// Exclude patterns (§7.9.5): the template's home.excludes and each
// user's own, which sync pushes and home snapshots leave out.
const (
	// MaxExcludes is the most patterns one list may hold.
	MaxExcludes = 100
	// MaxExcludeLen is the longest pattern, in bytes.
	MaxExcludeLen = 256
)

// CheckExclude checks one exclude pattern: a path relative to the home,
// "~/"-prefixed or not, of path.Match globs, optionally ending in "/"
// for directories only. One containing "/" (other than a trailing one)
// or starting "~/" is anchored at the home; one without matches that
// name anywhere. It can't be absolute, climb out with "..", negate with
// "!", use "**", or name or match the whole home (as "*" does).
func CheckExclude(p string) error {
	switch {
	case p == "":
		return errors.New("is empty")
	case len(p) > MaxExcludeLen:
		return fmt.Errorf("is longer than %d bytes", MaxExcludeLen)
	case !plainText(p, MaxExcludeLen):
		return errors.New("has control characters")
	case strings.HasPrefix(p, "/"):
		return errors.New(`is an absolute path; exclude patterns are relative to the home (use "~/" for its top)`)
	case strings.HasPrefix(p, "!"):
		return errors.New(`starts with "!"; negated patterns aren't supported`)
	case strings.Contains(p, "**"):
		return errors.New(`uses "**"; a pattern without "/" already matches at any depth`)
	}
	rel := strings.TrimSuffix(strings.TrimPrefix(p, "~/"), "/")
	if rel == "" || rel == "~" || rel == "." {
		return errors.New("names the whole home")
	}
	everything := true
	for seg := range strings.SplitSeq(rel, "/") {
		if seg == ".." || seg == "." || seg == "" {
			return errors.New(`has an empty, "." or ".." part`)
		}
		if strings.Trim(seg, "*") != "" {
			everything = false
		}
	}
	if everything {
		return errors.New("matches everything in the home")
	}
	if _, err := path.Match(rel, ""); err != nil {
		return errors.New("isn't a valid glob")
	}
	return nil
}

// CheckExcludes checks a list of exclude patterns, returning a problem
// per bad entry, keyed by its index (-1 for the list's length).
func CheckExcludes(list []string) map[int]string {
	out := map[int]string{}
	if len(list) > MaxExcludes {
		out[-1] = fmt.Sprintf("must have at most %d patterns", MaxExcludes)
	}
	for i, p := range list {
		if err := CheckExclude(p); err != nil {
			out[i] = err.Error()
		}
	}
	return out
}

// excludes checks a list of exclude patterns for the checker.
func (c *checker) excludes(key string, list []string) {
	problems := CheckExcludes(list)
	if problem, ok := problems[-1]; ok {
		c.add(key, "%s", problem)
	}
	for i := range list {
		if problem, ok := problems[i]; ok {
			c.add(fmt.Sprintf("%s[%d]", key, i), "%s; got %q", problem, list[i])
		}
	}
}
