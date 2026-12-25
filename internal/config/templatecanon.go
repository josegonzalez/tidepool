package config

import (
	"crypto/sha256"
	"encoding"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"path"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// SetKeys are the template list keys whose order means nothing: a spec
// keeps them sorted, so the same values in another order are the same
// spec. Regions are kept in order, as the first is the default. A host
// profile's approvers (§7.35.2) are one too.
var SetKeys = []string{"warnings", "activity_signals", "agent_load.processes", "home.excludes", "approvers"}

// ScriptKeys are the template's scripts, by dotted key: they can hold
// anything, credentials included, so logs and the audit log get their
// digests, and their line endings are stored as LF.
var ScriptKeys = []string{"setup_script", "home_network.mount_script", "home_network.unmount_script"}

// canonicalSpec rewrites the fields of m, as decoded from JSON, in the
// spelling a spec stores, so equal settings make equal specs: durations
// and sizes as their MarshalText writes them ("120m" is "2h"), the lists
// in SetKeys sorted, and the scripts' line endings as LF. A value
// that doesn't parse is left as it is, for validation to report.
func canonicalSpec(t reflect.Type, m map[string]any, prefix string) {
	fields := specFields(t)
	for k, v := range m {
		f, ok := fields[k]
		if !ok {
			continue
		}
		key := prefix + k
		ft := f.Type
		switch {
		case slices.Contains(ScriptKeys, key):
			if s, ok := v.(string); ok {
				m[k] = strings.ReplaceAll(s, "\r\n", "\n")
			}
		case isText(ft):
			m[k] = canonicalText(ft, v)
		case ft.Kind() == reflect.Struct:
			if sub, ok := v.(map[string]any); ok {
				canonicalSpec(ft, sub, key+".")
			}
		case ft.Kind() == reflect.Slice:
			list, ok := v.([]any)
			if !ok {
				continue
			}
			if isText(ft.Elem()) {
				for i, e := range list {
					list[i] = canonicalText(ft.Elem(), e)
				}
			}
			if slices.Contains(SetKeys, key) {
				sortSet(ft.Elem(), list)
			}
		}
	}
}

// canonicalText returns v, a value of the text type t, as t writes it.
func canonicalText(t reflect.Type, v any) any {
	s, ok := v.(string)
	if !ok {
		return v
	}
	p := reflect.New(t)
	if p.Interface().(encoding.TextUnmarshaler).UnmarshalText([]byte(s)) != nil {
		return v
	}
	m, ok := p.Elem().Interface().(encoding.TextMarshaler)
	if !ok {
		return v
	}
	b, _ := m.MarshalText()
	return string(b)
}

// sortSet sorts a set's values: durations longest first, as warnings are
// read, and text in byte order. Values of the wrong kind go last, in
// their order.
func sortSet(elem reflect.Type, list []any) {
	rank := func(v any) (float64, string, bool) {
		s, ok := v.(string)
		if !ok {
			return 0, "", false
		}
		if elem == reflect.TypeFor[Duration]() {
			d, err := ParseDuration(s)
			if err != nil {
				return 0, s, true
			}
			return -float64(d), "", true
		}
		return 0, s, true
	}
	slices.SortStableFunc(list, func(a, b any) int {
		na, sa, oka := rank(a)
		nb, sb, okb := rank(b)
		switch {
		case oka != okb:
			if oka {
				return -1
			}
			return 1
		case na != nb:
			if na < nb {
				return -1
			}
			return 1
		}
		return strings.Compare(sa, sb)
	})
}

// Redacted returns the spec with its scripts replaced by their sizes
// and SHA-256s, for logs and the configuration's redacted view: a script
// can hold anything, credentials included.
func (s TemplateSpec) Redacted() TemplateSpec {
	m := s.Map()
	if !digestScripts(m) {
		return s
	}
	out, _ := specFromMap(m)
	return out
}

// digestScripts replaces each script m holds (ScriptKeys) with its
// digest, and reports whether there was one.
func digestScripts(m map[string]any) bool {
	found := false
	for _, key := range ScriptKeys {
		parent := m
		head, leaf, nested := strings.Cut(key, ".")
		if nested {
			sub, ok := m[head].(map[string]any)
			if !ok {
				continue
			}
			parent = sub
		} else {
			leaf = head
		}
		if script, ok := parent[leaf].(string); ok {
			parent[leaf] = ScriptDigest(script)
			found = true
		}
	}
	return found
}

// ScriptDigest describes a script without its content: its size in bytes
// and its SHA-256, for the audit log and redacted views.
func ScriptDigest(script string) map[string]any {
	sum := sha256.Sum256([]byte(script))
	return map[string]any{"size": json.Number(strconv.Itoa(len(script))), "sha256": hex.EncodeToString(sum[:])}
}

// AuditMap returns the spec's fields for the audit log, with each
// script as its digest.
func (s TemplateSpec) AuditMap() map[string]any {
	m := s.Map()
	digestScripts(m)
	// Home files are listed by path and mode, with their text's digest.
	if files, ok := m["home_files"].([]any); ok {
		for _, f := range files {
			if fm, ok := f.(map[string]any); ok {
				if c, ok := fm["content"].(string); ok {
					fm["content"] = ScriptDigest(c)
				}
				// The audit log drops keys that read as secrets, and a
				// ref's name is none: it is listed as the file's ref.
				if ref, ok := fm["secret"]; ok {
					fm["ref"] = ref
					delete(fm, "secret")
				}
			}
		}
	}
	// Secret refs hold no values, so they are listed whole, as refs.
	if refs, ok := m["secret_refs"]; ok {
		m["refs"] = refs
		delete(m, "secret_refs")
	}
	return m
}

// Limits on the values of fields an admin can set through the web, which
// reach providers and servers (§7.28).
const (
	MaxListEntries  = 100
	maxListEntryLen = 256
	maxMountPath    = 256
)

var (
	// providerIdentRE is a provider's identifier: an image, a size or a
	// snapshot, such as ghcr.io/acme/go:1.24, s-4vcpu-8gb or snap-0f1e.
	providerIdentRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/@+=-]*$`)
	mountPathRE     = regexp.MustCompile(`^/[A-Za-z0-9._/@+=-]*$`)
)

// providerIdent checks an optional provider identifier.
func (c *checker) providerIdent(key, v string) {
	if v == "" {
		return
	}
	if len(v) > maxTemplateText || !providerIdentRE.MatchString(v) || strings.Contains(v, "..") {
		c.add(key, "must be at most %d letters, digits and . _ : / @ + = -, starting with a letter or digit, without ..", maxTemplateText)
	}
}

// mountPath checks a clean absolute path of safe characters.
func (c *checker) mountPath(key, v string) {
	if len(v) > maxMountPath || !mountPathRE.MatchString(v) || path.Clean(v) != v {
		c.add(key, "must be a clean absolute path of at most %d letters, digits and . _ / @ + = -; got %q", maxMountPath, v)
	}
}

// textList checks a list's length and each entry's.
func (c *checker) textList(key string, list []string) {
	if len(list) > MaxListEntries {
		c.add(key, "must have at most %d entries", MaxListEntries)
	}
	for i, v := range list {
		if v == "" || !plainText(v, maxListEntryLen) {
			c.add(fmt.Sprintf("%s[%d]", key, i), "must be 1-%d characters without control characters", maxListEntryLen)
		}
	}
}

// scriptText reports whether s is UTF-8 without control characters other
// than tab, LF and CR.
func scriptText(s string) bool {
	return utf8.ValidString(s) && !strings.ContainsFunc(s, func(r rune) bool {
		return unicode.IsControl(r) && r != '\t' && r != '\n' && r != '\r'
	})
}
