package audit

import (
	"bytes"
	"encoding/json"
	"sort"
	"strings"
	"unicode"
)

// MaxDetailsBytes caps an entry's details as JSON. Larger details have
// their values shortened, keeping every key; when that isn't enough they
// are replaced by {"truncated": true, "keys": [...]}, with the key names
// of before and after kept as lists.
const MaxDetailsBytes = 8 << 10

// identityKeys stay in a diff even when unchanged, so the entry says which
// object changed.
var identityKeys = map[string]bool{"id": true, "name": true}

// secretWords are words of key names whose values are never recorded,
// matched as whole words of the key.
var secretWords = map[string]bool{
	"password": true, "passwd": true, "passphrase": true, "secret": true, "secrets": true,
	"hash": true, "credential": true, "credentials": true, "cookie": true, "cookies": true,
	"authorization": true, "otp": true,
}

// secretPhrases are runs of words that name a secret together, matched
// within the key's words, or joined anywhere in the key (apikey).
var secretPhrases = []string{"private_key", "api_key", "access_key", "session_id", "client_secret"}

// secretRuns are matched anywhere in the key with its separators removed,
// so userpassword and APIKEY are caught however they are spelled.
var secretRuns = []string{"password", "passwd", "passphrase", "credential", "apikey", "privatekey", "accesskey", "sessionid"}

// keyWords splits a key into lowercase words at underscores, dashes, dots,
// spaces and camelCase boundaries: apiKey, API-Key and api_key are all
// api, key.
func keyWords(key string) []string {
	var words []string
	var cur []rune
	rs := []rune(key)
	flush := func() {
		if len(cur) > 0 {
			words = append(words, strings.ToLower(string(cur)))
			cur = cur[:0]
		}
	}
	for i, c := range rs {
		switch {
		case c == '_' || c == '-' || c == '.' || unicode.IsSpace(c):
			flush()
			continue
		case unicode.IsUpper(c) && i > 0:
			prev := rs[i-1]
			nextLower := i+1 < len(rs) && unicode.IsLower(rs[i+1])
			if unicode.IsLower(prev) || unicode.IsDigit(prev) || (unicode.IsUpper(prev) && nextLower) {
				flush()
			}
		}
		cur = append(cur, c)
	}
	flush()
	return words
}

// Secret reports whether a details key names a secret whose value must
// never be recorded. The key is split into words at separators and
// camelCase boundaries, ignoring case. It is a secret when a word is one
// of the secret words (password, secret, hash, cookie...), when its words
// hold a secret phrase (private key, api key, access key, session id),
// when the key with its separators removed holds one of the secret runs
// (passwordhash, apikey...), or when its last word is token or tokens,
// such as join_token or accessToken. token_id and token_name name a
// token without being one, and are kept.
func Secret(key string) bool {
	words := keyWords(key)
	if len(words) == 0 {
		return false
	}
	for _, w := range words {
		if secretWords[w] {
			return true
		}
	}
	joined := "_" + strings.Join(words, "_") + "_"
	for _, p := range secretPhrases {
		if strings.Contains(joined, "_"+p+"_") {
			return true
		}
	}
	compact := strings.Join(words, "")
	for _, r := range secretRuns {
		if strings.Contains(compact, r) {
			return true
		}
	}
	last := words[len(words)-1]
	return last == "token" || last == "tokens"
}

// normalize turns v into the plain JSON values it marshals to (maps,
// slices, strings, json.Number, bools and nil), so typed maps, slices and
// structs are redacted like any other value. ok is false when v doesn't
// marshal.
func normalize(v any) (any, bool) {
	b, err := marshal(v)
	if err != nil {
		return nil, false
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	var out any
	if d.Decode(&out) != nil {
		return nil, false
	}
	return out, true
}

// marshal is json.Marshal without HTML escaping, so <, > and & are stored
// as themselves.
func marshal(v any) ([]byte, error) {
	var buf bytes.Buffer
	e := json.NewEncoder(&buf)
	e.SetEscapeHTML(false)
	if err := e.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

// Redact returns v as plain JSON values with every map key that names a
// secret dropped, at any depth, whatever v's Go type: typed maps, slices
// and structs are first turned into the JSON values they marshal to. A
// value that doesn't marshal is returned as nil.
func Redact(v any) any {
	n, _ := normalize(v)
	return redact(n)
}

// redact drops secret keys from normalized values.
func redact(v any) any {
	switch t := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, x := range t {
			if !Secret(k) {
				out[k] = redact(x)
			}
		}
		return out
	case []any:
		out := make([]any, len(t))
		for i, x := range t {
			out[i] = redact(x)
		}
		return out
	default:
		return v
	}
}

// Change builds the details of a change: {"before": ..., "after": ...}
// with only the keys whose values differ, plus id and name, and secrets
// dropped. before and after are maps or structs, turned into the JSON
// objects they marshal to. A nil side is left out, so a create has only
// after and a delete only before. It returns nil when both sides are nil.
func Change(before, after any) map[string]any {
	b, _ := Redact(before).(map[string]any)
	a, _ := Redact(after).(map[string]any)
	if b != nil && a != nil {
		nb, na := map[string]any{}, map[string]any{}
		for k, v := range b {
			if identityKeys[k] || !jsonEqual(v, a[k]) {
				nb[k] = v
			}
		}
		for k, v := range a {
			if identityKeys[k] || !jsonEqual(v, b[k]) {
				na[k] = v
			}
		}
		b, a = nb, na
	}
	if b == nil && a == nil {
		return nil
	}
	out := map[string]any{}
	if b != nil {
		out["before"] = b
	}
	if a != nil {
		out["after"] = a
	}
	return out
}

// jsonEqual reports whether x and y are equal as JSON, so 1 and 1.0, or a
// struct and the map it marshals to, compare equal.
func jsonEqual(x, y any) bool {
	nx, ok1 := normalize(x)
	ny, ok2 := normalize(y)
	if !ok1 || !ok2 {
		return false
	}
	bx, _ := marshal(canonical(nx))
	by, _ := marshal(canonical(ny))
	return bytes.Equal(bx, by)
}

// canonical rewrites json.Numbers as float64s, so 1 and 1.0 compare equal.
func canonical(v any) any {
	switch t := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, x := range t {
			out[k] = canonical(x)
		}
		return out
	case []any:
		out := make([]any, len(t))
		for i, x := range t {
			out[i] = canonical(x)
		}
		return out
	case json.Number:
		if f, err := t.Float64(); err == nil {
			return f
		}
		return t.String()
	default:
		return v
	}
}

// valueCaps are the sizes oversized details' values are cut to in turn,
// until the details fit.
var valueCaps = []int{1024, 256, 64, 16}

// encodeDetails returns details as JSON with secrets dropped, "" when
// there are none. Details over MaxDetailsBytes have each value cut, down
// to the changed fields of before and after, and are marked truncated;
// when that still doesn't fit, only the key names are kept.
func encodeDetails(d map[string]any) string {
	if len(d) == 0 {
		return ""
	}
	n, ok := normalize(d)
	if !ok {
		return `{"error":"details not serializable"}`
	}
	clean := redact(n).(map[string]any)
	b, _ := marshal(clean)
	if len(b) <= MaxDetailsBytes {
		return string(b)
	}
	for _, c := range valueCaps {
		short := map[string]any{"truncated": true}
		for k, v := range clean {
			if m, ok := v.(map[string]any); ok && (k == "before" || k == "after") {
				side := make(map[string]any, len(m))
				for sk, sv := range m {
					side[sk] = shorten(sv, c)
				}
				short[k] = side
				continue
			}
			short[k] = shorten(v, c)
		}
		if b, _ := marshal(short); len(b) <= MaxDetailsBytes {
			return string(b)
		}
	}
	lists := map[string]any{"truncated": true, "keys": sortedKeys(clean)}
	for _, side := range []string{"before", "after"} {
		if m, ok := clean[side].(map[string]any); ok {
			lists[side] = sortedKeys(m)
		}
	}
	if b, _ := marshal(lists); len(b) <= MaxDetailsBytes {
		return string(b)
	}
	return `{"truncated":true}`
}

// shorten returns v unchanged when it marshals to at most n bytes, and
// otherwise its text (a string's own, any other value's JSON) cut to n
// bytes with an ellipsis.
func shorten(v any, n int) any {
	if s, ok := v.(string); ok {
		if len(s) <= n {
			return s
		}
		return cut(s, n) + "…"
	}
	b, _ := marshal(v)
	if len(b) <= n {
		return v
	}
	return cut(string(b), n) + "…"
}

// sortedKeys returns m's keys in order.
func sortedKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// cut shortens s to at most n bytes without splitting a UTF-8 sequence.
func cut(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && (s[n]&0xC0) == 0x80 {
		n--
	}
	return s[:n]
}
