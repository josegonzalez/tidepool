package query

import (
	"fmt"
	"strings"
	"unicode"
)

// Full-text fields and free text compile to an SQLite FTS5 MATCH
// expression, passed as the one argument of the SQL the schema gives
// them (PRD §7.30.1). Every value is quoted as an FTS5 phrase, so the
// index's tokenizer splits it as it split the text and nothing in it is
// FTS5 syntax; a trailing * makes it a prefix phrase. Other wildcards
// have no FTS5 form and are refused. A prefix's last word needs
// MinPrefix characters, which the index's prefix tables answer at once,
// and a query holds at most MaxPrefixes of them, since each one reads
// every word it could start (PRD §7.30.1).

// Limits on prefix searches.
const (
	MinPrefix   = 2
	MaxPrefixes = 8
)

// fullText compiles a free-text leaf, or one on a FullText field, to
// sqlTmpl with the FTS5 expression as its argument. match is the FTS5
// column filter, such as output or {output commands}.
func (c *compiler) fullText(l Leaf, sqlTmpl, match string) (string, error) {
	expr, prefix, err := matchExpr(l, match)
	if err != nil {
		return "", err
	}
	if prefix {
		if c.prefixes++; c.prefixes > MaxPrefixes {
			return "", &ParseError{Col: l.Col, Msg: fmt.Sprintf("a search takes at most %d words ending in *", MaxPrefixes)}
		}
	}
	c.arg(expr)
	return sqlTmpl, nil
}

// matchExpr is the FTS5 expression of a leaf, and whether it is a
// prefix search.
func matchExpr(l Leaf, match string) (string, bool, error) {
	var phrase, prefix string
	switch l.Op {
	case OpText, OpEq:
		phrase = Phrase(l.Value)
	case OpPrefix:
		prefix = l.Value
	case OpTextLike, OpLike:
		p := l.Value
		if l.Op == OpTextLike {
			// Free text with wildcards is wrapped in % for a contains
			// match; a word is matched whole here.
			p = strings.TrimPrefix(strings.TrimSuffix(p, "%"), "%")
		}
		var ok bool
		if prefix, ok = likePrefix(p); !ok {
			return "", false, &ParseError{Col: l.Col, Msg: "text search takes words and phrases, with * only at the end of a word"}
		}
	case OpIn:
		parts := make([]string, len(l.Values))
		for i, v := range l.Values {
			parts[i] = Phrase(v.Text)
		}
		phrase = "(" + strings.Join(parts, " OR ") + ")"
	default:
		return "", false, &ParseError{Col: l.Col, Msg: fmt.Sprintf("%s is a text search field; it takes words and phrases", l.Field)}
	}
	isPrefix := phrase == ""
	if isPrefix {
		if strings.Trim(prefix, " ") == "" {
			return "", false, &ParseError{Col: l.Col, Msg: "text search needs a word"}
		}
		if lastWord(prefix) < MinPrefix {
			return "", false, &ParseError{Col: l.Col, Msg: fmt.Sprintf("a word ending in * needs at least %d letters or digits before the *", MinPrefix)}
		}
		phrase = Phrase(prefix) + " *"
	}
	if strings.Trim(phrase, `"* `) == "" {
		return "", false, &ParseError{Col: l.Col, Msg: "text search needs a word"}
	}
	if match == "" {
		return phrase, isPrefix, nil
	}
	return match + " : " + phrase, isPrefix, nil
}

// lastWord is how many letters and digits end s, the word a prefix
// phrase's * applies to.
func lastWord(s string) int {
	r := []rune(s)
	n := 0
	for i := len(r) - 1; i >= 0 && (unicode.IsLetter(r[i]) || unicode.IsNumber(r[i])); i-- {
		n++
	}
	return n
}

// Phrase quotes s as an FTS5 phrase.
func Phrase(s string) string {
	return `"` + strings.ReplaceAll(s, `"`, `""`) + `"`
}

// likePrefix reads a LIKE pattern that is literal text then one trailing
// %, returning the text.
func likePrefix(p string) (string, bool) {
	var sb strings.Builder
	for i := 0; i < len(p); i++ {
		switch c := p[i]; {
		case c == '\\' && i+1 < len(p):
			i++
			sb.WriteByte(p[i])
		case c == '%':
			if i != len(p)-1 {
				return "", false
			}
			return sb.String(), true
		case c == '_':
			return "", false
		default:
			sb.WriteByte(c)
		}
	}
	return "", false
}

// Highlights returns an FTS5 expression that matches any of the
// full-text leaves of n that aren't negated, for picking and
// highlighting snippets, or "" when it has none. Leaves that don't
// compile are skipped; Compile reports them.
func (s Schema) Highlights(n Node) string {
	var parts []string
	var walk func(n Node, neg bool)
	walk = func(n Node, neg bool) {
		switch x := n.(type) {
		case Group:
			for _, ch := range x.Children {
				walk(ch, neg != x.Not)
			}
		case Leaf:
			if neg {
				return
			}
			match, ok := "", false
			switch {
			case x.Op == OpText || x.Op == OpTextLike:
				match, ok = s.FreeMatchColumns, s.FreeMatch != ""
			case x.Path == "":
				f, has := s.Fields[x.Field]
				match, ok = f.Match, has && f.Kind == FullText
			}
			if !ok {
				return
			}
			if e, _, err := matchExpr(x, match); err == nil {
				parts = append(parts, e)
			}
		}
	}
	if n != nil {
		walk(n, false)
	}
	return strings.Join(parts, " OR ")
}
