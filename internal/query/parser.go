// Package query parses Tidepool's search language, a port of Logpond's
// Datadog-style search bar (Logpond PRD §7.3.2), and compiles it to a
// parameterized SQL WHERE clause for a table described by a Schema. The
// audit log is its first user (PRD §7.27).
//
// # Syntax
//
//	field:value          the field equals value (case-insensitive for text)
//	field:"two words"    a quoted value; \" and \\ are a quote and a backslash
//	field:user.*         the field starts with user.
//	field:*admin?        * matches any run of characters, ? any one;
//	                     \*, \? and \\ are literal
//	field:*              the field is set
//	field:(a OR b, c)    the field is one of the values
//	field:>400           also >=, < and <= (number fields and @ paths)
//	field:[400 TO 499]   an inclusive range; {a TO b} is exclusive, * is open
//	@path.to.key:value   a key in the table's JSON column; @path alone: is set
//	word "a phrase"      free text, matched anywhere in the free-text columns
//	a b, a AND b         both
//	a OR b               either
//	NOT a, -a            not a
//	( ... )              grouping
//
// AND binds tighter than OR, and the keywords are case-insensitive. An @
// starts a key path only at the start of a term, so vera@example.com is
// one value. A bare value on an @ path that is a plain decimal number
// compares as a number; a quoted one is always text. A negation also
// matches rows that lack the field. Unlike Logpond, a value wildcard
// other than a trailing * matches the whole value as a pattern rather
// than a substring with the wildcards dropped. A query is at most
// MaxQueryBytes long, holds at most MaxLeaves comparisons and nests at
// most MaxDepth deep.
// Errors are *ParseError values with the 1-based byte column of the
// problem.
package query

import (
	"fmt"
	"strings"
)

// Limits.
const (
	// MaxQueryBytes is the longest query Parse accepts.
	MaxQueryBytes = 2 << 10
	// MaxDepth is how deeply groups and negations may nest.
	MaxDepth = 32
	// MaxLeaves is how many comparisons a query may hold, so a long query
	// gets a clear error rather than reaching SQLite's expression limits.
	MaxLeaves = 200
)

// ParseError is a query that doesn't parse or compile. Col is the 1-based
// byte column where the problem was found; Msg is safe to show the user.
type ParseError struct {
	Col int
	Msg string
}

func (e *ParseError) Error() string { return fmt.Sprintf("column %d: %s", e.Col, e.Msg) }

// Op is a leaf's comparison.
type Op string

// The comparisons.
const (
	// OpEq: the field equals Value.
	OpEq Op = "eq"
	// OpExists: the field is set (not null or empty).
	OpExists Op = "exists"
	// OpPrefix: the field starts with Value.
	OpPrefix Op = "prefix"
	// OpLike: the field matches Value, a SQL LIKE pattern with \ as its
	// escape character.
	OpLike Op = "like"
	// OpIn: the field equals one of Values.
	OpIn Op = "in"
	// OpGt, OpGte, OpLt and OpLte compare the field with Value.
	OpGt  Op = "gt"
	OpGte Op = "gte"
	OpLt  Op = "lt"
	OpLte Op = "lte"
	// OpText: free text; some free-text column contains Value.
	OpText Op = "text"
	// OpTextLike: free text with wildcards; some free-text column
	// matches Value, a LIKE pattern.
	OpTextLike Op = "text_like"
)

// Node is a Group or a Leaf.
type Node interface{ isNode() }

// Group joins its children with AND, or OR when Or is set, and negates
// the result when Not is set.
type Group struct {
	Or       bool
	Not      bool
	Children []Node
}

// Leaf is one comparison.
type Leaf struct {
	// Field is the field name, or "" for free text and @ paths.
	Field string
	// Path is the key path of an @ leaf, such as after.role.
	Path string
	Op   Op
	// Value is the compared value, escapes resolved, or a LIKE pattern
	// for OpLike and OpTextLike.
	Value string
	// Quoted is set when Value was a quoted string, which is always text,
	// never a number.
	Quoted bool
	// Values are OpIn's values.
	Values []Value
	// Col is the column the leaf starts at, for errors.
	Col int
}

// Value is one value of a list.
type Value struct {
	Text   string
	Quoted bool
}

func (Group) isNode() {}
func (Leaf) isNode()  {}

// Parse parses q. It returns nil for an empty or blank query.
func Parse(q string) (Node, error) {
	if len(q) > MaxQueryBytes {
		return nil, &ParseError{Col: MaxQueryBytes + 1, Msg: fmt.Sprintf("the query is longer than %d bytes", MaxQueryBytes)}
	}
	toks, err := tokenize(q)
	if err != nil {
		return nil, err
	}
	p := &parser{toks: toks}
	if p.peek().kind == tkEOF {
		return nil, nil
	}
	n, err := p.disjunction(0)
	if err != nil {
		return nil, err
	}
	if t := p.peek(); t.kind != tkEOF {
		return nil, &ParseError{Col: t.col, Msg: "unexpected " + t.describe()}
	}
	if l, ok := leafAt(n, MaxLeaves); ok {
		return nil, &ParseError{Col: l.Col, Msg: fmt.Sprintf("the query has more than %d comparisons", MaxLeaves)}
	}
	return n, nil
}

type parser struct {
	toks []token
	pos  int
}

func (p *parser) peek() token { return p.toks[p.pos] }

func (p *parser) peekAt(offset int) token {
	return p.toks[min(p.pos+offset, len(p.toks)-1)]
}

func (p *parser) advance() token {
	t := p.toks[p.pos]
	p.pos++
	return t
}

func (p *parser) keyword(word string) bool {
	t := p.peek()
	return t.kind == tkIdent && strings.EqualFold(t.text, word)
}

// startsFactor reports whether the next token can begin a factor, for an
// implicit AND.
func (p *parser) startsFactor() bool {
	switch t := p.peek(); t.kind {
	case tkIdent:
		return !p.keyword("OR") && !p.keyword("AND") && !p.keyword("TO")
	case tkLParen, tkString, tkAt:
		return true
	}
	return false
}

func tooDeep(col int) error {
	return &ParseError{Col: col, Msg: fmt.Sprintf("the query nests deeper than %d levels", MaxDepth)}
}

func (p *parser) disjunction(depth int) (Node, error) {
	first, err := p.conjunction(depth)
	if err != nil {
		return nil, err
	}
	nodes := []Node{first}
	for p.keyword("OR") {
		p.advance()
		n, err := p.conjunction(depth)
		if err != nil {
			return nil, err
		}
		nodes = append(nodes, n)
	}
	if len(nodes) == 1 {
		return first, nil
	}
	return Group{Or: true, Children: nodes}, nil
}

func (p *parser) conjunction(depth int) (Node, error) {
	first, err := p.factor(depth)
	if err != nil {
		return nil, err
	}
	nodes := []Node{first}
	for {
		if p.keyword("AND") {
			p.advance()
		} else if !p.startsFactor() {
			break
		}
		n, err := p.factor(depth)
		if err != nil {
			return nil, err
		}
		nodes = append(nodes, n)
	}
	if len(nodes) == 1 {
		return first, nil
	}
	return Group{Children: nodes}, nil
}

func (p *parser) factor(depth int) (Node, error) {
	t := p.peek()
	negated := false
	switch {
	case p.keyword("NOT"):
		p.advance()
		negated = true
	case t.kind == tkIdent && strings.HasPrefix(t.text, "-"):
		negated = true
		if t.text == "-" {
			p.advance()
		} else {
			p.toks[p.pos].text = t.text[1:]
			p.toks[p.pos].col++
		}
	}
	if negated {
		if depth+1 > MaxDepth {
			return nil, tooDeep(t.col)
		}
		n, err := p.atom(depth + 1)
		if err != nil {
			return nil, err
		}
		return Group{Not: true, Children: []Node{n}}, nil
	}
	return p.atom(depth)
}

func (p *parser) atom(depth int) (Node, error) {
	t := p.peek()
	switch t.kind {
	case tkLParen:
		if depth+1 > MaxDepth {
			return nil, tooDeep(t.col)
		}
		p.advance()
		n, err := p.disjunction(depth + 1)
		if err != nil {
			return nil, err
		}
		if p.peek().kind != tkRParen {
			return nil, &ParseError{Col: p.peek().col, Msg: "expected ')' to close the '(' at column " + fmt.Sprint(t.col)}
		}
		p.advance()
		return n, nil
	case tkAt:
		return p.pathAtom()
	case tkIdent:
		if p.peekAt(1).kind == tkColon {
			if strings.Contains(t.text, `\`) {
				return nil, &ParseError{Col: t.col, Msg: "a field name can't hold a backslash"}
			}
			p.advance()
			p.advance()
			return p.predicate(Leaf{Field: strings.ToLower(t.text), Col: t.col})
		}
		p.advance()
		return textLeaf(t.text, false, t.col), nil
	case tkString:
		p.advance()
		return textLeaf(t.text, true, t.col), nil
	}
	return nil, &ParseError{Col: t.col, Msg: "unexpected " + t.describe()}
}

// leafAt returns the leaf after the first n of the tree in order, if the
// tree has more than n leaves.
func leafAt(root Node, n int) (Leaf, bool) {
	var found Leaf
	seen := 0
	var walk func(Node) bool
	walk = func(x Node) bool {
		if g, ok := x.(Group); ok {
			for _, c := range g.Children {
				if walk(c) {
					return true
				}
			}
			return false
		}
		seen++
		if seen > n {
			found = x.(Leaf)
			return true
		}
		return false
	}
	return found, walk(root)
}

// textLeaf is a free-text word or phrase.
func textLeaf(text string, quoted bool, col int) Leaf {
	if !quoted && hasWildcard(text) {
		return Leaf{Op: OpTextLike, Value: "%" + likePattern(text) + "%", Col: col}
	}
	if !quoted {
		text = unescape(text)
	}
	return Leaf{Op: OpText, Value: text, Col: col}
}

func (p *parser) pathAtom() (Node, error) {
	at := p.advance()
	t := p.peek()
	if t.kind != tkIdent || strings.Contains(t.text, `\`) || strings.ContainsAny(t.text, "*?") {
		return nil, &ParseError{Col: at.col, Msg: "expected a key path such as after.role after '@'"}
	}
	p.advance()
	l := Leaf{Path: t.text, Col: at.col}
	if p.peek().kind != tkColon {
		l.Op = OpExists
		return l, nil
	}
	p.advance()
	return p.predicate(l)
}

// predicate parses what follows `field:` into l.
func (p *parser) predicate(l Leaf) (Node, error) {
	t := p.peek()
	switch t.kind {
	case tkGt, tkGte, tkLt, tkLte:
		p.advance()
		v, err := p.scalar()
		if err != nil {
			return nil, err
		}
		l.Op = map[tokenKind]Op{tkGt: OpGt, tkGte: OpGte, tkLt: OpLt, tkLte: OpLte}[t.kind]
		l.Value, l.Quoted = v.value(), v.quoted
		return l, nil
	case tkLBracket, tkLBrace:
		return p.rangeOf(l, t.kind == tkLBracket)
	case tkLParen:
		return p.list(l)
	case tkIdent, tkString:
		v, _ := p.scalar()
		return valueLeaf(l, v), nil
	}
	return nil, &ParseError{Col: t.col, Msg: "expected a value after ':'"}
}

type scalar struct {
	text   string
	quoted bool
}

// value is the scalar's text with a word's escapes resolved.
func (v scalar) value() string {
	if v.quoted {
		return v.text
	}
	return unescape(v.text)
}

func (p *parser) scalar() (scalar, error) {
	t := p.peek()
	if t.kind != tkIdent && t.kind != tkString {
		return scalar{}, &ParseError{Col: t.col, Msg: "expected a value, found " + t.describe()}
	}
	p.advance()
	return scalar{text: t.text, quoted: t.kind == tkString}, nil
}

// valueLeaf is field:value, with wildcards making a prefix or pattern
// match and a lone * an exists check.
func valueLeaf(l Leaf, v scalar) Leaf {
	switch {
	case v.quoted || !hasWildcard(v.text):
		l.Op, l.Value, l.Quoted = OpEq, v.value(), v.quoted
	case v.text == "*":
		l.Op = OpExists
	case strings.HasSuffix(v.text, "*") && !hasWildcard(v.text[:len(v.text)-1]):
		l.Op, l.Value = OpPrefix, unescape(v.text[:len(v.text)-1])
	default:
		l.Op, l.Value = OpLike, likePattern(v.text)
	}
	return l
}

func (p *parser) rangeOf(l Leaf, inclusive bool) (Node, error) {
	open := p.advance()
	closeKind, closeText := tkRBrace, "}"
	if inclusive {
		closeKind, closeText = tkRBracket, "]"
	}
	lo, err := p.scalar()
	if err != nil {
		return nil, err
	}
	if !p.keyword("TO") {
		return nil, &ParseError{Col: p.peek().col, Msg: "expected TO in the range at column " + fmt.Sprint(open.col)}
	}
	p.advance()
	hi, err := p.scalar()
	if err != nil {
		return nil, err
	}
	if p.peek().kind != closeKind {
		return nil, &ParseError{Col: p.peek().col, Msg: "expected '" + closeText + "' to close the range at column " + fmt.Sprint(open.col)}
	}
	p.advance()
	var bounds []Node
	if lo.quoted || lo.text != "*" {
		b := l
		b.Op, b.Value, b.Quoted = OpGt, lo.value(), lo.quoted
		if inclusive {
			b.Op = OpGte
		}
		bounds = append(bounds, b)
	}
	if hi.quoted || hi.text != "*" {
		b := l
		b.Op, b.Value, b.Quoted = OpLt, hi.value(), hi.quoted
		if inclusive {
			b.Op = OpLte
		}
		bounds = append(bounds, b)
	}
	switch len(bounds) {
	case 0:
		l.Op = OpExists
		return l, nil
	case 1:
		return bounds[0], nil
	}
	return Group{Children: bounds}, nil
}

func (p *parser) list(l Leaf) (Node, error) {
	open := p.advance()
	for {
		v, err := p.scalar()
		if err != nil {
			return nil, err
		}
		l.Values = append(l.Values, Value{Text: v.value(), Quoted: v.quoted})
		if p.peek().kind == tkComma || p.keyword("OR") {
			p.advance()
			continue
		}
		break
	}
	if p.peek().kind != tkRParen {
		return nil, &ParseError{Col: p.peek().col, Msg: "expected ')' to close the list at column " + fmt.Sprint(open.col)}
	}
	p.advance()
	if len(l.Values) == 1 {
		l.Op, l.Value, l.Quoted, l.Values = OpEq, l.Values[0].Text, l.Values[0].Quoted, nil
		return l, nil
	}
	l.Op = OpIn
	return l, nil
}

// hasWildcard reports whether word has an unescaped * or ?.
func hasWildcard(word string) bool {
	for i := 0; i < len(word); i++ {
		switch word[i] {
		case '\\':
			i++ // the lexer only lets an escape pair with *, ? or \
		case '*', '?':
			return true
		}
	}
	return false
}

// unescape resolves a word's \*, \? and \\.
func unescape(word string) string {
	if !strings.Contains(word, `\`) {
		return word
	}
	var sb strings.Builder
	for i := 0; i < len(word); i++ {
		if word[i] == '\\' && i+1 < len(word) {
			i++
		}
		sb.WriteByte(word[i])
	}
	return sb.String()
}

// likePattern turns a word with wildcards into a LIKE pattern with \ as
// the escape: * is %, ? is _, and everything else, LIKE's own % and _
// included, is literal.
func likePattern(word string) string {
	var sb strings.Builder
	for i := 0; i < len(word); i++ {
		c := word[i]
		switch {
		case c == '\\' && i+1 < len(word):
			i++
			writeLikeLiteral(&sb, word[i])
		case c == '*':
			sb.WriteByte('%')
		case c == '?':
			sb.WriteByte('_')
		default:
			writeLikeLiteral(&sb, c)
		}
	}
	return sb.String()
}

func writeLikeLiteral(sb *strings.Builder, c byte) {
	if c == '%' || c == '_' || c == '\\' {
		sb.WriteByte('\\')
	}
	sb.WriteByte(c)
}

// EscapeLike escapes s for use inside a LIKE pattern with \ as the escape.
func EscapeLike(s string) string {
	return strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(s)
}
